use axum::extract::{ConnectInfo, Request};
use axum::middleware::Next;
use axum::response::Response;
use std::net::SocketAddr;
use std::time::Instant;
use tracing::Instrument;

use crate::http::extract::client_ip;
use crate::http::request_id::RequestId;

/// Single-line access log: one INFO line per request with method, path, query,
/// client IP, status and latency. The correlation id is carried as a plain
/// field so logs stay flat and greppable.
///
/// The whole request also runs inside an `http.request` span. Without the
/// OTel layer installed the span costs nothing (no subscriber collects it);
/// with it — `SIGNET_OTEL_ENDPOINT` — the span becomes the trace the collector
/// sees, carrying method, route, client ip, status and latency. The
/// `x-request-id` doubles as the span attribute of the same name, joining
/// traces and logs on one field.
/// The `http.request` span and access line both report the client IP resolved
/// through the trusted-proxy rules, so a misconfigured proxy is also announced
/// here (once per process) instead of silently collapsing every client to the
/// proxy's address.
pub async fn track(req: Request, next: Next) -> Response {
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map(|r| r.0.clone())
        .unwrap_or_else(|| "-".to_string());

    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(decode_query).unwrap_or_default();

    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);

    // One-time boot-time signal: a reverse proxy is in front of this process
    // but was never listed in SIGNET_TRUSTED_PROXIES, so every client IP
    // resolves to the proxy. Warn once per process rather than per request.
    crate::http::extract::warn_if_proxy_headers_ignored(req.headers(), peer);

    let ip = client_ip(req.headers(), peer).unwrap_or_else(|| "-".to_string());

    // Share the resolved IP with the handlers: audit events read it from here
    // instead of every admin handler taking a `ConnectInfo` extractor.
    let audit_ip = client_ip(req.headers(), peer);
    let mut req = req;
    req.extensions_mut()
        .insert(crate::http::extract::AuditIp(audit_ip));

    let span = tracing::info_span!(
        "http.request",
        request_id = %request_id,
        http.request.method = %method,
        http.route = %path,
        http.query = %query,
        client.address = %ip,
        // Response fields, recorded once the handler returns.
        http.response.status_code = tracing::field::Empty,
        signet.latency_ms = tracing::field::Empty,
    );
    let start = Instant::now();
    let resp = next.run(req).instrument(span.clone()).await;
    span.record("http.response.status_code", resp.status().as_u16());
    span.record("signet.latency_ms", start.elapsed().as_millis() as u64);

    let latency_ms = start.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();

    match status {
        500.. => tracing::error!(
            request_id = %request_id,
            method = %method,
            path = %path,
            query = %query,
            ip = %ip,
            status = status,
            latency_ms = latency_ms,
            "http request"
        ),
        400..=499 => tracing::warn!(
            request_id = %request_id,
            method = %method,
            path = %path,
            query = %query,
            ip = %ip,
            status = status,
            latency_ms = latency_ms,
            "http request"
        ),
        _ => tracing::info!(
            request_id = %request_id,
            method = %method,
            path = %path,
            query = %query,
            ip = %ip,
            status = status,
            latency_ms = latency_ms,
            "http request"
        ),
    }

    resp
}

/// Percent-decodes a raw query string into a readable `k=v&k=v` form, with
/// credential-bearing parameters redacted.
///
/// Some credentials live in the URL by design — password-reset links carry a
/// live one-time `token`, and OAuth callbacks carry the `code` (plus, on
/// misconfigured clients, the PKCE `code_verifier`). The request that redeems
/// them would otherwise log them verbatim, and log streams travel far beyond
/// the process that wrote the line.
fn decode_query(raw: &str) -> String {
    raw.split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            let k = urlencoding::decode(k).ok()?;
            let v = urlencoding::decode(v).ok()?;
            if is_credential_key(&k) {
                Some(format!("{k}=[redacted]"))
            } else {
                Some(format!("{k}={v}"))
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Query parameters whose values are one-time credentials; redacted in access
/// logs. Matched case-insensitively.
///
/// `id_token_hint` is the exception to "one-time": GET logout requires it, so
/// without the redaction every RP-initiated logout wrote a complete ID token —
/// `sub`, email, groups, phone — into the INFO access log and the trace span.
const REDACTED_QUERY_KEYS: &[&str] = &["token", "code", "code_verifier", "id_token_hint"];

/// True for a parameter that carries a credential. The list names the known
/// keys; the suffix rule catches any other token-bearing parameter a future
/// endpoint might add (`access_token`, `logout_token`, …) before it leaks.
fn is_credential_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    REDACTED_QUERY_KEYS.contains(&key.as_str())
        || key.ends_with("token")
        || key.ends_with("token_hint")
}

#[cfg(test)]
mod tests {
    use super::decode_query;

    #[test]
    fn credentials_in_the_query_are_redacted() {
        let out = decode_query(
            "id_token_hint=eyJhbGciOi.payload.sig&client_id=demo-app&post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fdone&token=abc&code=xyz&code_verifier=v",
        );
        assert!(out.contains("id_token_hint=[redacted]"));
        assert!(!out.contains("eyJhbGciOi"));
        assert!(out.contains("client_id=demo-app"));
        assert!(out.contains("post_logout_redirect_uri=https://app.example/done"));
        assert!(out.contains("token=[redacted]"));
        assert!(out.contains("code=[redacted]"));
        assert!(out.contains("code_verifier=[redacted]"));
    }

    #[test]
    fn token_named_parameters_are_redacted_by_suffix() {
        let out = decode_query("ACCESS_TOKEN=a&logout_token=b&ID_TOKEN_HINT=c&resetToken=d");
        assert_eq!(out, "ACCESS_TOKEN=[redacted]&logout_token=[redacted]&ID_TOKEN_HINT=[redacted]&resetToken=[redacted]");
    }

    #[test]
    fn ordinary_parameters_stay_readable() {
        let out = decode_query("client_id=demo-app&scope=openid%20profile&state=s1");
        assert_eq!(out, "client_id=demo-app&scope=openid profile&state=s1");
    }
}
