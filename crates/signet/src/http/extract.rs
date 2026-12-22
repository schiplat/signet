use axum::extract::ConnectInfo;
use axum::extract::Extension;
use axum::http::HeaderMap;
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

/// The resolved client IP of the current request, as a request extension.
///
/// The access-log middleware computes the IP for every request anyway (same
/// [`client_ip`] trust rules as everywhere else), so it inserts the value here
/// and audit-recording handlers read it instead of re-deriving it — which they
/// could not do without each taking a `ConnectInfo` extractor. Handlers take it
/// as `Option<Extension<AuditIp>>`: absent when the route is driven without the
/// middleware stack (tests), and `None` inside when the request has no
/// determinable client IP.
#[derive(Clone, Debug, Default)]
pub struct AuditIp(pub Option<String>);

/// Handler-side extraction of [`AuditIp`].
///
/// Handlers take the extension as `Option<Extension<AuditIp>>` and pass it
/// here; named `audit_ip` so a handler can hold both the parameter and the
/// result under their natural names (call it by full path).
pub fn audit_ip(ext: Option<Extension<AuditIp>>) -> Option<String> {
    ext.and_then(|e| e.0 .0)
}

/// Parsed `SIGNET_TRUSTED_PROXIES`. Empty (the default) trusts nobody, so
/// `X-Forwarded-For` is ignored everywhere: the peer address is the client IP.
static TRUSTED_PROXIES: OnceLock<Vec<IpNet>> = OnceLock::new();

/// Installs the trusted-proxy list parsed by `Config::from_env`. Later calls
/// (and races between them) are ignored: configuration is fixed for the life of
/// the process.
pub fn init_trusted_proxies(proxies: Vec<IpNet>) {
    let _ = TRUSTED_PROXIES.set(proxies);
}

/// True once the proxy-degradation warning has been emitted for this process.
static PROXY_WARNING_EMITTED: AtomicBool = AtomicBool::new(false);

fn trusted_proxies() -> &'static [IpNet] {
    TRUSTED_PROXIES.get_or_init(Vec::new)
}

/// Whether any `X-Forwarded-For` / `X-Real-IP` header is present on a request.
///
/// Used only by [`warn_if_proxy_headers_ignored`]; a forwarding hop appends
/// `X-Forwarded-For` on every request, which is the signal that a reverse proxy
/// sits in front of this process.
fn has_forwarding_header(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for") || headers.contains_key("x-real-ip")
}

/// Emits a one-time warning when a request carries a forwarding header but the
/// direct peer is not in `SIGNET_TRUSTED_PROXIES`.
///
/// Behind a reverse proxy, every request arrives with `X-Forwarded-For` — and
/// without the proxy listed in `SIGNET_TRUSTED_PROXIES`, every `client_ip`
/// answer is the proxy's own address. That quietly collapses per-client IP
/// allowlists and the per-IP rate limit into one shared bucket, and writes the
/// proxy address into every audit row. It is a misconfiguration with no
/// visible error, so callers that already hold the headers and the peer use
/// this as the signal. Once per process is enough: one line in the log, never
/// a flood.
pub fn warn_if_proxy_headers_ignored(headers: &HeaderMap, peer: Option<SocketAddr>) {
    warn_if_proxy_headers_ignored_with(headers, peer, trusted_proxies(), &PROXY_WARNING_EMITTED);
}

/// [`warn_if_proxy_headers_ignored`] against explicit inputs, for tests that
/// cannot mutate the process-wide list.
fn warn_if_proxy_headers_ignored_with(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted: &[IpNet],
    emitted: &AtomicBool,
) {
    if !has_forwarding_header(headers) {
        return;
    }
    let peer_ip = peer.map(|p| p.ip());
    if let Some(ip) = peer_ip {
        if trusted.iter().any(|net| net.contains(&ip)) {
            return;
        }
    }
    if !emitted.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            peer = ?peer_ip,
            "forwarding headers arrived from an untrusted peer; client IPs fall back to the \
             peer address (audit IPs, IP allowlists and rate limits see the proxy, not the \
             client). Add the proxy to SIGNET_TRUSTED_PROXIES"
        );
    }
}

/// Best-effort client IP, in strict order of trust:
///
/// 1. Only when the direct peer is a listed trusted proxy
///    (`SIGNET_TRUSTED_PROXIES`) are `X-Forwarded-For` / `X-Real-IP` believed —
///    and then the *rightmost untrusted* hop of the chain is taken, not the
///    first, because every proxy appends the address it saw and the leftmost
///    entry is whatever the client chose to send.
/// 2. Otherwise the peer address itself. Header values are attacker-controlled;
///    without a trusted proxy they must not influence IP allowlists, rate
///    limits, login alerts, or audit trails.
///
/// Callers that need a deterministic list (tests) use [`client_ip_with`].
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> Option<String> {
    client_ip_with(headers, peer, trusted_proxies())
}

/// [`client_ip`] against an explicit trusted-proxy list.
pub fn client_ip_with(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted: &[IpNet],
) -> Option<String> {
    let peer_ip = peer?.ip();
    if trusted.iter().any(|net| net.contains(&peer_ip)) {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(ip) = rightmost_untrusted(xff, trusted) {
                return Some(ip.to_string());
            }
        }
        if let Some(real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Some(ip) = parse_hop(real) {
                // A proxy that forwards a client-supplied `X-Real-IP` would
                // otherwise let that client name any address — including one of
                // our own proxies, or a value chosen to dodge an allowlist. A
                // hop that is itself trusted makes no client assertion, so fall
                // through to the peer address.
                if !trusted.iter().any(|net| net.contains(&ip)) {
                    return Some(ip.to_string());
                }
            }
        }
    }
    Some(peer_ip.to_string())
}

/// Walks an `X-Forwarded-For` chain from the right and returns the first
/// address that is not one of our own proxies — the last box to have touched
/// the connection that we did not operate, i.e. the client.
///
/// A malformed entry poisons the whole header (return `None`): a chain we
/// cannot parse is a chain we cannot trust. If every hop is one of our proxies,
/// the header makes no client assertion, so there is nothing to return either.
fn rightmost_untrusted(xff: &str, trusted: &[IpNet]) -> Option<IpAddr> {
    for hop in xff.split(',').rev() {
        if hop.trim().is_empty() {
            continue;
        }
        let ip = parse_hop(hop)?;
        if !trusted.iter().any(|net| net.contains(&ip)) {
            return Some(ip);
        }
    }
    None
}

/// Parses one forwarded-for hop. Some proxies write `ip:port` despite the
/// header being address-only, so accept that form before distrusting the chain.
fn parse_hop(raw: &str) -> Option<IpAddr> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Some(ip);
    }
    t.parse::<SocketAddr>().ok().map(|a| a.ip())
}

pub fn peer_from_connect(info: Option<&ConnectInfo<SocketAddr>>) -> Option<SocketAddr> {
    info.map(|c| c.0)
}

pub fn parse_ip(raw: &str) -> Option<IpAddr> {
    raw.trim().parse().ok()
}

/// Best-effort User-Agent string from the request headers.
pub fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn peer(ip: &str) -> Option<SocketAddr> {
        Some(SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 44444))
    }

    fn trusted(entries: &[&str]) -> Vec<IpNet> {
        entries
            .iter()
            .map(|e| {
                IpNet::from_str(e).unwrap_or_else(|_| IpNet::from(e.parse::<IpAddr>().unwrap()))
            })
            .collect()
    }

    fn xff(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", value.parse().unwrap());
        h
    }

    #[test]
    fn forwarding_header_from_an_untrusted_peer_tripped_the_warning() {
        let emitted = AtomicBool::new(false);
        warn_if_proxy_headers_ignored_with(&xff("203.0.113.7"), peer("10.0.0.9"), &[], &emitted);
        assert!(emitted.load(Ordering::Relaxed));
    }

    #[test]
    fn a_trusted_peer_never_warns() {
        let emitted = AtomicBool::new(false);
        warn_if_proxy_headers_ignored_with(
            &xff("203.0.113.7"),
            peer("10.0.0.9"),
            &trusted(&["10.0.0.9"]),
            &emitted,
        );
        assert!(!emitted.load(Ordering::Relaxed));
    }

    #[test]
    fn a_request_without_forwarding_headers_never_warns() {
        let emitted = AtomicBool::new(false);
        warn_if_proxy_headers_ignored_with(&HeaderMap::new(), peer("10.0.0.9"), &[], &emitted);
        assert!(!emitted.load(Ordering::Relaxed));
    }
}
