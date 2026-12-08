//! Forward-auth: one endpoint that lets a reverse proxy (nginx
//! `auth_request`, Traefik `ForwardAuth`, Caddy `forward_auth`) protect any
//! upstream service with Signet's session, OIDC or not.
//!
//! The contract mirrors Authelia's:
//!
//! * a valid session answers `200` with the identity in
//!   `X-Forwarded-User` / `X-Forwarded-Email` / `X-Forwarded-Groups` /
//!   `X-Forwarded-Name` — the proxy copies these onto the upstream request;
//! * no session answers `401`, or — when the proxy asked with `rd=` (Traefik
//!   sends the original URL) — a `302` to the sign-in page carrying the same
//!   address for the post-login bounce.
//!
//! Two deployment prerequisites live in docs (`deploy/` §4.8):
//!
//! * the session cookie must be issued with a parent domain
//!   (`SIGNET_SESSION_COOKIE_DOMAIN`) so the browser carries it to protected
//!   sibling hosts — a host-only cookie never leaves the Signet host;
//! * the proxy must strip client-supplied `X-Forwarded-*` headers before the
//!   upstream sees them, or anyone could forge an identity with one header.
//!
//! `rd=` is validated against the configured cookie domain (same host or a
//! subdomain) and signed into the login redirect, so the post-login bounce
//! cannot be turned into an open redirect by hand-editing the URL.

use crate::crypto::util::hmac_sha256_hex;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/verify", get(verify))
        .route("/verify/rd", get(check_rd))
}

#[derive(Debug, Deserialize)]
struct VerifyQuery {
    /// The original URL the proxy was asked to serve (Traefik ForwardAuth's
    /// `_redirect` / Authelia's `rd`). Present ⇒ an unauthenticated result is
    /// a 302 into the login page instead of a bare 401.
    rd: Option<String>,
}

/// 200 + identity headers.
fn authorized(user: &crate::models::User, groups: &[String]) -> Response {
    (
        StatusCode::OK,
        [
            ("X-Forwarded-User", user.email.clone()),
            ("X-Forwarded-Email", user.email.clone()),
            ("X-Forwarded-Name", user.display_name.clone()),
            ("X-Forwarded-Groups", groups.join(",")),
        ],
        Json(json!({ "ok": true, "user": user.email })),
    )
        .into_response()
}

/// 401, or a 302 into the login page when `rd` was given and its host lives
/// under the configured cookie domain.
fn unauthorized(state: &AppState, rd: Option<&str>, return_to: Option<String>) -> Response {
    if let Some(rd) = rd {
        if let Some(target) = login_redirect(state, rd) {
            return Redirect::to(&target).into_response();
        }
    }
    // nginx auth_request reads the status and, if configured, the Location:
    // send the operator to the sign-in page either way.
    let login = crate::federation::login_url("/login", return_to.as_deref());
    (
        StatusCode::UNAUTHORIZED,
        [("Location", login)],
        Json(json!({ "error": "unauthenticated" })),
    )
        .into_response()
}

/// The sign-in URL that bounces back to `rd` after login, when `rd` is
/// provably ours: its host must equal or live under the configured cookie
/// domain. No domain configured (host-only cookie) means a sibling host can
/// never carry the session anyway, so there is nothing to bounce into — the
/// answer stays a bare 401.
fn login_redirect(state: &AppState, rd: &str) -> Option<String> {
    let domain = state.cookie_domain_str();
    let parsed = url::Url::parse(rd).ok()?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let host_ok = !domain.is_empty() && (host == domain || host.ends_with(&format!(".{domain}")));
    if !host_ok {
        return None;
    }
    let exp = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs()
        + 600) as u128;
    let sig = rd_signature(&state.forward_auth_key, &exp.to_string(), rd);
    Some(crate::federation::login_url(
        &format!(
            "/login?forward_rd={}&forward_exp={}&forward_sig={}",
            urlencoding::encode(rd),
            exp,
            sig
        ),
        None,
    ))
}

/// Signs (and later verifies) a post-login bounce target.
///
/// The key is derived from the application key under its own label — same
/// pattern as `client_secret_key` — so the signature cannot be minted by
/// anything that only holds derived material.
fn rd_signature(key: &[u8; 32], exp: &str, rd: &str) -> String {
    hmac_sha256_hex(key, format!("forward-auth-rd|{exp}|{rd}").as_bytes())
}

/// The signed check the SPA makes after login: "may I navigate to this
/// absolute address?" 200 = yes.
async fn check_rd(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    let _ = actor;
    let (Some(rd), Some(exp), Some(sig)) = (q.get("rd"), q.get("exp"), q.get("sig")) else {
        return Err(AppError::bad_request("rd, exp and sig are required"));
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let exp_val: u64 = exp
        .parse()
        .map_err(|_| AppError::bad_request("forward_rd signature expired or malformed"))?;
    if exp_val < now {
        return Err(AppError::bad_request("forward_rd signature expired"));
    }
    if rd_signature(&state.forward_auth_key, exp, rd) != *sig {
        return Err(AppError::forbidden("forward_rd signature mismatch"));
    }
    Ok(Json(json!({ "ok": true, "rd": rd })))
}

/// The proxy-facing check itself. GET only, no state change: proxies fire it
/// on every request to protected services, so it must be as cheap as a
/// session read plus one group query.
async fn verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<VerifyQuery>,
) -> AppResult<Response> {
    // Deliberately no audit: proxies fire this on every request to protected
    // services, so auditing it would bury the trail under bulk traffic. The
    // sign-in that created the session is already audited, as is everything
    // the user does upstream.
    crate::metrics::inc_forward_auth_verify();
    let user = crate::auth::session::current_user(&state, &headers).await;
    let user = match user {
        Ok(u) => u,
        Err(_) => return Ok(unauthorized(&state, q.rd.as_deref(), None)),
    };
    // The claim unions the locally-managed and the directory/SCIM columns, so
    // a Grafana team mirrored from LDAP sees the same groups an OIDC client
    // would.
    let groups = crate::models::effective_groups(&user.groups, &user.directory_groups);
    Ok(authorized(&user, &groups))
}
