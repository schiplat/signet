use crate::auth::session::{
    cookie_value, destroy_session, user_from_session_token, SESSION_COOKIE,
};
use crate::crypto::util::{random_token, sha256_hex};
use crate::error::{AppError, AppResult};
use crate::http::extract::client_ip;
use crate::http::source_ip::check_client_source_ip;
use crate::models::ClientApp;
use crate::state::AppState;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use chrono::{Duration, Utc};
use serde::Deserialize;
use std::net::SocketAddr;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    /// OIDC Core §3.1.2.1: maximum seconds since the user's last
    /// authentication. A session older than this is re-authenticated before a
    /// code is minted — the protocol-shaped form of "step-up".
    pub max_age: Option<i64>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

pub async fn authorize(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<AuthorizeQuery>,
) -> AppResult<Response> {
    // Static validation (no client lookup yet — avoids leaking client metadata
    // to unauthenticated callers).
    let response_type = q
        .response_type
        .as_deref()
        .ok_or_else(|| AppError::bad_request("missing response_type"))?;
    if response_type != "code" {
        return Err(AppError::bad_request("unsupported response_type"));
    }

    let client_id = q
        .client_id
        .as_deref()
        .ok_or_else(|| AppError::bad_request("missing client_id"))?;
    let redirect_uri = q
        .redirect_uri
        .as_deref()
        .ok_or_else(|| AppError::bad_request("missing redirect_uri"))?;
    let scope = crate::oidc::request_scope(q.scope.as_deref(), "openid")?;
    if !scope.split_whitespace().any(|s| s == "openid") {
        return Err(AppError::bad_request("scope must include openid"));
    }
    // state is REQUIRED (OIDC Core) — mitigates login CSRF.
    let state_val = q
        .state
        .as_deref()
        .ok_or_else(|| AppError::bad_request("missing state"))?;
    let code_challenge = q
        .code_challenge
        .as_deref()
        .ok_or_else(|| AppError::bad_request("missing code_challenge"))?;
    let method = q.code_challenge_method.as_deref().unwrap_or("plain");
    if method != "S256" {
        return Err(AppError::bad_request("code_challenge_method must be S256"));
    }
    // A state value is echoed into the redirect; cap it rather than storing an
    // unbounded string on the code row. (Malformed beyond this is a client bug,
    // and there is nothing useful to redirect with.)
    crate::oidc::validate_param_len("state", state_val, 512)?;
    if let Some(nonce) = q.nonce.as_deref() {
        crate::oidc::validate_param_len("nonce", nonce, 512)?;
    }

    let prompt = q.prompt.as_deref().unwrap_or("");
    let has_prompt = |p: &str| prompt.split_whitespace().any(|s| s == p);

    // Client and redirect target first, then the caller's session.
    //
    // This deliberately looks the client up before authenticating: once the
    // pair is known-good, every later failure — including `login_required` and
    // `consent_required` under `prompt=none` — can use the OAuth error
    // redirect (RFC 6749 §4.1.2.1 / OIDC Core 3.1.2.1) instead of a JSON page
    // the RP cannot read. The cost is that an unauthenticated caller learns
    // whether a client_id/redirect_uri pair is registered; that pair belongs
    // to the RP, and there is no spec-compliant way to report errors to it
    // without knowing it.
    let client = sqlx::query_as::<_, ClientApp>(
        r#"
        SELECT id, client_id, client_secret_hash, client_type, redirect_uris, post_logout_redirect_uris,
               grant_types, extra_claims, backchannel_logout_uri, pkce_required, scopes, enabled,
               ip_allowlist_enabled, allowed_cidrs
        FROM client_apps
        WHERE client_id = $1
        "#,
    )
    .bind(client_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::bad_request("unknown client_id"))?;

    if !client.enabled {
        return Err(AppError::bad_request("client disabled"));
    }
    // Every client always has one extra permitted redirect: this issuer's
    // test-callback URL (the Clients-page "test drive"). It exists only to
    // round-trip a code back to a page on this server — no configuration to
    // keep in sync, and nothing reachable that the client's real redirects
    // are not.
    let base = state.public_base();
    let test_redirect = crate::oidc::test_callback::test_callback_url(&base, client_id);
    if !client.redirect_uris.iter().any(|u| u == redirect_uri) && redirect_uri != test_redirect {
        return Err(AppError::bad_request("redirect_uri not allowed"));
    }

    // From here the error channel is the redirect.
    if let Err(e) = crate::oidc::validate_pkce_param("code_challenge", code_challenge) {
        return Ok(redirect_error(
            redirect_uri,
            state_val,
            "invalid_request",
            &e.to_string(),
        ));
    }
    let source = client_ip(&headers, Some(addr));
    if let Err(e) = check_client_source_ip(
        client.ip_allowlist_enabled,
        &client.allowed_cidrs,
        source.as_deref(),
    ) {
        return Ok(redirect_error(
            redirect_uri,
            state_val,
            "access_denied",
            &e.to_string(),
        ));
    }
    if !client.grant_types.iter().any(|g| g == "authorization_code") {
        return Ok(redirect_error(
            redirect_uri,
            state_val,
            "unauthorized_client",
            "client is not registered for the authorization_code grant",
        ));
    }
    if let Err(e) = crate::oidc::validate_client_scope(&scope, &client.scopes) {
        return Ok(redirect_error(
            redirect_uri,
            state_val,
            "invalid_scope",
            &e.to_string(),
        ));
    }

    let token = cookie_value(&headers, SESSION_COOKIE);
    // `auth_time` rides on the session row: the session's creation IS the last
    // authentication event (every sign-in mints a fresh session).
    let authenticated_at: Option<chrono::DateTime<Utc>> = match &token {
        Some(t) => {
            sqlx::query_scalar(
                "SELECT s.created_at FROM sessions s WHERE s.token_hash = $1 \
              AND s.expires_at > NOW()",
            )
            .bind(sha256_hex(t))
            .fetch_optional(&state.pool)
            .await?
        }
        None => None,
    };
    let user = match &token {
        Some(t) => user_from_session_token(&state.pool, t).await?,
        None => None,
    };
    // max_age: a session older than the window must re-authenticate before
    // this client gets a code. max_age=0 means "fresh login, always". The
    // stale session is destroyed so the re-login cannot be skipped by backing
    // into the RP with the old cookie.
    if let (Some(max_age), Some(auth_at)) = (q.max_age, authenticated_at) {
        let age = (chrono::Utc::now() - auth_at).num_seconds();
        if age > max_age {
            if let Some(t) = &token {
                destroy_session(&state.pool, t).await?;
            }
            if has_prompt("none") {
                return Ok(redirect_error(
                    redirect_uri,
                    state_val,
                    "login_required",
                    "session older than max_age",
                ));
            }
            return Ok(redirect_to_login(&q, q.prompt.as_deref()));
        }
    }
    let Some(user) = user else {
        if has_prompt("none") {
            // Silent renewal has no browser to land on; the RP reads the error
            // from the redirect, which is exactly how OIDC expects this case.
            return Ok(redirect_error(
                redirect_uri,
                state_val,
                "login_required",
                "no active session",
            ));
        }
        return Ok(redirect_to_login(&q, q.prompt.as_deref()));
    };

    // A pending forced password change blocks new authorizations: the flag was
    // set because the credential behind this session is suspected
    // compromised, so the RP gets an error instead of a code.
    if user.must_change_password {
        return Ok(redirect_error(
            redirect_uri,
            state_val,
            "access_denied",
            "password change required",
        ));
    }

    // prompt=login forces re-authentication: clear the session so the user must
    // sign in again, then redirect to login WITHOUT the login prompt (so it
    // isn't re-triggered after authentication).
    if has_prompt("login") {
        if let Some(t) = &token {
            destroy_session(&state.pool, t).await?;
        }
        return Ok(redirect_to_login(
            &q,
            prompt_without(prompt, "login").as_deref(),
        ));
    }

    // Consent gate: skip only if the user has already granted every requested
    // scope for this client (partial grants force a re-consent).
    let granted: Option<String> = sqlx::query_scalar(
        "SELECT scopes FROM oauth_consents WHERE user_id = $1 AND client_id = $2",
    )
    .bind(user.id)
    .bind(client_id)
    .fetch_optional(&state.pool)
    .await?;
    let fully_consented = granted
        .as_deref()
        .is_some_and(|g| crate::oidc::scope_covered(g, &scope));
    if !fully_consented || has_prompt("consent") {
        if has_prompt("none") {
            return Ok(redirect_error(
                redirect_uri,
                state_val,
                "consent_required",
                "the user has not granted the requested scopes",
            ));
        }
        return Ok(redirect_to_consent(&q, &client.scopes, &scope));
    }

    let code = random_token(32);
    let code_hash = sha256_hex(&code);
    let expires_at = Utc::now() + Duration::seconds(state.rt().auth_code_ttl_secs);

    sqlx::query(
        r#"
        INSERT INTO auth_codes (
            id, code_hash, client_id, user_id, redirect_uri, scope,
            code_challenge, code_challenge_method, nonce, expires_at, auth_time
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, 'S256', $8, $9, $10)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(code_hash)
    .bind(client_id)
    .bind(user.id)
    .bind(redirect_uri)
    .bind(&scope)
    .bind(code_challenge)
    .bind(&q.nonce)
    .bind(expires_at)
    .bind(authenticated_at)
    .execute(&state.pool)
    .await?;

    let mut url =
        url::Url::parse(redirect_uri).map_err(|_| AppError::bad_request("bad redirect_uri"))?;
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", state_val);

    Ok(Redirect::to(url.as_str()).into_response())
}

/// Redirects to the (already validated) `redirect_uri` carrying an OAuth error.
///
/// RFC 6749 §4.1.2.1 requires this channel once the redirect target is known:
/// an RP that asked for `prompt=none` reads the outcome from the redirect, so a
/// JSON 400 is a dead end for every standard client library. `state` is echoed
/// because the RP needs it to match the response to its request.
fn redirect_error(redirect_uri: &str, state: &str, code: &str, description: &str) -> Response {
    match url::Url::parse(redirect_uri) {
        Ok(mut url) => {
            url.query_pairs_mut()
                .append_pair("error", code)
                .append_pair("error_description", description)
                .append_pair("state", state);
            Redirect::to(url.as_str()).into_response()
        }
        // Validated against the client's registered list, which only checks the
        // scheme prefix, so an unparseable value can still exist here. There is
        // nowhere safe to send the browser.
        Err(_) => AppError::bad_request("bad redirect_uri").into_response(),
    }
}

fn redirect_to_login(q: &AuthorizeQuery, prompt: Option<&str>) -> Response {
    let scope = crate::oidc::normalize_scope(q.scope.as_deref().unwrap_or("openid"));
    let return_to = format!(
        "/oauth/authorize?{}",
        authorize_query_string(q, prompt, &scope)
    );
    let loc = format!("/login?return_to={}", urlencoding::encode(&return_to));
    (StatusCode::SEE_OTHER, [(axum::http::header::LOCATION, loc)]).into_response()
}

fn redirect_to_consent(q: &AuthorizeQuery, allowed: &[String], scope: &str) -> Response {
    // Optional scopes are those the client is allowed to have but did not
    // request this time — surfaced as opt-in checkboxes (GitHub-style).
    let optional: Vec<&str> = allowed
        .iter()
        .map(String::as_str)
        .filter(|s| !crate::oidc::scope_contains(scope, s))
        .collect();
    let mut loc = format!(
        "/consent?{}",
        authorize_query_string(q, q.prompt.as_deref(), scope)
    );
    if !optional.is_empty() {
        loc.push_str("&optional_scopes=");
        loc.push_str(&urlencoding::encode(&optional.join(" ")));
    }
    (StatusCode::SEE_OTHER, [(axum::http::header::LOCATION, loc)]).into_response()
}

fn prompt_without(prompt: &str, removed: &str) -> Option<String> {
    let remaining: Vec<&str> = prompt
        .split_whitespace()
        .filter(|s| *s != removed)
        .collect();
    if remaining.is_empty() {
        None
    } else {
        Some(remaining.join(" "))
    }
}

fn authorize_query_string(q: &AuthorizeQuery, prompt: Option<&str>, scope: &str) -> String {
    let mut parts = Vec::new();
    if let Some(v) = &q.response_type {
        parts.push(format!("response_type={}", urlencoding::encode(v)));
    }
    if let Some(v) = &q.client_id {
        parts.push(format!("client_id={}", urlencoding::encode(v)));
    }
    if let Some(v) = &q.redirect_uri {
        parts.push(format!("redirect_uri={}", urlencoding::encode(v)));
    }
    parts.push(format!("scope={}", urlencoding::encode(scope)));
    if let Some(v) = &q.state {
        parts.push(format!("state={}", urlencoding::encode(v)));
    }
    if let Some(v) = &q.nonce {
        parts.push(format!("nonce={}", urlencoding::encode(v)));
    }
    if let Some(v) = prompt {
        parts.push(format!("prompt={}", urlencoding::encode(v)));
    }
    if let Some(v) = &q.code_challenge {
        parts.push(format!("code_challenge={}", urlencoding::encode(v)));
    }
    if let Some(v) = &q.code_challenge_method {
        parts.push(format!("code_challenge_method={}", urlencoding::encode(v)));
    }
    // max_age rides through the login hop: without it the return to authorize
    // would evaluate a FRESH session against the original (stale) threshold
    // only by accident — and after a consent detour the value was simply gone.
    if let Some(v) = &q.max_age {
        parts.push(format!("max_age={}", v));
    }
    parts.join("&")
}
