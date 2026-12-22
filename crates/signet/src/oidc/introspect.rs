//! RFC 7662 — Token Introspection.
//!
//! A resource server that does not parse JWTs locally asks this endpoint
//! "is this token still good?" and gets the canonical answer: `active` is
//! false the moment the signature fails, the token expires, the owning user is
//! disabled or deleted, the client was disabled, or the session the token was
//! minted under was revoked. That last part is what a locally-verified JWT
//! cannot tell you — revocation-awareness without waiting for expiry.
//!
//! Authenticated like `/oauth/token` (client secret, Basic or form); any
//! enabled registered client may introspect.

use crate::error::AppResult;
use crate::oidc::token::{load_client, resolve_client_credentials_parts};
use crate::state::AppState;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::Form;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

#[derive(Debug, Deserialize)]
pub struct IntrospectForm {
    pub token: String,
    #[allow(dead_code)]
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

pub async fn introspect(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<IntrospectForm>,
) -> AppResult<axum::response::Response> {
    let (client_id, client_secret) = resolve_client_credentials_parts(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )?;
    let caller = load_client(&state, &client_id).await?;
    if !crate::auth::client_secret::verify(
        &state,
        &caller.client_id,
        &client_secret,
        &caller.client_secret_hash,
    )
    .await?
    {
        return Err(crate::error::AppError::oauth_unauthorized(
            "invalid_client",
            "invalid client credentials",
        ));
    }
    let source = crate::http::extract::client_ip(&headers, Some(addr));
    crate::http::source_ip::check_client_source_ip(
        caller.ip_allowlist_enabled,
        &caller.allowed_cidrs,
        source.as_deref(),
    )?;

    // RFC 7662 §2.2: the error cases below are not errors — an unknown or dead
    // token is simply `{ "active": false }`.
    let inactive = || axum::Json(json!({ "active": false })).into_response();

    let claims = match crate::oidc::decode_access_token(&state, &form.token) {
        Ok(claims) => claims,
        Err(_) => return Ok(inactive()),
    };
    // Only an access token is introspectable. Everything else this issuer signs
    // is a *different* credential with a different audience contract — an
    // id_token belongs to the RP's session, a logout hint authorizes a logout —
    // and a resource server must not accept one as an API token. Signature and
    // issuer alone cannot say which kind arrived: they are identical on every
    // token this instance mints, and an id_token carries no `token_use` at all.
    // So the discriminator is required, not optional: absence is inactive.
    if claims.token_use.as_deref() != Some("access") {
        return Ok(inactive());
    }
    if claims.exp < chrono::Utc::now().timestamp() {
        return Ok(inactive());
    }

    // The issuing client must still be enabled: introspection is the one
    // answer a resource server can get between "the client's secret leaked"
    // and "every token it holds expires naturally". (`load_client` already
    // refuses a disabled CALLER; this is about the token's AUDIENCE.)
    let client_enabled: Option<bool> =
        sqlx::query_scalar("SELECT enabled FROM client_apps WHERE client_id = $1")
            .bind(&claims.aud)
            .fetch_optional(&state.pool)
            .await?;
    if client_enabled != Some(true) {
        return Ok(inactive());
    }

    // A user token's subject must still exist and be active — the check local
    // JWT verification skips. A client-credentials token (sub == aud, both the
    // client id) has no user row; its client row was already checked when the
    // caller authenticated, and `load_client` refuses a disabled client.
    //
    // Beyond status: a password written AFTER this token was issued revokes
    // the token retroactively — "the old one may be compromised" is the
    // scenario every password write exists for. NULL `password_changed_at`
    // (SSO/passwordless accounts, or a token minted before the column existed)
    // skips the comparison; `iat` is the token's own claim, so a stolen token
    // cannot argue its way past it.
    if claims.sub != claims.aud {
        let row: Option<(String, chrono::DateTime<chrono::Utc>)> =
            sqlx::query_as("SELECT status, password_changed_at FROM users WHERE sub = $1")
                .bind(&claims.sub)
                .fetch_optional(&state.pool)
                .await?;
        let Some((status, password_changed_at)) = row else {
            return Ok(inactive());
        };
        if status != "active" {
            return Ok(inactive());
        }
        if claims.iat < password_changed_at.timestamp() {
            return Ok(inactive());
        }

        // A per-device revocation (admin kick, "sign out this device") deletes
        // the `sessions` row without touching refresh tokens or the account.
        // A token minted under that session says so through its `sid`; once
        // the row is gone the token is no longer active, so the answer is
        // revocation-aware before the short TTL would otherwise mask it.
        // Tokens without `sid` (older tokens, devices) skip this check and
        // keep the previous behaviour.
        if let Some(sid) = claims.sid.as_deref() {
            let live: Option<bool> = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1::uuid AND user_id = (SELECT id FROM users WHERE sub = $2) AND expires_at > NOW())",
            )
            .bind(sid)
            .bind(&claims.sub)
            .fetch_optional(&state.pool)
            .await?
            .flatten();
            if live != Some(true) {
                return Ok(inactive());
            }
        }
    }

    let mut body = json!({
        "active": true,
        "scope": claims.scope,
        "client_id": claims.aud,
        "token_use": claims.token_use,
        "sub": claims.sub,
        "exp": claims.exp,
        "iat": claims.iat,
        "iss": claims.iss,
    });
    // Only present when the token was minted under a browser session; a
    // client-credentials or device token carries no `sid` and the key is
    // omitted rather than null.
    if let Some(sid) = claims.sid {
        body["sid"] = json!(sid);
    }
    Ok(axum::Json(body).into_response())
}
