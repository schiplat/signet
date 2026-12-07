use crate::crypto::util::{random_token, sha256_hex};
use crate::error::{AppError, AppResult};
use crate::models::User;
use crate::state::AppState;
use axum::http::HeaderMap;
use axum_extra::extract::cookie::{Cookie, SameSite};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::PgPool;
use time::Duration as TimeDuration;
use uuid::Uuid;

pub const SESSION_COOKIE: &str = "signet_session";

/// Issues a session for a **sign-in**, refusing an address the allowlist excludes.
///
/// Every path that admits somebody into the product goes through here: password
/// (including the MFA and forced-enrollment continuations), passkey, and SSO.
/// Keeping the check at this choke point rather than at each route is what makes
/// a new sign-in path safe by default — a route that forgets to call it also
/// forgets to create a session, which is the bug that shows up immediately.
///
/// The check runs *after* the credentials were accepted, and that is deliberate:
/// an unknown address still fails at the credential step with the generic
/// "invalid email/username" message, so this cannot be used to find out whether
/// an account exists.
///
/// [`create_session`] itself stays policy-free because one caller must bypass
/// this: setup, which creates the first admin before any admin exists to widen a
/// list that would otherwise lock the instance at birth.
pub async fn create_sign_in_session(
    state: &AppState,
    user: &User,
    via: &str,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<String> {
    crate::admission::ensure_sign_in_allowed(state, user, via, user_agent.map(str::to_string), ip)
        .await?;

    create_session(
        &state.pool,
        user.id,
        state.rt().session_ttl_hours,
        ip,
        user_agent,
    )
    .await
}

pub async fn create_session(
    pool: &PgPool,
    user_id: Uuid,
    ttl_hours: i64,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<String> {
    let token = random_token(32);
    let token_hash = sha256_hex(&token);
    let id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::hours(ttl_hours);

    sqlx::query(
        r#"
        INSERT INTO sessions (id, user_id, token_hash, expires_at, ip, user_agent)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(id)
    .bind(user_id)
    .bind(token_hash)
    .bind(expires_at)
    .bind(ip)
    .bind(user_agent)
    .execute(pool)
    .await?;

    Ok(token)
}

#[derive(Debug, sqlx::FromRow, Serialize)]
pub struct SessionInfo {
    pub id: Uuid,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

pub async fn list_sessions(pool: &PgPool, user_id: Uuid) -> AppResult<Vec<SessionInfo>> {
    sqlx::query_as::<_, SessionInfo>(
        r#"
        SELECT id, ip, user_agent, created_at, last_seen_at, expires_at
        FROM sessions
        WHERE user_id = $1 AND expires_at > NOW()
        ORDER BY created_at DESC
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(AppError::from)
}

pub async fn session_id_for_token(pool: &PgPool, token: &str) -> AppResult<Option<Uuid>> {
    let token_hash = sha256_hex(token);
    let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM sessions WHERE token_hash = $1")
        .bind(token_hash)
        .fetch_optional(pool)
        .await?;
    Ok(id)
}

pub async fn revoke_session_by_id(pool: &PgPool, user_id: Uuid, id: Uuid) -> AppResult<bool> {
    let res = sqlx::query("DELETE FROM sessions WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn revoke_all_sessions(pool: &PgPool, user_id: Uuid) -> AppResult<u64> {
    let res = sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

/// [`revoke_all_sessions`] plus the back-channel notification RPs need.
///
/// Revocation without notification leaves the RP's own session alive until its
/// access token expires: the IdP has decided the account is gone, but the
/// downstream application keeps serving. Every *account-wide* revocation
/// (password change/reset, admin disable, MFA reset, SCIM disable, email change)
/// goes through here. There is deliberately no `revoke_other_sessions` sibling:
/// "sign out my other devices" is not an account-wide sign-out, and telling RPs
/// to drop the subject would also end the session the user is keeping.
pub async fn revoke_all_sessions_notifying(state: &AppState, user_id: Uuid) -> AppResult<u64> {
    let revoked = revoke_all_sessions(&state.pool, user_id).await?;
    // The account-wide funnel also retires admin API tokens: the funnel is
    // reached by password change/reset, disable, email change and SCIM delete,
    // and each of those is "the account's standing credentials are
    // compromised or no longer belong to this person" — a PAT outliving them
    // is a back door that survives the incident response.
    crate::oidc::revoke_refresh_tokens_for_user(&state.pool, user_id).await?;
    revoke_pat_tokens(&state.pool, user_id).await;
    if revoked > 0 {
        crate::oidc::fire_backchannel_logout(state, user_id).await;
    }
    Ok(revoked)
}

/// Revokes every admin API token of `user_id`. Fire-and-forget: a failure is
/// logged, not propagated — the caller's primary revocation has already
/// happened, and the tokens are inert for a disabled account either way.
pub async fn revoke_pat_tokens(pool: &PgPool, user_id: Uuid) {
    if let Err(e) = sqlx::query(
        "UPDATE admin_api_tokens SET revoked_at = NOW() \
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(pool)
    .await
    {
        tracing::error!(error = %e, %user_id, "failed to revoke admin API tokens");
    }
}

/// [`revoke_all_sessions_notifying`] for a set of users, still in one
/// statement: the delete keeps its batch shape, and `RETURNING` tells exactly
/// which subjects lost a session — only they get the back-channel logout,
/// the same condition the single-user funnel applies. Returns the notified
/// ids, de-duplicated in first-revoked order.
pub async fn revoke_sessions_for_notifying(
    state: &AppState,
    user_ids: &[Uuid],
) -> AppResult<Vec<Uuid>> {
    if user_ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(Uuid,)> =
        sqlx::query_as("DELETE FROM sessions WHERE user_id = ANY($1::uuid[]) RETURNING user_id")
            .bind(user_ids)
            .fetch_all(&state.pool)
            .await?;
    let mut notified: Vec<Uuid> = Vec::new();
    for (id,) in rows {
        if !notified.contains(&id) {
            notified.push(id);
            crate::oidc::fire_backchannel_logout(state, id).await;
        }
    }
    Ok(notified)
}

/// Revokes every session of `user_id` except `keep`, and every delegated
/// credential with them: refresh tokens and admin API tokens are bound to the
/// account, not to a device, so "sign out everywhere else" that left tokens
/// alive would kick the devices while their remembered apps kept minting
/// access tokens. The kept session itself is untouched — its own apps re-mint
/// transparently off the session cookie.
///
/// For "sign out everywhere else": the caller has already proved it holds
/// `keep`, and deleting that one too would sign the user out of the session
/// they are using to make the request. The exclusion is the entire point, so it
/// is a required argument rather than an option — there is no correct default.
pub async fn revoke_other_sessions(pool: &PgPool, user_id: Uuid, keep: Uuid) -> AppResult<u64> {
    let res = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id <> $2")
        .bind(user_id)
        .bind(keep)
        .execute(pool)
        .await?;
    crate::oidc::revoke_refresh_tokens_for_user(pool, user_id).await?;
    revoke_pat_tokens(pool, user_id).await;
    Ok(res.rows_affected())
}

pub async fn destroy_session(pool: &PgPool, token: &str) -> AppResult<()> {
    let token_hash = sha256_hex(token);
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn user_from_session_token(pool: &PgPool, token: &str) -> AppResult<Option<User>> {
    let token_hash = sha256_hex(token);
    let user = sqlx::query_as::<_, User>(&format!(
        r#"
        SELECT {}
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = $1
          AND s.expires_at > NOW()
          AND u.status = 'active'
        "#,
        crate::models::user_cols_with("u")
    ))
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;

    if user.is_some() {
        // `last_seen_at` is what the device list labels "last seen"; it used to
        // be written only at creation, so every session showed its sign-in time
        // forever. Throttled in SQL so an active tab does not turn every request
        // into a write; best effort because a session read must not fail over a
        // bookkeeping update.
        let _ = sqlx::query(
            "UPDATE sessions SET last_seen_at = NOW() \
             WHERE token_hash = $1 AND last_seen_at < NOW() - INTERVAL '60 seconds'",
        )
        .bind(&token_hash)
        .execute(pool)
        .await;
    }
    Ok(user)
}

/// The `Authorization: Bearer` credential, when the request carries one.
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// Resolves an admin API token to its owning user, mirroring the session
/// loader's shape: expiry, revocation and owner status all gate the row, and
/// `last_used_at` is throttled the same way so an active cron job does not
/// turn every request into a write.
pub async fn user_from_api_token(pool: &PgPool, token: &str) -> AppResult<Option<User>> {
    let token_hash = sha256_hex(token);
    let user = sqlx::query_as::<_, User>(&format!(
        r#"
        SELECT {}
        FROM admin_api_tokens t
        JOIN users u ON u.id = t.user_id
        WHERE t.token_hash = $1
          AND t.revoked_at IS NULL
          AND (t.expires_at IS NULL OR t.expires_at > NOW())
          AND u.status = 'active'
        "#,
        crate::models::user_cols_with("u")
    ))
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;

    if user.is_some() {
        let _ = sqlx::query(
            "UPDATE admin_api_tokens SET last_used_at = NOW() \
             WHERE token_hash = $1 AND (last_used_at IS NULL \
                 OR last_used_at < NOW() - INTERVAL '60 seconds')",
        )
        .bind(&token_hash)
        .execute(pool)
        .await;
    }
    Ok(user)
}

/// The `Domain` attribute configured for the session cookie, set once at boot
/// from `SIGNET_SESSION_COOKIE_DOMAIN` (see [`crate::config::Config`]).
///
/// A `static` rather than a parameter because the cookie builders are called
/// from a dozen issuance sites and the attribute is a deployment-level,
/// boot-time decision — threading it through every signature would add noise
/// without adding a choice.
static COOKIE_DOMAIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Sets the cookie domain at boot. Called from `build_app` with the parsed
/// config value (already lowercased, leading dot stripped).
pub fn set_cookie_domain(domain: Option<&str>) {
    if let Some(domain) = domain.map(str::trim).filter(|d| !d.is_empty()) {
        let _ = COOKIE_DOMAIN.set(domain.to_string());
    }
}

/// The configured cookie domain, if any.
pub fn cookie_domain() -> Option<&'static str> {
    COOKIE_DOMAIN.get().map(String::as_str)
}

/// Applies the domain attribute to a cookie under construction. Clearing a
/// domain cookie needs the SAME attribute, or the browser stores a new
/// host-only cookie instead of deleting the domain one — logout would
/// silently stop working.
fn with_domain(mut cookie: Cookie<'static>) -> Cookie<'static> {
    if let Some(domain) = cookie_domain() {
        cookie.set_domain(domain.to_string());
    }
    cookie
}

pub fn session_cookie(token: &str, secure: bool, ttl_hours: i64) -> Cookie<'static> {
    let mut cookie = Cookie::build((SESSION_COOKIE, token.to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(TimeDuration::hours(ttl_hours))
        .build();
    if secure {
        cookie.set_secure(true);
    }
    with_domain(cookie)
}

pub fn clear_session_cookie(secure: bool) -> Cookie<'static> {
    let mut cookie = Cookie::build((SESSION_COOKIE, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(TimeDuration::seconds(0))
        .build();
    if secure {
        cookie.set_secure(true);
    }
    with_domain(cookie)
}

pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let cookie_header = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// The session read enforcing the `must_change_password` gate.
///
/// A pending forced password change is not a next-login-only policy: the flag
/// is set because the credential behind this very session is suspected
/// compromised, so the session must not keep writing (profile, settings, MFA
/// self-service) or minting authorizations (consent, OAuth grants) while it
/// waits. Every authenticated endpoint resolves its user through here, so a
/// new route cannot forget the gate — the few endpoints that must stay
/// reachable so the user can actually clear the flag call
/// [`current_user_unrestricted`] instead: reading who they are, the password
/// change itself, and signing out (which needs no user at all).
pub async fn current_user(state: &AppState, headers: &HeaderMap) -> AppResult<User> {
    let user = current_user_unrestricted(state, headers).await?;
    if user.must_change_password {
        return Err(AppError::forbidden("password change required"));
    }
    Ok(user)
}

/// The session read without the [`current_user`] gate.
///
/// Deliberately narrow: the change-password endpoint (which cannot run under
/// the gate it exists to clear) and the identity read the UI needs to render
/// that page. Anything else should use the gated [`current_user`].
pub async fn current_user_unrestricted(state: &AppState, headers: &HeaderMap) -> AppResult<User> {
    let token = cookie_value(headers, SESSION_COOKIE)
        .ok_or_else(|| AppError::unauthorized("not authenticated"))?;
    user_from_session_token(&state.pool, &token)
        .await?
        .ok_or_else(|| AppError::unauthorized("session expired or invalid"))
}
