pub(crate) mod totp_util;

/// TOTP primitives reachable from integration tests. Both exist for
/// `tests/totp_verify.rs` — the server only generates a secret at enrollment
/// shape and verifies codes afterwards; the alias avoids colliding with the
/// internal import above. `hash_recovery_codes` rides along for the recovery
/// single-use test (`tests/totp_login_gates.rs`).
pub use totp_util::hash_recovery_codes;
pub use totp_util::{
    code_for_step, generate_totp_secret as new_totp_secret_for_tests, verify_totp_code,
    verify_totp_code_step,
};

use crate::audit::{record, AuditEvent};
use crate::auth::password::set_user_password;
use crate::auth::session::{cookie_value, create_sign_in_session, current_user, session_cookie};
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::models::{user_by_id, PublicUser, User};
use crate::roles::require_admin_role;
use crate::state::AppState;
use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::net::SocketAddr;
use time::Duration as TimeDuration;
use totp_util::{generate_recovery_codes, generate_totp_secret, match_recovery_code, otpauth_uri};
use uuid::Uuid;

pub const MFA_COOKIE: &str = "signet_mfa";
const MFA_TTL_MINUTES: i64 = 10;
const RECOVERY_CODE_COUNT: usize = 10;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/admin/settings/mfa",
            get(get_mfa_settings).patch(patch_mfa_settings),
        )
        .route("/mfa/verify", post(verify_mfa))
        .route("/mfa/enroll/start", post(enroll_start_challenge))
        .route("/mfa/enroll/confirm", post(enroll_confirm_challenge))
        .route("/me/mfa", get(me_mfa_status))
        .route("/me/mfa/enroll/start", post(enroll_start_session))
        .route("/me/mfa/enroll/confirm", post(enroll_confirm_session))
        .route("/me/mfa/recovery/regenerate", post(regenerate_recovery))
        .route("/me/mfa/disable", post(disable_mfa))
        .route("/me/mfa/rebind/start", post(rebind_start))
        .route("/me/mfa/rebind/confirm", post(rebind_confirm))
        .route("/admin/users/{id}/mfa/reset", post(admin_reset_mfa))
}

// --- settings ---

pub async fn global_mfa_required(pool: &PgPool) -> AppResult<bool> {
    let value: Option<Value> =
        sqlx::query_scalar("SELECT value FROM app_settings WHERE key = 'mfa.required_globally'")
            .fetch_optional(pool)
            .await?;
    Ok(value.and_then(|v| v.as_bool()).unwrap_or(false))
}

async fn set_global_mfa_required(pool: &PgPool, required: bool) -> AppResult<()> {
    sqlx::query(
        r#"
        INSERT INTO app_settings (key, value, updated_at)
        VALUES ('mfa.required_globally', $1, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        "#,
    )
    .bind(json!(required))
    .execute(pool)
    .await?;
    Ok(())
}

async fn get_mfa_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let actor = current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let required_globally = global_mfa_required(&state.pool).await?;
    Ok(Json(json!({ "required_globally": required_globally })))
}

#[derive(Debug, Deserialize)]
struct PatchMfaSettings {
    required_globally: bool,
}

async fn patch_mfa_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<crate::http::extract::AuditIp>>,
    Json(body): Json<PatchMfaSettings>,
) -> AppResult<Json<Value>> {
    let actor = current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    set_global_mfa_required(&state.pool, body.required_globally).await?;
    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "settings.mfa_update",
            resource_type: "settings",
            resource_id: Some("mfa.required_globally".into()),
            detail: json!({ "required_globally": body.required_globally }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    Ok(Json(json!({ "required_globally": body.required_globally })))
}

// --- challenge helpers ---

#[derive(Debug, sqlx::FromRow)]
struct MfaChallenge {
    id: Uuid,
    user_id: Uuid,
    purpose: String,
    pending_secret: Option<String>,
    /// The first factor that opened this challenge (`password`, `passkey`,
    /// `sso`); the session issued at the end of the continuation is attributed
    /// to the same path.
    via: String,
    /// Failed verification attempts against this challenge. The throttle that
    /// bounds second-factor guessing: a correct password never charges the
    /// account lockout, so the challenge itself has to have a budget.
    #[sqlx(default)]
    failed_attempts: i32,
}

pub fn mfa_cookie(token: &str, secure: bool) -> Cookie<'static> {
    let mut cookie = Cookie::build((MFA_COOKIE, token.to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(TimeDuration::minutes(MFA_TTL_MINUTES))
        .build();
    if secure {
        cookie.set_secure(true);
    }
    cookie
}

fn clear_mfa_cookie(secure: bool) -> Cookie<'static> {
    let mut cookie = Cookie::build((MFA_COOKIE, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(TimeDuration::seconds(0))
        .build();
    if secure {
        cookie.set_secure(true);
    }
    cookie
}

/// Opens an MFA challenge. `via` names the first factor that earned it and
/// rides the row through to session creation.
pub async fn create_challenge(
    pool: &PgPool,
    user_id: Uuid,
    purpose: &str,
    pending_secret: Option<&str>,
    via: &str,
) -> AppResult<String> {
    let token = crate::crypto::util::random_token(32);
    let token_hash = crate::crypto::util::sha256_hex(&token);
    let id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::minutes(MFA_TTL_MINUTES);
    sqlx::query(
        r#"
        INSERT INTO mfa_challenges (id, user_id, token_hash, purpose, pending_secret, via, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
    )
    .bind(id)
    .bind(user_id)
    .bind(token_hash)
    .bind(purpose)
    .bind(pending_secret)
    .bind(via)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(token)
}

async fn load_challenge(pool: &PgPool, headers: &HeaderMap) -> AppResult<MfaChallenge> {
    let token = cookie_value(headers, MFA_COOKIE)
        .ok_or_else(|| AppError::unauthorized("mfa challenge required"))?;
    let token_hash = crate::crypto::util::sha256_hex(&token);
    sqlx::query_as::<_, MfaChallenge>(
        r#"
        SELECT id, user_id, purpose, pending_secret, via, failed_attempts
        FROM mfa_challenges
        WHERE token_hash = $1 AND expires_at > NOW()
        "#,
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::unauthorized("mfa challenge expired or invalid"))
}

async fn delete_challenge(pool: &PgPool, id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM mfa_challenges WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Encrypts a TOTP secret before persisting it.
fn encrypt_totp_secret(state: &AppState, plaintext: &str) -> String {
    state.encryptor.encrypt(plaintext)
}

/// Decrypts a stored TOTP secret, falling back to plaintext for legacy rows
/// that predate application-layer encryption (so existing users keep working).
pub(crate) fn decrypt_totp_secret(state: &AppState, stored: &str) -> String {
    match state.encryptor.decrypt(stored) {
        Some(plaintext) => plaintext,
        None => stored.to_string(),
    }
}

async fn issue_session(
    state: &AppState,
    jar: CookieJar,
    user: User,
    ip: Option<String>,
    user_agent: Option<String>,
    client_id: Option<String>,
    via: &str,
) -> AppResult<impl IntoResponse> {
    // The allowlist is applied here rather than where the first factor was
    // checked, because MFA and forced enrollment are continuations of the same
    // sign-in and this is the point at which it is admitted.
    let token =
        create_sign_in_session(state, &user, via, ip.as_deref(), user_agent.as_deref()).await?;
    let jar = jar
        .add(session_cookie(
            &token,
            state.cookie_secure(),
            state.rt().session_ttl_hours,
            Some(state.cookie_domain_str().as_str()),
        ))
        .add(clear_mfa_cookie(state.cookie_secure()));

    crate::auth::login_alert::track_login(state, &user, ip.as_deref(), user_agent.as_deref()).await;

    record(
        state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "auth.login",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "mfa": true }),
            ip,
            user_agent,
            client_id,
        },
    )
    .await;
    crate::metrics::inc_logins();

    Ok((
        jar,
        Json(json!({
            "status": "ok",
            "user": PublicUser::from(user),
        })),
    ))
}

async fn replace_recovery_codes(pool: &PgPool, user_id: Uuid) -> AppResult<Vec<String>> {
    let codes = generate_recovery_codes(RECOVERY_CODE_COUNT);
    // Hashed before the transaction opens: the hashes are pure computation, and
    // holding a write transaction across ten Argon2 hashes would keep the delete
    // and the inserts waiting on the CPU rather than on each other.
    let hashes = hash_recovery_codes(&codes).await?;
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM totp_recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    // One statement for the whole batch. Issued one row at a time this was ten
    // round trips to replace ten rows, and a reader could observe a user with
    // only some of their recovery codes installed.
    sqlx::query(
        r#"
        INSERT INTO totp_recovery_codes (id, user_id, code_hash)
        SELECT ids.id, $2, ids.code_hash
        FROM UNNEST($1::uuid[], $3::text[]) AS ids(id, code_hash)
        "#,
    )
    .bind(
        (0..hashes.len())
            .map(|_| Uuid::new_v4())
            .collect::<Vec<Uuid>>(),
    )
    .bind(user_id)
    .bind(&hashes)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(codes)
}

async fn remaining_recovery_codes(pool: &PgPool, user_id: Uuid) -> AppResult<i64> {
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM totp_recovery_codes WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    Ok(n)
}

async fn clear_user_mfa(pool: &PgPool, user_id: Uuid) -> AppResult<()> {
    sqlx::query(
        r#"
        UPDATE users
        SET totp_enabled = FALSE, totp_secret = NULL, updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(user_id)
    .execute(pool)
    .await?;
    sqlx::query("DELETE FROM totp_recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM mfa_challenges WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    // An admin MFA reset is a full reset: passkeys are login credentials the
    // reset must remove too, or a compromised authenticator survives the
    // very action an administrator runs to evict it.
    sqlx::query("DELETE FROM webauthn_credentials WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Issues a single-use forced password-change challenge before a session is
/// established. Called after first-factor authentication succeeds (password,
/// passkey, or a federated identity) while `must_change_password` is still set.
pub async fn challenge_password_change(
    state: &AppState,
    jar: CookieJar,
    user: User,
    via: &str,
) -> AppResult<(CookieJar, Json<Value>)> {
    let token = create_challenge(&state.pool, user.id, "change_password", None, via).await?;
    let jar = jar.add(mfa_cookie(&token, state.cookie_secure()));
    Ok((
        jar,
        Json(json!({
            "status": "password_change_required",
        })),
    ))
}

/// Flags a password that has outlived `password_max_age_days` for a forced
/// change, right where the first factor has been verified but no session or
/// challenge exists yet. One conditional UPDATE, so the flag lands once — a
/// concurrent second sign-in either sees the flag (and takes the ordinary
/// `must_change_password` challenge) or sets it here; neither issues a session.
///
/// Accounts whose password Signet does not own are skipped, mirroring
/// [`set_user_password`]'s refusal: an empty `password_hash` means SSO JIT /
/// directory-provisioned (there is no local password to age), a live directory
/// link means bind-through owns the credential, and `scim_managed` means the
/// upstream delegated it — forcing a change would strand those users on a gate
/// no local password change can clear.
///
/// 0 (the default) disables the policy. `password_changed_at` is NOT NULL with
/// a `NOW()` default (migration 006), so every row carries a stamp to age
/// against.
pub async fn enforce_password_max_age(state: &AppState, user: &mut User) -> AppResult<()> {
    let max_age = state.rt().password_max_age_days;
    if max_age <= 0 || user.must_change_password || user.password_hash.is_empty() {
        return Ok(());
    }
    let updated: Option<bool> = sqlx::query_scalar(
        r#"
        UPDATE users SET must_change_password = TRUE, updated_at = NOW()
        WHERE id = $1
          AND password_hash <> ''
          AND NOT scim_managed
          AND password_changed_at + make_interval(days => $2) < NOW()
          AND NOT EXISTS (
              SELECT 1 FROM directory_entries e
              JOIN directory_sources s ON s.id = e.source_id
              WHERE e.user_id = $1 AND s.enabled
          )
        RETURNING TRUE
        "#,
    )
    .bind(user.id)
    .bind(max_age as i32)
    .fetch_optional(&state.pool)
    .await?;
    if updated.is_some() {
        // The caller's copy predates the UPDATE; the gate below reads this
        // field, so the change has to be visible without a re-read.
        user.must_change_password = true;
    }
    Ok(())
}

/// Called from auth login after the first factor succeeded. `via` names the
/// factor (`password`, `passkey`, `sso`) and follows the challenge through to
/// the session the continuation issues.
pub async fn begin_login_mfa_flow(
    state: &AppState,
    jar: CookieJar,
    user: User,
    ip: Option<String>,
    user_agent: Option<String>,
    client_id: Option<String>,
    via: &str,
) -> AppResult<impl IntoResponse> {
    let mut user = user;
    enforce_password_max_age(state, &mut user).await?;
    if user.must_change_password {
        return challenge_password_change(state, jar, user, via).await;
    }

    let global = global_mfa_required(&state.pool).await?;

    if user.totp_enabled {
        let token = create_challenge(&state.pool, user.id, "login", None, via).await?;
        let jar = jar.add(mfa_cookie(&token, state.cookie_secure()));
        return Ok((
            jar,
            Json(json!({
                "status": "mfa_required",
            })),
        ));
    }

    if global || user.mfa_required {
        let token = create_challenge(&state.pool, user.id, "enroll", None, via).await?;
        let jar = jar.add(mfa_cookie(&token, state.cookie_secure()));
        return Ok((
            jar,
            Json(json!({
                "status": "enroll_required",
            })),
        ));
    }

    let token =
        create_sign_in_session(state, &user, via, ip.as_deref(), user_agent.as_deref()).await?;
    let jar = jar.add(session_cookie(
        &token,
        state.cookie_secure(),
        state.rt().session_ttl_hours,
        Some(state.cookie_domain_str().as_str()),
    ));
    crate::auth::login_alert::track_login(state, &user, ip.as_deref(), user_agent.as_deref()).await;
    record(
        state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "auth.login",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "mfa": false }),
            ip,
            user_agent,
            client_id,
        },
    )
    .await;
    crate::metrics::inc_logins();
    Ok((
        jar,
        Json(json!({
            "status": "ok",
            "user": PublicUser::from(user),
        })),
    ))
}

// --- forced password change (first login) ---

#[derive(Debug, Deserialize)]
pub(crate) struct ForcePasswordChangeBody {
    new_password: String,
}

/// Completes the "change password on first login" challenge. The challenge is
/// issued by `begin_login_mfa_flow` right after password verification, so the
/// new password can be set without re-entering the current one. After the
/// change the user continues through the normal MFA/session flow.
pub(crate) async fn force_password_change(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(body): Json<ForcePasswordChangeBody>,
) -> AppResult<impl IntoResponse> {
    let ip = crate::http::extract::client_ip(&headers, Some(addr));
    let user_agent = crate::http::extract::user_agent(&headers);

    let challenge = load_challenge(&state.pool, &headers).await?;
    if challenge.purpose != "change_password" {
        return Err(AppError::bad_request("password change challenge required"));
    }
    let via = challenge.via.clone();
    let user = user_by_id(&state.pool, challenge.user_id).await?;
    if user.status != "active" {
        return Err(AppError::unauthorized("account disabled"));
    }
    if !user.must_change_password {
        return Err(AppError::bad_request("password change not required"));
    }

    set_user_password(
        &state.pool,
        user.id,
        &body.new_password,
        state.rt().password_min_length,
        state.rt().password_history_size,
    )
    .await?;

    // This is the forced-change path — the flag was usually set because the
    // account (or its old password) is suspected compromised, and this request
    // runs *before* the fresh sign-in session is created, so every existing
    // session and delegated refresh token dies here: nothing of the old
    // credential survives into the new one.
    crate::auth::session::revoke_all_sessions_notifying(&state, user.id).await?;
    crate::oidc::revoke_refresh_tokens_for_user(&state.pool, user.id).await?;

    sqlx::query("UPDATE users SET must_change_password = FALSE, updated_at = NOW() WHERE id = $1")
        .bind(user.id)
        .execute(&state.pool)
        .await?;

    delete_challenge(&state.pool, challenge.id).await?;

    record(
        &state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "auth.password_change",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "forced": true }),
            ip: ip.clone(),
            user_agent: user_agent.clone(),
            client_id: None,
        },
    )
    .await;

    let user = user_by_id(&state.pool, user.id).await?;
    begin_login_mfa_flow(&state, jar, user, ip, user_agent, None, &via).await
}

// --- verify ---

#[derive(Debug, Deserialize)]
struct VerifyBody {
    code: String,
    #[serde(default = "default_method")]
    method: String,
    /// Optional `/oauth/authorize?...` return URL carried through from the
    /// login step, used to attribute the login to the initiating OAuth app.
    #[serde(default)]
    return_to: Option<String>,
}

fn default_method() -> String {
    "totp".into()
}

async fn verify_mfa(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(body): Json<VerifyBody>,
) -> AppResult<impl IntoResponse> {
    let ip = crate::http::extract::client_ip(&headers, Some(addr));
    let challenge = load_challenge(&state.pool, &headers).await?;
    if challenge.purpose != "login" {
        return Err(AppError::bad_request("login challenge required"));
    }
    let user = user_by_id(&state.pool, challenge.user_id).await?;
    if user.status != "active" {
        return Err(AppError::unauthorized("account disabled"));
    }
    if !user.totp_enabled {
        return Err(AppError::bad_request("totp not enabled"));
    }

    let method = body.method.as_str();
    match method {
        "totp" => {
            // Second-factor budget, two layers. The per-challenge attempts
            // bound guessing on ONE challenge — but a fresh challenge is only
            // a fresh login away for whoever holds the password, so the
            // account-level counter accumulates across challenges: ten wrong
            // codes lock TOTP verification for 15 minutes (a successful
            // verification resets it). The global per-IP limiter is not an
            // MFA control — it never charges an account, and IPs rotate.
            const ACCOUNT_TOTP_BUDGET: i32 = 10;
            const ACCOUNT_TOTP_LOCK_MINUTES: i64 = 15;
            if let Some(until) = user.totp_fail_until.filter(|t| *t > Utc::now()) {
                let mins = ((until - Utc::now()).num_seconds() / 60 + 1).max(1);
                return Err(AppError::unauthorized(format!(
                    "too many failed codes; TOTP verification is locked for ~{mins} minute(s)"
                )));
            }
            const MAX_VERIFY_ATTEMPTS: i32 = 5;
            if challenge.failed_attempts >= MAX_VERIFY_ATTEMPTS {
                delete_challenge(&state.pool, challenge.id).await?;
                crate::metrics::inc_mfa_verify_failure();
                return Err(AppError::unauthorized("too many attempts; sign in again"));
            }

            let secret = user
                .totp_secret
                .as_deref()
                .ok_or_else(|| AppError::bad_request("totp not configured"))?;
            let secret = decrypt_totp_secret(&state, secret);
            match crate::mfa::totp_util::verify_totp_code_step(&secret, &body.code)? {
                None => {
                    // Atomic increment: N concurrent guesses must charge N
                    // attempts, not N reads of the same base value. The same
                    // statement charges the account-level budget — spent, it
                    // locks TOTP verification across future challenges.
                    let (attempts, account_fails): (i32, i32) = sqlx::query_as(
                        "UPDATE mfa_challenges SET failed_attempts = failed_attempts + 1 \
                         WHERE id = $1 RETURNING failed_attempts, \
                         (SELECT totp_fail_count + 1 FROM users WHERE id = $2)",
                    )
                    .bind(challenge.id)
                    .bind(user.id)
                    .fetch_one(&state.pool)
                    .await?;
                    let (new_account_fails, lock) = if account_fails >= ACCOUNT_TOTP_BUDGET {
                        (0, Utc::now() + Duration::minutes(ACCOUNT_TOTP_LOCK_MINUTES))
                    } else {
                        (account_fails, user.totp_fail_until.unwrap_or_default())
                    };
                    sqlx::query(
                        "UPDATE users SET totp_fail_count = $2, totp_fail_until = $3 WHERE id = $1",
                    )
                    .bind(user.id)
                    .bind(new_account_fails)
                    .bind(lock)
                    .execute(&state.pool)
                    .await?;
                    if attempts >= MAX_VERIFY_ATTEMPTS {
                        delete_challenge(&state.pool, challenge.id).await?;
                    }
                    crate::metrics::inc_mfa_verify_failure();
                    return Err(AppError::unauthorized("invalid code"));
                }
                Some(step) => {
                    // Success resets the account-level budget: a legitimate
                    // user who mistyped once is not on probation.
                    sqlx::query(
                        "UPDATE users SET totp_fail_count = 0, totp_fail_until = NULL \
                         WHERE id = $1",
                    )
                    .bind(user.id)
                    .execute(&state.pool)
                    .await?;
                    // Replay protection: a code is single-use per timestep.
                    // The conditional advance is the claim — two concurrent
                    // verifications of one code cannot both move the
                    // watermark, and the loser is a replay.
                    //
                    // The third arm is the clock-jump escape hatch: a watermark
                    // more than 10 minutes ahead of the presented code means the
                    // server clock moved backwards (NTP correction, VM
                    // migration), not that the user replayed an old code — a
                    // code that old is outside the ±1-step window and could
                    // never have matched. Without it, TOTP sign-in stays refused
                    // until wall time catches up with the stale mark.
                    let advanced = sqlx::query(
                        "UPDATE users SET totp_last_step = $1 \
                         WHERE id = $2 AND (totp_last_step IS NULL \
                                            OR totp_last_step < $1 \
                                            OR totp_last_step > $1 + 20)",
                    )
                    .bind(step as i64)
                    .bind(user.id)
                    .execute(&state.pool)
                    .await?
                    .rows_affected();
                    if advanced == 0 {
                        crate::metrics::inc_mfa_verify_failure();
                        return Err(AppError::unauthorized("invalid code"));
                    }
                }
            }
            crate::metrics::inc_mfa_verify();
            record(
                &state,
                AuditEvent {
                    actor: Some(user.clone()),
                    action: "mfa.verify",
                    resource_type: "user",
                    resource_id: Some(user.id.to_string()),
                    detail: json!({ "method": "totp" }),
                    ip: ip.clone(),
                    user_agent: crate::http::extract::user_agent(&headers),
                    client_id: None,
                },
            )
            .await;
        }
        "recovery" => {
            let rows: Vec<(Uuid, String)> = sqlx::query_as(
                r#"
                SELECT id, code_hash FROM totp_recovery_codes
                WHERE user_id = $1 AND used_at IS NULL
                "#,
            )
            .bind(user.id)
            .fetch_all(&state.pool)
            .await?;
            let ids: Vec<Uuid> = rows.iter().map(|(id, _)| *id).collect();
            let hashes: Vec<String> = rows.into_iter().map(|(_, hash)| hash).collect();
            // Every unused code is tried, so a non-match costs ten Argon2
            // verifications — bounded to one hand-off, and to one gate slot.
            let matched = match_recovery_code(&body.code, hashes)
                .await?
                .map(|idx| ids[idx]);
            let Some(code_id) = matched else {
                crate::metrics::inc_mfa_verify_failure();
                return Err(AppError::unauthorized("invalid recovery code"));
            };
            crate::metrics::inc_mfa_verify();
            // Single-use is the claim, not the read above: two concurrent
            // submissions of the same code must not both pass, so the UPDATE
            // is conditional and a loser is treated as a wrong code.
            let consumed = sqlx::query(
                "UPDATE totp_recovery_codes SET used_at = NOW() WHERE id = $1 AND used_at IS NULL",
            )
            .bind(code_id)
            .execute(&state.pool)
            .await?
            .rows_affected();
            if consumed == 0 {
                crate::metrics::inc_mfa_verify_failure();
                return Err(AppError::unauthorized("invalid recovery code"));
            }
            record(
                &state,
                AuditEvent {
                    actor: Some(user.clone()),
                    action: "mfa.recovery_use",
                    resource_type: "user",
                    resource_id: Some(user.id.to_string()),
                    detail: json!({}),
                    ip: ip.clone(),
                    user_agent: crate::http::extract::user_agent(&headers),
                    client_id: None,
                },
            )
            .await;
            crate::notify::dispatch(
                &state,
                "mfa_recovery_use",
                Some(user.id),
                Some(user.id),
                crate::notify::events::recovery_used(&user.email, ip.as_deref()),
            )
            .await;
        }
        _ => return Err(AppError::bad_request("method must be totp or recovery")),
    }

    delete_challenge(&state.pool, challenge.id).await?;
    let client_id =
        crate::audit::resolve_audit_client_id(&state.pool, body.return_to.as_deref()).await;
    issue_session(
        &state,
        jar,
        user,
        ip,
        crate::http::extract::user_agent(&headers),
        client_id,
        &challenge.via,
    )
    .await
}

// --- enroll (challenge / forced) ---

async fn enroll_start_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
) -> AppResult<impl IntoResponse> {
    let challenge = load_challenge(&state.pool, &headers).await?;
    if challenge.purpose != "enroll" {
        return Err(AppError::bad_request("enroll challenge required"));
    }
    let user = user_by_id(&state.pool, challenge.user_id).await?;
    if user.totp_enabled {
        return Err(AppError::bad_request("totp already enabled"));
    }

    let secret = generate_totp_secret();
    // The pending seed is as sensitive as the enrolled one, which is stored
    // encrypted: a challenge row lives for 10 minutes and a database dump in
    // that window must not hand out a working TOTP seed.
    let sealed = encrypt_totp_secret(&state, &secret);
    sqlx::query("UPDATE mfa_challenges SET pending_secret = $2 WHERE id = $1")
        .bind(challenge.id)
        .bind(&sealed)
        .execute(&state.pool)
        .await?;

    let issuer = "Signet";
    let uri = otpauth_uri(&secret, issuer, &user.email)?;
    Ok((
        jar,
        Json(json!({
            "secret": secret,
            "otpauth_uri": uri,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct EnrollConfirmBody {
    code: String,
    /// Optional `/oauth/authorize?...` return URL carried through from the
    /// login step, used to attribute the login to the initiating OAuth app.
    #[serde(default)]
    return_to: Option<String>,
}

async fn enroll_confirm_challenge(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(body): Json<EnrollConfirmBody>,
) -> AppResult<impl IntoResponse> {
    let ip = crate::http::extract::client_ip(&headers, Some(addr));
    let challenge = load_challenge(&state.pool, &headers).await?;
    if challenge.purpose != "enroll" {
        return Err(AppError::bad_request("enroll challenge required"));
    }
    let secret = challenge
        .pending_secret
        .as_deref()
        .ok_or_else(|| AppError::bad_request("call enroll/start first"))?;
    let secret = decrypt_totp_secret(&state, secret);
    if !verify_totp_code(&secret, &body.code)? {
        return Err(AppError::unauthorized("invalid code"));
    }

    let user_id = challenge.user_id;
    let via = challenge.via.clone();
    sqlx::query(
        r#"
        UPDATE users
        SET totp_enabled = TRUE, totp_secret = $2, updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(user_id)
    .bind(encrypt_totp_secret(&state, &secret))
    .execute(&state.pool)
    .await?;

    let codes = replace_recovery_codes(&state.pool, user_id).await?;
    delete_challenge(&state.pool, challenge.id).await?;

    let user = user_by_id(&state.pool, user_id).await?;
    let client_id =
        crate::audit::resolve_audit_client_id(&state.pool, body.return_to.as_deref()).await;
    record(
        &state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "mfa.enroll",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "via": "login" }),
            ip: ip.clone(),
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: client_id.clone(),
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "mfa_enroll",
        Some(user.id),
        Some(user.id),
        crate::notify::events::mfa_enrolled(&user.email, "TOTP authenticator"),
    )
    .await;

    let token = create_sign_in_session(
        &state,
        &user,
        &via,
        ip.as_deref(),
        crate::http::extract::user_agent(&headers).as_deref(),
    )
    .await?;
    let jar = jar
        .add(session_cookie(
            &token,
            state.cookie_secure(),
            state.rt().session_ttl_hours,
            Some(state.cookie_domain_str().as_str()),
        ))
        .add(clear_mfa_cookie(state.cookie_secure()));

    crate::auth::login_alert::track_login(
        &state,
        &user,
        ip.as_deref(),
        crate::http::extract::user_agent(&headers).as_deref(),
    )
    .await;

    record(
        &state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "auth.login",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "mfa": true, "enrolled": true }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id,
        },
    )
    .await;
    crate::metrics::inc_logins();

    Ok((
        jar,
        Json(json!({
            "status": "ok",
            "user": PublicUser::from(user),
            "recovery_codes": codes,
        })),
    ))
}

// --- me mfa ---

async fn me_mfa_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let user = current_user(&state, &headers).await?;
    let global = global_mfa_required(&state.pool).await?;
    let remaining = if user.totp_enabled {
        remaining_recovery_codes(&state.pool, user.id).await?
    } else {
        0
    };
    Ok(Json(json!({
        "totp_enabled": user.totp_enabled,
        "mfa_required": user.mfa_required,
        "policy_required": global || user.mfa_required,
        "required_globally": global,
        "recovery_codes_remaining": remaining,
    })))
}

async fn enroll_start_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
) -> AppResult<impl IntoResponse> {
    let user = current_user(&state, &headers).await?;
    if user.totp_enabled {
        return Err(AppError::bad_request("totp already enabled"));
    }
    let secret = generate_totp_secret();
    // Drop prior enroll challenges for this user
    sqlx::query("DELETE FROM mfa_challenges WHERE user_id = $1 AND purpose = 'enroll'")
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    // Self-service enrollment inside an existing session: the challenge never
    // issues a session, so the via label is only a placeholder.
    let sealed = encrypt_totp_secret(&state, &secret);
    let token = create_challenge(
        &state.pool,
        user.id,
        "enroll",
        Some(&sealed),
        crate::admission::via::PASSWORD,
    )
    .await?;
    let uri = otpauth_uri(&secret, "Signet", &user.email)?;
    let jar = jar.add(mfa_cookie(&token, state.cookie_secure()));
    Ok((
        jar,
        Json(json!({
            "secret": secret,
            "otpauth_uri": uri,
        })),
    ))
}

async fn enroll_confirm_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    jar: CookieJar,
    Json(body): Json<EnrollConfirmBody>,
) -> AppResult<impl IntoResponse> {
    let user = current_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if user.totp_enabled {
        return Err(AppError::bad_request("totp already enabled"));
    }
    let challenge = load_challenge(&state.pool, &headers).await?;
    if challenge.purpose != "enroll" || challenge.user_id != user.id {
        return Err(AppError::bad_request("enroll challenge required"));
    }
    let secret = challenge
        .pending_secret
        .as_deref()
        .ok_or_else(|| AppError::bad_request("call enroll/start first"))?;
    let secret = decrypt_totp_secret(&state, secret);
    if !verify_totp_code(&secret, &body.code)? {
        return Err(AppError::unauthorized("invalid code"));
    }

    sqlx::query(
        r#"
        UPDATE users
        SET totp_enabled = TRUE, totp_secret = $2, updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(user.id)
    .bind(encrypt_totp_secret(&state, &secret))
    .execute(&state.pool)
    .await?;

    let codes = replace_recovery_codes(&state.pool, user.id).await?;
    delete_challenge(&state.pool, challenge.id).await?;
    let user = user_by_id(&state.pool, user.id).await?;

    record(
        &state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "mfa.enroll",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "via": "session" }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "mfa_enroll",
        Some(user.id),
        Some(user.id),
        crate::notify::events::mfa_enrolled(&user.email, "TOTP authenticator"),
    )
    .await;

    Ok((
        jar.add(clear_mfa_cookie(state.cookie_secure())),
        Json(json!({
            "ok": true,
            "user": PublicUser::from(user),
            "recovery_codes": codes,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct TotpCodeBody {
    code: String,
}

async fn regenerate_recovery(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<TotpCodeBody>,
) -> AppResult<Json<Value>> {
    let user = current_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if !user.totp_enabled {
        return Err(AppError::bad_request("totp not enabled"));
    }
    let secret = user
        .totp_secret
        .as_deref()
        .ok_or_else(|| AppError::bad_request("totp not configured"))?;
    let secret = decrypt_totp_secret(&state, secret);
    if !verify_totp_code(&secret, &body.code)? {
        return Err(AppError::unauthorized("invalid code"));
    }
    let codes = replace_recovery_codes(&state.pool, user.id).await?;
    record(
        &state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "mfa.recovery_regen",
            resource_type: "user",
            resource_id: None,
            detail: json!({}),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "mfa_recovery_regen",
        Some(user.id),
        Some(user.id),
        crate::notify::events::recovery_regenerated(&user.email),
    )
    .await;
    Ok(Json(json!({ "recovery_codes": codes })))
}

/// User-initiated MFA removal. Only allowed when MFA is not enforced by policy
/// (global or per-user `mfa_required`); requires a valid current TOTP code.
async fn disable_mfa(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<TotpCodeBody>,
) -> AppResult<Json<Value>> {
    let user = current_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if !user.totp_enabled {
        return Err(AppError::bad_request("totp not enabled"));
    }
    let global = global_mfa_required(&state.pool).await?;
    if global || user.mfa_required {
        return Err(AppError::bad_request(
            "MFA is required by policy and cannot be disabled",
        ));
    }

    let secret = user
        .totp_secret
        .as_deref()
        .ok_or_else(|| AppError::bad_request("totp not configured"))?;
    let secret = decrypt_totp_secret(&state, secret);
    if !verify_totp_code(&secret, &body.code)? {
        crate::metrics::inc_mfa_verify_failure();
        return Err(AppError::unauthorized("invalid code"));
    }

    clear_user_mfa(&state.pool, user.id).await?;
    let user = user_by_id(&state.pool, user.id).await?;
    record(
        &state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "mfa.disable",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({}),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "mfa_disable",
        Some(user.id),
        Some(user.id),
        crate::notify::events::mfa_disabled(&user.email, "TOTP authenticator"),
    )
    .await;
    Ok(Json(json!({ "ok": true, "user": PublicUser::from(user) })))
}

async fn rebind_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(body): Json<TotpCodeBody>,
) -> AppResult<impl IntoResponse> {
    let user = current_user(&state, &headers).await?;
    if !user.totp_enabled {
        return Err(AppError::bad_request("totp not enabled"));
    }
    let secret = user
        .totp_secret
        .as_deref()
        .ok_or_else(|| AppError::bad_request("totp not configured"))?;
    let secret = decrypt_totp_secret(&state, secret);
    if !verify_totp_code(&secret, &body.code)? {
        return Err(AppError::unauthorized("invalid code"));
    }

    let new_secret = generate_totp_secret();
    sqlx::query("DELETE FROM mfa_challenges WHERE user_id = $1 AND purpose = 'enroll'")
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    let sealed = encrypt_totp_secret(&state, &new_secret);
    let token = create_challenge(
        &state.pool,
        user.id,
        "enroll",
        Some(&sealed),
        crate::admission::via::PASSWORD,
    )
    .await?;
    let uri = otpauth_uri(&new_secret, "Signet", &user.email)?;
    Ok((
        jar.add(mfa_cookie(&token, state.cookie_secure())),
        Json(json!({
            "secret": new_secret,
            "otpauth_uri": uri,
        })),
    ))
}

async fn rebind_confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    jar: CookieJar,
    Json(body): Json<EnrollConfirmBody>,
) -> AppResult<impl IntoResponse> {
    let user = current_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let challenge = load_challenge(&state.pool, &headers).await?;
    if challenge.purpose != "enroll" || challenge.user_id != user.id {
        return Err(AppError::bad_request("rebind challenge required"));
    }
    let secret = challenge
        .pending_secret
        .as_deref()
        .ok_or_else(|| AppError::bad_request("call rebind/start first"))?;
    let secret = decrypt_totp_secret(&state, secret);
    if !verify_totp_code(&secret, &body.code)? {
        return Err(AppError::unauthorized("invalid code"));
    }

    sqlx::query(
        r#"
        UPDATE users
        SET totp_enabled = TRUE, totp_secret = $2, updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(user.id)
    .bind(encrypt_totp_secret(&state, &secret))
    .execute(&state.pool)
    .await?;

    let codes = replace_recovery_codes(&state.pool, user.id).await?;
    delete_challenge(&state.pool, challenge.id).await?;
    let user = user_by_id(&state.pool, user.id).await?;

    record(
        &state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "mfa.rebind",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({}),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok((
        jar.add(clear_mfa_cookie(state.cookie_secure())),
        Json(json!({
            "ok": true,
            "user": PublicUser::from(user),
            "recovery_codes": codes,
        })),
    ))
}

async fn admin_reset_mfa(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<crate::http::extract::AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    clear_user_mfa(&state.pool, id).await?;
    // Also kill sessions so they re-auth under policy
    crate::auth::session::revoke_all_sessions_notifying(&state, id).await?;
    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "mfa.reset",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({ "email": target.email }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "mfa_reset",
        Some(id),
        Some(actor.id),
        crate::notify::events::mfa_reset_by_admin(&target.email, &actor.email),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}
