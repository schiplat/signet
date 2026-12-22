use crate::audit::{record, AuditEvent};
use crate::auth::password::{set_user_password, verify_password_dummy, verify_password_offloaded};
use crate::auth::session::{
    clear_session_cookie, cookie_value, current_user, current_user_unrestricted, destroy_session,
    list_sessions, revoke_all_sessions, revoke_other_sessions, revoke_session_by_id,
    session_id_for_token, SESSION_COOKIE,
};
use crate::crypto::util::{random_token, sha256_hex};
use crate::directory;
use crate::error::{AppError, AppResult};
use crate::http::extract::{client_ip, AuditIp};
use crate::mfa::{begin_login_mfa_flow, force_password_change};
use crate::models::{PublicUser, User, USER_COLS};
use crate::notify::catalog::Audience;
use crate::notify::composer::{now_line, Email};
use crate::state::AppState;
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use axum_extra::extract::cookie::CookieJar;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::FromRow;
use std::net::SocketAddr;
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/login", post(login))
        .route("/login/password-change", post(force_password_change))
        .route("/logout", post(logout))
        // Unauthenticated: the login form needs to know whether to render the
        // widget, and the site key is public by design. When the gate is off
        // this answers `{"enabled": false}` and nothing is rendered.
        .route("/captcha", get(captcha_challenge))
        .route("/me", get(me).patch(update_me))
        .route("/me/email/change-request", post(email_change_request))
        .route("/me/email/confirm", get(email_change_confirm))
        .route("/me/password", post(change_password))
        .route(
            "/me/sessions",
            get(list_my_sessions).post(revoke_my_other_sessions),
        )
        .route("/me/sessions/{id}", delete(revoke_my_session))
        .route("/me/consents", get(list_my_consents))
        .route("/me/consents/{client_id}", delete(revoke_my_consent))
        .route("/me/activity", get(my_activity))
}

#[derive(Debug, Deserialize)]
struct LoginBody {
    email: String,
    password: String,
    /// Optional `/oauth/authorize?...` return URL; used to attribute the
    /// login (and its audit trail) to the initiating OAuth app.
    #[serde(default)]
    return_to: Option<String>,
    /// The CAPTCHA answer from the widget, required when the instance has a
    /// provider configured (`Settings → CAPTCHA` or `SIGNET_CAPTCHA_*`).
    #[serde(default)]
    captcha_token: Option<String>,
}

/// What the sign-in (and reset-request) forms need to render the challenge:
/// provider name and site key, or `{"enabled": false}`. No secret ever
/// appears here.
async fn captcha_challenge(State(state): State<AppState>) -> Json<Value> {
    match crate::captcha::resolve(&state).await {
        Some(gate) => Json(json!({
            "enabled": true,
            "provider": gate.provider.as_str(),
            "site_key": gate.site_key,
        })),
        None => Json(json!({ "enabled": false })),
    }
}

async fn login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(body): Json<LoginBody>,
) -> AppResult<impl IntoResponse> {
    let email = body.email.trim().to_lowercase();
    let client_id =
        crate::audit::resolve_audit_client_id(&state.pool, body.return_to.as_deref()).await;
    // The gate runs before any user lookup: with CAPTCHA on, credential
    // probing cannot even ask "does this address exist". When it is off this
    // costs nothing.
    let ip = client_ip(&headers, Some(addr));
    crate::captcha::require(&state, body.captcha_token.as_deref(), ip.as_deref()).await?;

    let row = sqlx::query(&format!(
        "SELECT {USER_COLS} FROM users WHERE email = $1 OR username = $1"
    ))
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;
    let Some(row) = row else {
        // Spend the same Argon2 round a real account would, so response time
        // does not distinguish the two cases.
        verify_password_dummy(&body.password).await?;
        return Err(AppError::unauthorized(LOGIN_FAILED));
    };
    let user = User::from_row(&row)?;

    // Account state is *not* checked here. "disabled" and "locked" before the
    // credential check answered existence and status to anyone who typed an
    // address; the status gate speaks only after a correct password (see the
    // success path below), and the lock only refuses — it never reveals
    // whether the password was right. A wrong password on a disabled account
    // takes the ordinary failure branch.

    // ── Credential check: local (argon2) or bind-through (LDAP) ─────────
    //
    // Federated (SSO JIT) and directory-provisioned users carry an empty
    // `password_hash` and so have no local password — they must sign in through
    // their upstream provider. Handing "" to the hash parser would surface a 500
    // instead of a 401, so the local branch checks for it explicitly.
    let path = directory::auth::resolve(&state, user.id).await?;
    // A rejected password is charged to the local counter only when Signet
    // verified it (§8.4); a directory bind respects the lock but never counts.
    let counts_locally = matches!(path, directory::auth::LoginPath::Local);

    // ── Attempt budget: claimed before the password is checked ───────────
    //
    // Verifying first and counting afterwards let every request of a burst
    // read "not locked", queue at the hashing gate and have its guess verified:
    // the account locked at the fifth failure, and the rest of the burst was
    // still checked — the per-IP limit, not the policy, decided how many
    // passwords an attacker tried against one account. The claim is one
    // conditional UPDATE, so a request reaches the hash comparison only while
    // the account is unlocked and under its budget: at most
    // `max_login_attempts` passwords are verified per lockout window, however
    // many requests arrive and from however many addresses.
    let max_attempts = state.rt().max_login_attempts;
    let attempt: Option<i32> = sqlx::query_scalar(
        "UPDATE users \
         SET failed_login_attempts = failed_login_attempts + CASE WHEN $2 THEN 1 ELSE 0 END \
         WHERE id = $1 AND (locked_until IS NULL OR locked_until <= NOW()) \
         RETURNING failed_login_attempts",
    )
    .bind(user.id)
    .bind(counts_locally)
    .fetch_optional(&state.pool)
    .await?;
    let attempt = match attempt {
        Some(n) if !counts_locally || n as i64 <= max_attempts => n,
        // The lock turned the request away: nothing was checked.
        None => {
            return Err(AppError::unauthorized(
                refused_message(&state.pool, user.id).await?,
            ))
        }
        // Budget spent with no lock on the row — a threshold lowered while a
        // count was in progress. Lock now rather than strand the account.
        Some(_) => {
            lock_account(&state.pool, user.id, state.rt().lockout_minutes).await?;
            return Err(AppError::unauthorized(
                refused_message(&state.pool, user.id).await?,
            ));
        }
    };

    let credential = match path {
        directory::auth::LoginPath::Local => {
            let ok = !user.password_hash.is_empty()
                && verify_password_offloaded(&body.password, &user.password_hash).await?;
            if ok {
                directory::auth::Credential::Valid
            } else {
                directory::auth::Credential::Invalid {
                    counts_toward_lockout: true,
                }
            }
        }
        directory::auth::LoginPath::Ldap(target) => {
            directory::auth::verify(&target, &body.password).await
        }
    };

    let counts_toward_lockout = match credential {
        directory::auth::Credential::Valid => None,
        directory::auth::Credential::Invalid {
            counts_toward_lockout,
        } => Some(counts_toward_lockout),
        directory::auth::Credential::Unavailable {
            source_code,
            detail,
        } => {
            // D6: fail closed. The password is neither accepted nor rejected —
            // nobody could check it — so this must not look like a credential
            // failure, and there is no local fallback to slide into.
            crate::metrics::inc_directory_unavailable();
            audit_directory_login_failure(
                &state,
                &user,
                ip.clone(),
                crate::http::extract::user_agent(&headers),
                client_id.clone(),
                &source_code,
                &detail,
            )
            .await;
            return Err(AppError::unavailable("directory unavailable"));
        }
    };

    if let Some(counts_toward_lockout) = counts_toward_lockout {
        if counts_toward_lockout {
            crate::metrics::inc_login_failures();
        } else {
            // A directory rejection is counted on its own series, so "our
            // verifier rejected this" and "the directory rejected this" can be
            // told apart on a dashboard (§8.4).
            crate::metrics::inc_directory_login_failures();
        }
        record_login_failure(
            &state,
            &user,
            ip.clone(),
            crate::http::extract::user_agent(&headers),
            client_id.clone(),
        )
        .await?;

        if !counts_toward_lockout {
            // §8.4: the rejection is recorded (above) but not charged against the
            // local counter, because the directory's own lockout policy owns it.
            return Err(AppError::unauthorized(LOGIN_FAILED));
        }

        // The attempt was claimed before the password was checked, so the
        // counter already includes it; this only decides whether it was the
        // one that filled the budget. The budget-filling attempt gets the
        // ORDINARY failure: "account locked" is spoken only to someone who
        // already knows the address exists, and five generic failures answer
        // the existence probe without confirming it.
        if attempt as i64 >= max_attempts {
            lock_account(&state.pool, user.id, state.rt().lockout_minutes).await?;
            return Err(AppError::unauthorized(LOGIN_FAILED));
        }
        // The stamp used to move with the increment. Keep it moving on a
        // failure only, so that a successful sign-in does not read as an edit.
        sqlx::query("UPDATE users SET updated_at = NOW() WHERE id = $1")
            .bind(user.id)
            .execute(&state.pool)
            .await?;
        return Err(AppError::unauthorized(LOGIN_FAILED));
    }

    // The credential is correct, so the account-state gate can speak without
    // answering questions for someone who has not proved they own the account.
    if user.status != "active" {
        return Err(AppError::unauthorized("account disabled"));
    }

    // The claim above admitted this attempt only because the account was
    // unlocked, so the lock needs no second look here. A lock set by a
    // *concurrent* failure in between is cleared with the counter: the password
    // was right and the attempt was inside the budget.
    sqlx::query("UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = $1")
        .bind(user.id)
        .execute(&state.pool)
        .await?;

    begin_login_mfa_flow(
        &state,
        jar,
        user,
        ip,
        crate::http::extract::user_agent(&headers),
        client_id,
        crate::admission::via::PASSWORD,
    )
    .await
}

/// One message for every credential-stage failure. The unknown-address text
/// used to differ from the wrong-password text ("email/username" versus
/// "email"), which alone answered "does this account exist?".
const LOGIN_FAILED: &str = "invalid email or password";

/// Sets the lockout that ends a run of failures, and restarts the counter.
async fn lock_account(pool: &sqlx::PgPool, user_id: Uuid, minutes: i64) -> AppResult<()> {
    let until = Utc::now() + Duration::minutes(minutes);
    sqlx::query(
        "UPDATE users SET failed_login_attempts = 0, locked_until = $2, updated_at = NOW() WHERE id = $1",
    )
    .bind(user_id)
    .bind(until)
    .execute(pool)
    .await?;
    Ok(())
}

/// The answer to a request the lock turned away: the wait, rounded up, as it
/// was always reported after a correct password. Nothing was checked, so a row
/// that is no longer locked by the time of this read gets the ordinary failure.
async fn refused_message(pool: &sqlx::PgPool, user_id: Uuid) -> AppResult<String> {
    let locked_until = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT locked_until FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .flatten();
    Ok(match locked_until.filter(|t| *t > Utc::now()) {
        Some(until) => {
            let secs = (until - Utc::now()).num_seconds().max(1);
            let mins = (secs as f64 / 60.0).ceil() as i64;
            format!("account locked, try again in ~{mins} minute(s)")
        }
        None => LOGIN_FAILED.to_string(),
    })
}

async fn record_login_failure(
    state: &AppState,
    user: &User,
    ip: Option<String>,
    user_agent: Option<String>,
    client_id: Option<String>,
) -> AppResult<()> {
    record(
        state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "auth.login_failed",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({}),
            ip,
            user_agent,
            client_id,
        },
    )
    .await;
    Ok(())
}

/// Records that a login could not be attempted because the owning directory was
/// unreachable (§8.3).
///
/// Separate from `auth.login_failed` on purpose: a rejected password and an
/// outage have completely different responses, and an operator debugging "nobody
/// can log in" must be able to tell them apart with one query. The credential is
/// never included — the event exists to show the outage, not the attempt.
#[allow(clippy::too_many_arguments)]
async fn audit_directory_login_failure(
    state: &AppState,
    user: &User,
    ip: Option<String>,
    user_agent: Option<String>,
    client_id: Option<String>,
    source_code: &str,
    detail: &str,
) {
    record(
        state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "auth.directory_unavailable",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "source": source_code, "error": detail }),
            ip,
            user_agent,
            client_id,
        },
    )
    .await;
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
) -> AppResult<impl IntoResponse> {
    if let Some(token) = cookie_value(&headers, SESSION_COOKIE) {
        // Notify RPs before the row is gone: they key off the subject. The
        // outbox insert is durable, so awaiting it before the delete means a
        // crash cannot leave the notification unsaved.
        if let Some(user) =
            crate::auth::session::user_from_session_token(&state.pool, &token).await?
        {
            crate::oidc::fire_backchannel_logout(&state, user.id).await;
        }
        destroy_session(&state.pool, &token).await?;
    }
    let jar = jar.add(clear_session_cookie(
        state.cookie_secure(),
        Some(state.cookie_domain_str().as_str()),
    ));
    Ok((jar, Json(json!({ "ok": true }))))
}

async fn me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    // Unrestricted on purpose: this is the identity read the UI needs to
    // render the forced-password-change state and route the user to the one
    // endpoint (the change below) that can clear it.
    let user = current_user_unrestricted(&state, &headers).await?;
    Ok(Json(json!({ "user": PublicUser::from(user) })))
}

async fn list_my_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let user = current_user(&state, &headers).await?;
    let sessions = list_sessions(&state.pool, user.id).await?;
    let current_id = match cookie_value(&headers, SESSION_COOKIE) {
        Some(t) => session_id_for_token(&state.pool, &t).await?,
        None => None,
    };
    Ok(Json(json!({
        "sessions": sessions,
        "current_session_id": current_id,
    })))
}

async fn revoke_my_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let user = current_user(&state, &headers).await?;
    let current_id = match cookie_value(&headers, SESSION_COOKIE) {
        Some(t) => session_id_for_token(&state.pool, &t).await?,
        None => None,
    };
    if Some(id) == current_id {
        return Err(AppError::bad_request(
            "cannot revoke your current session; use log out instead",
        ));
    }
    if !revoke_session_by_id(&state.pool, user.id, id).await? {
        return Err(AppError::NotFound("session not found".into()));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn revoke_my_other_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let user = current_user(&state, &headers).await?;
    match cookie_value(&headers, SESSION_COOKIE) {
        Some(t) => {
            if let Some(current_id) = session_id_for_token(&state.pool, &t).await? {
                revoke_other_sessions(&state.pool, user.id, current_id).await?;
            }
        }
        None => {
            crate::auth::session::revoke_all_sessions_notifying(&state, user.id).await?;
        }
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, sqlx::FromRow)]
struct MyConsent {
    client_id: String,
    scopes: String,
    granted_at: DateTime<Utc>,
}

#[derive(Debug, sqlx::FromRow, serde::Serialize)]
struct MyActivityRow {
    id: Uuid,
    action: String,
    resource_type: String,
    resource_id: Option<String>,
    detail: Value,
    ip: Option<String>,
    browser: Option<String>,
    os: Option<String>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, serde::Deserialize)]
struct ActivityQuery {
    page: Option<i64>,
    page_size: Option<i64>,
}

/// Current user's own audit trail — login history plus account/security actions.
/// Available to every authenticated role (self-service, not staff-scoped).
async fn my_activity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ActivityQuery>,
) -> AppResult<Json<Value>> {
    let user = current_user(&state, &headers).await?;

    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1)
        .checked_mul(page_size)
        .ok_or_else(|| AppError::bad_request("page is out of range"))?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE actor_user_id = $1")
        .bind(user.id)
        .fetch_one(&state.pool)
        .await?;

    let items = sqlx::query_as::<_, MyActivityRow>(
        r#"
        SELECT id, action, resource_type, resource_id, detail, ip, browser, os, created_at
        FROM audit_logs
        WHERE actor_user_id = $1
        ORDER BY created_at DESC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(user.id)
    .bind(page_size)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    // Security summary backing the header cards (self-service, distinct from the
    // global Overview snapshot).
    let last_login = sqlx::query_as::<
        _,
        (
            Option<String>,
            Option<String>,
            Option<String>,
            DateTime<Utc>,
        ),
    >(
        "SELECT ip, browser, os, created_at FROM audit_logs \
         WHERE actor_user_id = $1 AND action = 'auth.login' \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(user.id)
    .fetch_optional(&state.pool)
    .await?;

    let active_sessions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions WHERE user_id = $1 AND expires_at > NOW()",
    )
    .bind(user.id)
    .fetch_one(&state.pool)
    .await?;

    let passkey_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = $1")
            .bind(user.id)
            .fetch_one(&state.pool)
            .await?;

    let consent_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM oauth_consents WHERE user_id = $1")
            .bind(user.id)
            .fetch_one(&state.pool)
            .await?;

    Ok(Json(json!({
        "summary": {
            "last_login": last_login.map(|(ip, browser, os, at)| json!({
                "ip": ip,
                "browser": browser,
                "os": os,
                "at": at,
            })),
            "active_sessions": active_sessions,
            "totp_enabled": user.totp_enabled,
            "passkey_count": passkey_count,
            "consent_count": consent_count,
        },
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })))
}

async fn list_my_consents(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let user = current_user(&state, &headers).await?;
    let rows = sqlx::query_as::<_, MyConsent>(
        r#"
        SELECT client_id, scopes, granted_at
        FROM oauth_consents
        WHERE user_id = $1
        ORDER BY granted_at DESC
        "#,
    )
    .bind(user.id)
    .fetch_all(&state.pool)
    .await?;

    let consents: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "client_id": r.client_id,
                "scopes": r.scopes.split_whitespace().collect::<Vec<_>>(),
                "granted_at": r.granted_at,
            })
        })
        .collect();

    Ok(Json(json!({ "consents": consents })))
}

async fn revoke_my_consent(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(client_id): Path<String>,
) -> AppResult<Json<Value>> {
    let user = current_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let res = sqlx::query("DELETE FROM oauth_consents WHERE user_id = $1 AND client_id = $2")
        .bind(user.id)
        .bind(&client_id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("consent not found".into()));
    }

    // Also revoke any outstanding refresh tokens so the client can no longer
    // refresh on the user's behalf once consent is withdrawn.
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = NOW() \
         WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL",
    )
    .bind(user.id)
    .bind(&client_id)
    .execute(&state.pool)
    .await?;

    record(
        &state,
        AuditEvent {
            actor: Some(user),
            action: "oauth.consent_revoke",
            resource_type: "client",
            resource_id: Some(client_id),
            detail: json!({}),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
struct UpdateMeBody {
    display_name: Option<String>,
    phone: Option<String>,
}

async fn update_me(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<UpdateMeBody>,
) -> AppResult<Json<serde_json::Value>> {
    let user = current_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let display_name = body
        .display_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::bad_request("display_name required"))?;

    // Same ownership rule as the admin path: a directory- or SCIM-managed
    // display name is not the account holder's to edit locally. Without this
    // the profile form was a way around the restriction, and the edit survived
    // only until the next sync overwrote it.
    if display_name != user.display_name {
        if let Some(authority) = crate::authority::managing_authority(&state.pool, user.id).await? {
            if let Some(msg) = authority.write_error("display_name") {
                return Err(AppError::forbidden(msg));
            }
        }
    }

    let phone = if body.phone.is_some() {
        crate::admin::normalize_phone(body.phone)?
    } else {
        user.phone.clone()
    };
    if let Some(p) = &phone {
        if user.phone.as_deref() != Some(p.as_str())
            && crate::admin::phone_exists(&state.pool, p, Some(user.id)).await?
        {
            return Err(AppError::bad_request("phone already exists"));
        }
    }

    let updated = sqlx::query_as::<_, crate::models::User>(&format!(
        r#"
        UPDATE users SET display_name = $2, phone = $3, updated_at = NOW()
        WHERE id = $1
        RETURNING {USER_COLS}
        "#
    ))
    .bind(user.id)
    .bind(&display_name)
    .bind(&phone)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(db) if db.constraint() == Some("users_phone_key") => {
            AppError::bad_request("phone already exists")
        }
        other => AppError::from(other),
    })?;

    record(
        &state,
        AuditEvent {
            actor: Some(user),
            action: "me.profile_update",
            resource_type: "user",
            resource_id: Some(updated.id.to_string()),
            detail: json!({ "display_name": display_name }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(json!({ "user": PublicUser::from(updated) })))
}

#[derive(Debug, Deserialize)]
struct ChangePasswordBody {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<ChangePasswordBody>,
) -> AppResult<Json<serde_json::Value>> {
    // Unrestricted on purpose: this endpoint is what clears a pending
    // `must_change_password`, so it cannot sit behind the gate it exists to
    // lift (the current-password check is its own authentication).
    let user = current_user_unrestricted(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    // SSO-JIT and directory-provisioned accounts have no local password, so
    // there is nothing to verify: parsing the empty hash surfaced as a 500.
    // Their credential lives upstream (or arrives by email reset).
    if user.password_hash.is_empty() {
        return Err(AppError::bad_request(
            "this account has no local password; set one through the password reset flow \
             or your SSO provider",
        ));
    }
    if !verify_password_offloaded(&body.current_password, &user.password_hash).await? {
        return Err(AppError::unauthorized("current password is incorrect"));
    }
    set_user_password(
        &state.pool,
        user.id,
        &body.new_password,
        state.rt().password_min_length,
        state.rt().password_history_size,
    )
    .await?;

    // A new password retires the credentials the old one authorized. The
    // scenario this endpoint exists for is "the old one may be compromised",
    // so every other session dies — the current one stays, because the user is
    // using it right now — and the refresh tokens delegated to OAuth clients
    // die with them: they outlive passwords unless revoked explicitly.
    let session_id = match cookie_value(&headers, SESSION_COOKIE) {
        Some(token) => session_id_for_token(&state.pool, &token).await?,
        None => None,
    };
    let revoked_sessions = match session_id {
        Some(id) => revoke_other_sessions(&state.pool, user.id, id).await?,
        None => crate::auth::session::revoke_all_sessions_notifying(&state, user.id).await?,
    };
    let revoked_tokens = crate::oidc::revoke_refresh_tokens_for_user(&state.pool, user.id).await?;
    // Admin API tokens are standing credentials the old password authorized:
    // the scenario here is "the old one may be compromised", and a PAT that
    // outlives the change is a back door with no login at all. The current
    // browser session stays, so re-minting is one Settings visit away.
    crate::auth::session::revoke_pat_tokens(&state.pool, user.id).await;

    record(
        &state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "auth.password_change",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({
                "revoked_sessions": revoked_sessions,
                "revoked_refresh_tokens": revoked_tokens,
            }),
            ip: ip.clone(),
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    // A password change is the moment old credentials stop working; the owner
    // is told so a change they did not make is visible at once.
    crate::notify::dispatch(
        &state,
        "password_change",
        Some(user.id),
        Some(user.id),
        Email::new("Your Signet password was changed", Audience::Account)
            .lead("The password of your account was changed.")
            .fact("Account", &user.email)
            .fact("When", now_line())
            .fact("Signed-out sessions", revoked_sessions.to_string())
            .advice("If this was not you, reset your password from the sign-in page immediately."),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

// ── Self-service email change (with verification) ────────────────────────

#[derive(Debug, Deserialize)]
struct EmailChangeBody {
    new_email: String,
    /// Step-up: changing the login email is the recovery channel move, so the
    /// account confirms its current credential (password for local accounts;
    /// TOTP for passwordless accounts that enrolled it). Absent is accepted
    /// only for accounts with neither factor.
    #[serde(default)]
    current_password: Option<String>,
    #[serde(default)]
    totp_code: Option<String>,
}

/// Requests a change of the account's email: a verification link is delivered
/// to the **new** address (proving ownership) and applied when visited.
///
/// The admission allowlist gates the *new* address here — moving to an
/// excluded domain would lock the user out at next sign-in. Existing sessions
/// survive until the change is confirmed, then die with the rest (an email is
/// a recovery channel; changing it retires what it protects).
async fn email_change_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<EmailChangeBody>,
) -> AppResult<impl IntoResponse> {
    let user = current_user(&state, &headers).await?;
    let new_email = body.new_email.trim().to_lowercase();
    if new_email.is_empty() || !new_email.contains('@') {
        return Err(AppError::bad_request("invalid email"));
    }
    if new_email == user.email {
        return Err(AppError::bad_request("that is already your email"));
    }
    if !user.email_verified {
        return Err(AppError::forbidden(
            "your current email is not verified; contact an administrator first",
        ));
    }
    // Step-up: the login email is the recovery channel, so moving it requires
    // proving the current credential. Local accounts verify their password;
    // passwordless TOTP accounts verify a code; an account with neither has
    // no step-up credential and proceeds on its session.
    if !user.password_hash.is_empty() {
        let pw = body
            .current_password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                AppError::unauthorized("confirm your current password to change your email")
            })?;
        if !verify_password_offloaded(pw, &user.password_hash).await? {
            return Err(AppError::unauthorized("current password is incorrect"));
        }
    } else if user.totp_enabled {
        let code = body
            .totp_code
            .as_deref()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| AppError::unauthorized("enter a TOTP code to change your email"))?;
        let secret = user
            .totp_secret
            .as_deref()
            .ok_or_else(|| AppError::bad_request("totp not configured"))?;
        let secret = crate::mfa::decrypt_totp_secret(&state, secret);
        if !crate::mfa::verify_totp_code(&secret, code)? {
            return Err(AppError::unauthorized("invalid TOTP code"));
        }
    }
    // Same gate as admin moves: an excluded domain is a dead end for the user.
    crate::admission::ensure_provision_allowed(
        &state,
        &new_email,
        crate::admission::via::ADMIN,
        crate::http::extract::user_agent(&headers),
        None,
    )
    .await?;
    let exists: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1 OR username = $1")
            .bind(&new_email)
            .fetch_one(&state.pool)
            .await?;
    if exists > 0 {
        return Err(AppError::bad_request("email already exists"));
    }

    let token = random_token(32);
    let token_hash = sha256_hex(&token);
    sqlx::query("DELETE FROM email_change_tokens WHERE user_id = $1")
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    sqlx::query(
        r#"
        INSERT INTO email_change_tokens (id, user_id, token_hash, new_email, expires_at)
        VALUES ($1, $2, $3, $4, NOW() + INTERVAL '30 minutes')
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(user.id)
    .bind(&token_hash)
    .bind(&new_email)
    .execute(&state.pool)
    .await?;

    let link = format!(
        "{}/api/v1/me/email/confirm?token={token}",
        state.public_base()
    );
    crate::outbox::enqueue_email(
        &state,
        &new_email,
        "Signet email change",
        &format!(
            "A change of the email address for {} was requested. Confirm it here:\n\n{link}\n\nExpires in 30 minutes. If this was not you, ignore this message.",
            user.email
        ),
        state.config.dev_log_links,
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "email change enqueue failed");
        AppError::upstream("the verification email could not be queued; try again later")
    })?;

    Ok(Json(json!({ "ok": true })))
}

/// The verification link target. GET because the user clicks it in a mail
/// client; single-use via the atomic consume, like the reset flow.
async fn email_change_confirm(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> AppResult<impl IntoResponse> {
    let Some(token) = q.get("token") else {
        return Err(AppError::bad_request("missing token"));
    };
    let token_hash = sha256_hex(token);
    // Consume first: two clicks must not both apply, and the address is
    // validated after the claim for the same reason as the reset flow.
    let row: Option<(Uuid, String)> = sqlx::query_as(
        r#"
        UPDATE email_change_tokens SET consumed_at = NOW()
        WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > NOW()
        RETURNING user_id, new_email
        "#,
    )
    .bind(token_hash)
    .fetch_optional(&state.pool)
    .await?;
    let Some((user_id, new_email)) = row else {
        return Ok(confirm_redirect(&state, EmailChangeOutcome::Expired));
    };

    // The address may have been taken between request and confirmation.
    let exists: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1 OR username = $1")
            .bind(&new_email)
            .fetch_one(&state.pool)
            .await?;
    if exists > 0 {
        return Ok(confirm_redirect(&state, EmailChangeOutcome::Taken));
    }

    // The old address is captured before the move: it is the one mailbox the
    // (possibly hijacked) requester provably does NOT control, so the notice
    // goes there while the confirmation went to the new one.
    let old_email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.pool)
        .await
        .map_err(|_| AppError::bad_request("invalid or expired reset token"))?;

    let updated = sqlx::query_as::<_, crate::models::User>(&format!(
        r#"
        UPDATE users SET email = $2, email_verified = TRUE, updated_at = NOW()
        WHERE id = $1
        RETURNING {USER_COLS}
        "#
    ))
    .bind(user_id)
    .bind(&new_email)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(db) if db.constraint() == Some("users_email_key") => {
            AppError::bad_request("email already exists")
        }
        other => AppError::from(other),
    })?;

    // The email is a recovery channel; changing it retires what it authorized.
    revoke_all_sessions(&state.pool, user_id).await?;
    crate::oidc::revoke_refresh_tokens_for_user(&state.pool, user_id).await?;
    crate::auth::session::revoke_pat_tokens(&state.pool, user_id).await;
    crate::oidc::fire_backchannel_logout(&state, user_id).await;

    // The old address learns about the move: it is the notification channel a
    // hijacker cannot intercept, and it is how the real owner discovers the
    // change without watching the dashboard. Addressed to the OLD mailbox, so
    // it bypasses the dispatcher's account lookup (which reads the new one).
    if crate::email::configured(&state).await {
        let _ = crate::outbox::enqueue_email(
            &state,
            &old_email,
            "Your Signet email address was changed",
            &Email::new(
                "Your Signet email address was changed",
                crate::notify::catalog::Audience::Account,
            )
            .lead("The login address of your account was changed.")
            .fact("Previous address", &old_email)
            .fact("New address", &new_email)
            .fact("When", crate::notify::composer::now_line())
            .advice(
                "All sessions were signed out. If this was not you, contact your \
                 administrator immediately - the account's recovery channel has moved.",
            )
            .render(),
            state.config.dev_log_links,
        )
        .await;
    }

    record(
        &state,
        AuditEvent {
            actor: Some(updated.clone()),
            action: "me.email_change",
            resource_type: "user",
            resource_id: Some(updated.id.to_string()),
            detail: json!({ "new_email": new_email }),
            ip: Some(client_ip(&headers, Some(addr)).unwrap_or_default()).filter(|s| !s.is_empty()),
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    tracing::info!(user_id = %user_id, %new_email, "email changed via verified link");

    // The confirm link is clicked in a mail client — a 302 to the dashboard
    // with a query flag beats a raw JSON document.
    Ok(confirm_redirect(&state, EmailChangeOutcome::Applied))
}

enum EmailChangeOutcome {
    Applied,
    Expired,
    Taken,
}

fn confirm_redirect(state: &AppState, outcome: EmailChangeOutcome) -> axum::response::Response {
    // Relative target: the confirm link is on this very origin.
    let _ = state;
    let target = match outcome {
        EmailChangeOutcome::Applied => "/settings?email_changed=1",
        EmailChangeOutcome::Expired => "/settings?email_error=expired",
        EmailChangeOutcome::Taken => "/settings?email_error=taken",
    };
    axum::response::Redirect::temporary(target).into_response()
}
