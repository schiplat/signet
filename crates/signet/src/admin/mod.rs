mod clients;
pub mod identity;

use crate::audit::{record, AuditEvent};
use crate::auth::current_user;
use crate::auth::password::{
    hash_password_offloaded, record_password_history, set_user_password, validate_password_strength,
};
use crate::crypto::util::{random_token, sha256_hex};
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::models::{
    insert_user, normalize_username, status_from_flags, user_by_id, NewUser, PublicUser, User,
    USER_COLS,
};
use crate::roles::{require_admin_role, require_staff, Role};
use crate::state::AppState;
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashSet;
use std::net::SocketAddr;
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/stats", get(stats))
        .route("/admin/stats/failed-logins", get(failed_login_stats))
        .route("/admin/stats/security", get(security_stats))
        .route("/admin/stats/security/detail", get(security_detail))
        .route("/admin/users", get(list_users).post(create_user))
        .route("/admin/users/import", post(import_users))
        .route("/admin/users/export", get(export_users))
        .route("/admin/users/email-check", get(check_email))
        .route("/admin/users/username-check", get(check_username))
        .route("/admin/users/phone-check", get(check_phone))
        .route("/admin/users/batch-disable", post(batch_disable_users))
        .route("/admin/users/{id}", put(update_user).delete(delete_user))
        .route("/admin/users/{id}/disable", post(disable_user))
        .route("/admin/users/{id}/enable", post(enable_user))
        .route(
            "/admin/users/{id}/password-reset",
            post(trigger_password_reset),
        )
        .route(
            "/admin/users/{id}/sessions/revoke",
            post(revoke_user_sessions),
        )
        .route("/admin/users/{id}/sessions", get(get_user_sessions))
        .route(
            "/admin/users/{id}/sessions/{sid}",
            delete(revoke_user_session),
        )
        .route("/admin/users/{id}/apps", get(list_user_apps))
        .route("/admin/users/{id}/identities", get(get_user_identities))
        .route(
            "/admin/users/{id}/identities/{provider_code}",
            delete(force_unlink_identity),
        )
        .route(
            "/admin/users/{id}/apps/{client_id}",
            delete(revoke_user_app),
        )
        .route("/admin/integrations", get(integrations))
        .merge(identity::router())
        .route(
            "/admin/scim/token",
            post(scim_generate_token).delete(scim_revoke_token),
        )
        .route("/admin/tokens", get(list_api_tokens).post(create_api_token))
        .route(
            "/admin/tokens/{id}",
            axum::routing::delete(revoke_api_token),
        )
        .merge(clients::router())
}

async fn integrations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let _ = require_admin_user(&state, &headers).await?;
    let scim_configured: bool = scim_token_configured(&state.pool).await?;
    let base = state.public_base();
    // Derived from the effective issuer, same as Settings -> Server identity:
    // there is no separately configurable relying party.
    let (rp_id, rp_origin) = crate::settings::effective_webauthn(&state.issuer());
    Ok(Json(json!({
        "scim": {
            "enabled": scim_configured,
            "base_url": format!("{base}/scim/v2"),
            "token_configured": scim_configured,
        },
        "webauthn": { "rp_id": rp_id, "rp_origin": rp_origin },
    })))
}

async fn scim_token_configured(pool: &sqlx::PgPool) -> AppResult<bool> {
    let stored: Option<String> =
        sqlx::query_scalar("SELECT token_hash FROM scim_config WHERE id = TRUE")
            .fetch_optional(pool)
            .await?
            .flatten();
    Ok(stored.is_some())
}

/// Generate (or rotate) the SCIM bearer token. Plaintext is returned exactly once.
async fn scim_generate_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let plaintext = random_token(32);
    let hash = sha256_hex(&plaintext);

    sqlx::query(
        r#"
        INSERT INTO scim_config (id, token_hash, updated_at) VALUES (TRUE, $1, NOW())
        ON CONFLICT (id) DO UPDATE SET token_hash = EXCLUDED.token_hash, updated_at = NOW()
        "#,
    )
    .bind(&hash)
    .execute(&state.pool)
    .await?;

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "scim.token_rotate",
            resource_type: "scim",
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
        "scim_token_rotate",
        None,
        Some(actor.id),
        crate::notify::events::admin_action("SCIM token rotated", &actor.email, &[]),
    )
    .await;

    Ok(Json(json!({ "token": plaintext })))
}

/// Revoke the SCIM bearer token (disables the SCIM API until a new one is issued).
async fn scim_revoke_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    sqlx::query("UPDATE scim_config SET token_hash = NULL, updated_at = NOW() WHERE id = TRUE")
        .execute(&state.pool)
        .await?;

    // Revoking retires the IdP's authority, so the disable claims it was holding
    // go with it. Left in place they would outlive their author: an admin enable
    // cannot override an upstream claim, so those accounts would have no way
    // back. Rotating the token (`POST` on the same route) keeps a token and
    // deliberately does *not* come through here — the IdP is still pushing.
    let released = crate::authority::release_dead_authority_claims(&state.pool).await?;
    if released > 0 {
        tracing::info!(released, "released disable claims of a revoked authority");
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "scim.token_revoke",
            resource_type: "scim",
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
        "scim_token_revoke",
        None,
        Some(actor.id),
        crate::notify::events::admin_action(
            "SCIM token revoked",
            &actor.email,
            &[("Disable claims released", released.to_string())],
        ),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

// --- Admin API machine credentials (PAT) ---
//
// Bearer tokens that let automation call this API without a browser session.
// A token carries no authority of its own: every call resolves its owning
// user and applies their *current* role and status, so demoting or disabling
// an admin retires their tokens on the next request. The plaintext is shown
// once at creation; only the SHA-256 digest is stored.

#[derive(Debug, sqlx::FromRow, serde::Serialize)]
struct AdminApiTokenRow {
    id: Uuid,
    name: String,
    user_email: String,
    created_at: chrono::DateTime<chrono::Utc>,
    last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Deserialize)]
struct CreateApiTokenBody {
    name: String,
    /// Optional lifetime in days; absent means the token never expires.
    #[serde(default)]
    expires_in_days: Option<i64>,
}

async fn list_api_tokens(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    require_admin_user(&state, &headers).await?;
    let rows: Vec<AdminApiTokenRow> = sqlx::query_as(
        r#"
        SELECT t.id, t.name, u.email AS user_email, t.created_at,
               t.last_used_at, t.expires_at, t.revoked_at
        FROM admin_api_tokens t
        JOIN users u ON u.id = t.user_id
        ORDER BY t.created_at DESC
        "#,
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({ "tokens": rows })))
}

async fn create_api_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<CreateApiTokenBody>,
) -> AppResult<Json<Value>> {
    // A token cannot mint tokens: the routes accept `Authorization: Bearer`
    // only from admin API tokens, so a Bearer here means the caller IS a PAT —
    // and a PAT that could issue fresh PATs would outlive its own revocation.
    // Token creation is a signed-in, interactive action.
    if headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().starts_with("Bearer "))
    {
        return Err(AppError::forbidden(
            "an API token cannot create API tokens; sign in to the dashboard and create it from the session",
        ));
    }
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let name = body.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::bad_request("name must be 1-100 characters"));
    }
    // A bounded default: a token that never expires turns a leaked PAT into a
    // permanent back door, and nobody rotates what has no deadline.
    let expires_in_days = body.expires_in_days.unwrap_or(90);
    if !(1..=3650).contains(&expires_in_days) {
        return Err(AppError::bad_request(
            "expires_in_days must be between 1 and 3650",
        ));
    }
    let expires_at = chrono::Utc::now() + chrono::Duration::days(expires_in_days);

    let plaintext = format!("sgn_pat_{}", random_token(32));
    let hash = sha256_hex(&plaintext);
    let id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO admin_api_tokens (id, user_id, name, token_hash, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(id)
    .bind(actor.id)
    .bind(name)
    .bind(&hash)
    .bind(expires_at)
    .execute(&state.pool)
    .await?;

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "api_token.create",
            resource_type: "api_token",
            resource_id: Some(id.to_string()),
            detail: json!({ "name": name, "expires_at": expires_at }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    // The plaintext token is shown once, to the actor. The account's address is
    // told a standing credential now exists — that is the copy a hijacker
    // cannot intercept.
    crate::notify::dispatch(
        &state,
        "api_token_create",
        Some(actor.id),
        Some(actor.id),
        crate::notify::events::api_token_created(&actor.email, name, &expires_at.to_rfc3339()),
    )
    .await;

    Ok(Json(json!({ "id": id, "token": plaintext })))
}

async fn revoke_api_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let res = sqlx::query("UPDATE admin_api_tokens SET revoked_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("token not found"));
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "api_token.revoke",
            resource_type: "api_token",
            resource_id: Some(id.to_string()),
            detail: json!({}),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

/// Resolves the request's principal: a session cookie for browsers, or an
/// `Authorization: Bearer` admin API token for automation. Both paths apply
/// the same gates — owner active, not in must-change-password — and the
/// `require_*` role checks on top stay unchanged, so a token's power is
/// always exactly its owner's current role. A presented-but-invalid bearer
/// fails the request rather than falling back to the cookie channel.
async fn resolve_principal(state: &AppState, headers: &HeaderMap) -> AppResult<User> {
    if let Some(token) = crate::auth::session::bearer_token(headers) {
        let user = crate::auth::session::user_from_api_token(&state.pool, token)
            .await?
            .ok_or_else(|| AppError::unauthorized("invalid or expired API token"))?;
        if user.must_change_password {
            return Err(AppError::forbidden("password change required"));
        }
        return Ok(user);
    }
    current_user(state, headers).await
}

pub(crate) async fn require_staff_user(state: &AppState, headers: &HeaderMap) -> AppResult<User> {
    let user = resolve_principal(state, headers).await?;
    require_staff(&user)?;
    Ok(user)
}

pub(crate) async fn require_admin_user(state: &AppState, headers: &HeaderMap) -> AppResult<User> {
    let user = resolve_principal(state, headers).await?;
    require_admin_role(&user)?;
    Ok(user)
}

/// The counters the overview page opens with, read in one round trip.
///
/// Six separate `COUNT(*)` queries used to be issued for `users` and two more
/// for `client_apps`. They are near-free to compute but not free to *ask for*:
/// the dashboard pays the sum of the round trips on every visit, and a remote
/// database makes that tens of milliseconds of nothing.
#[derive(Debug, sqlx::FromRow)]
struct DashboardCounts {
    users_total: i64,
    users_active: i64,
    users_disabled: i64,
    users_admin: i64,
    users_manager: i64,
    clients_total: i64,
    clients_enabled: i64,
}

/// The six login counters, from one scan instead of six.
///
/// The three `COUNT(DISTINCT actor_user_id)` variants are the reason this is
/// worth doing as one query rather than a `try_join!`: they are the expensive
/// part, and six separate queries scan the same 30 days six times over.
#[derive(Debug, sqlx::FromRow)]
struct LoginCounts {
    logins_24h: i64,
    logins_7d: i64,
    logins_30d: i64,
    unique_users_24h: i64,
    unique_users_7d: i64,
    unique_users_30d: i64,
}

#[derive(Debug, sqlx::FromRow, serde::Serialize)]
struct RecentLogin {
    actor_email: Option<String>,
    ip: Option<String>,
    browser: Option<String>,
    os: Option<String>,
    client_id: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, sqlx::FromRow, serde::Serialize)]
struct LoginTrendPoint {
    day: chrono::NaiveDate,
    /// Calendar-day login count (≈ 24h bucket).
    logins_1d: i64,
    /// Rolling sum of the last 7 calendar days ending on `day`.
    logins_7d: i64,
    /// Rolling sum of the last 30 calendar days ending on `day`.
    logins_30d: i64,
}

/// One hourly point of the last 24 hours (`hour` = UTC hour start).
#[derive(Debug, sqlx::FromRow, serde::Serialize)]
struct LoginTrendHourPoint {
    hour: chrono::NaiveDateTime,
    logins: i64,
}

#[derive(Debug, serde::Serialize)]
struct AdminStats {
    users_total: i64,
    users_active: i64,
    users_disabled: i64,
    users_admin: i64,
    users_manager: i64,
    clients_total: i64,
    clients_enabled: i64,
    logins_24h: i64,
    logins_7d: i64,
    logins_30d: i64,
    unique_users_24h: i64,
    unique_users_7d: i64,
    unique_users_30d: i64,
    /// Last 30 days; three overlaid series (1d / 7d rolling / 30d rolling).
    login_trend: Vec<LoginTrendPoint>,
    /// Last 24 hours, one point per hour (for the default chart range).
    login_trend_24h: Vec<LoginTrendHourPoint>,
    /// Recent successful logins across all users (7 days).
    recent_logins: Vec<RecentLogin>,
    /// Per-app login aggregates over the last 30 days (Top 10).
    by_client: Vec<ClientUsage>,
    /// Browser distribution of logins over the last 30 days.
    browsers: Vec<NameCount>,
    /// OS distribution of logins over the last 30 days.
    oses: Vec<NameCount>,
    /// Echoes the requested scope so the UI can confirm what was filtered.
    scope: StatsScope,
}

#[derive(Debug, serde::Serialize)]
struct StatsScope {
    /// `None` = global (all apps).
    client_id: Option<String>,
}

#[derive(Debug, sqlx::FromRow, serde::Serialize)]
struct ClientUsage {
    /// OAuth client identifier; `(direct)` = sign-ins without app context.
    client_id: String,
    logins_24h: i64,
    logins_7d: i64,
    logins_30d: i64,
    unique_users_30d: i64,
}

#[derive(Debug, sqlx::FromRow, serde::Serialize)]
struct NameCount {
    name: String,
    count: i64,
}

#[derive(Debug, Deserialize)]
struct StatsQuery {
    client_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FailedLoginsQuery {
    /// Aggregation window in hours, 1-720. Default 24.
    window_hours: Option<i32>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
struct FailedLoginAccount {
    actor_user_id: Option<Uuid>,
    actor_email: Option<String>,
    attempts: i64,
    distinct_ips: i64,
    last_ip: Option<String>,
    last_seen: DateTime<Utc>,
}

/// The failed-sign-in aggregation behind the Overview card: which accounts
/// absorbed rejected passwords in the window, how many attempts, from how
/// many distinct addresses. `auth.login_failed` already records every
/// rejection with IP and UA - this is the group-by over it.
async fn failed_login_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FailedLoginsQuery>,
) -> AppResult<Json<Value>> {
    require_staff_user(&state, &headers).await?;
    let window_hours = q.window_hours.unwrap_or(24).clamp(1, 720);

    let accounts: Vec<FailedLoginAccount> = sqlx::query_as(
        r#"
        SELECT actor_user_id,
               actor_email,
               COUNT(*)                          AS attempts,
               COUNT(DISTINCT ip)                AS distinct_ips,
               (ARRAY_AGG(ip ORDER BY created_at DESC))[1] AS last_ip,
               MAX(created_at)                   AS last_seen
        FROM audit_logs
        WHERE action = 'auth.login_failed'
          AND actor_user_id IS NOT NULL
          AND created_at > NOW() - make_interval(hours => $1::int)
        GROUP BY actor_user_id, actor_email
        ORDER BY attempts DESC, last_seen DESC
        LIMIT 10
        "#,
    )
    .bind(window_hours)
    .fetch_all(&state.pool)
    .await?;

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs \
         WHERE action = 'auth.login_failed' \
           AND actor_user_id IS NOT NULL \
           AND created_at > NOW() - make_interval(hours => $1::int)",
    )
    .bind(window_hours)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(json!({
        "window_hours": window_hours,
        "total": total,
        "accounts": accounts,
    })))
}

/// The security summary behind the Overview posture card: live counters plus
/// the policy switches that explain them, in one read-only response. Every
/// number is a plain COUNT over existing rows — nothing here is state the
/// caller could change, and nothing is expensive enough to need caching.
#[derive(Debug, Serialize)]
struct SecuritySummary {
    /// Rejected passwords in the last 7 days (every failed first factor).
    failed_logins_7d: i64,
    /// Accounts currently in a lockout window.
    locked_accounts: i64,
    /// Active accounts waiting on a forced password change (first login,
    /// administrative reset, or the max-age policy).
    must_change_password: i64,
    /// Active accounts with a second factor enrolled (TOTP or a passkey).
    mfa_enabled_users: i64,
    users_active: i64,
    /// Unexpired dashboard sessions.
    active_sessions: i64,
    mfa_required_global: bool,
    /// 0 = the password max-age policy is off.
    password_max_age_days: i64,
    captcha_enabled: bool,
    /// Hash-chain coverage (migration 054); `signet audit verify` is the
    /// verifier — this is just how much of the trail is chained right now.
    audit_chain_rows: i64,
    audit_chain_head_seq: Option<i64>,
}

async fn security_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<SecuritySummary>> {
    require_staff_user(&state, &headers).await?;

    // Users and sessions are independent scans; the login-failure and chain
    // counts scan audit_logs, so they run alongside them rather than serially.
    let (users, failed, sessions, chain) = tokio::try_join!(
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            r#"
            SELECT
                COUNT(*) FILTER (WHERE status = 'active') AS active,
                COUNT(*) FILTER (WHERE status = 'active' AND (
                    totp_enabled OR EXISTS (
                        SELECT 1 FROM webauthn_credentials w WHERE w.user_id = users.id
                    )
                )) AS mfa_enabled,
                COUNT(*) FILTER (WHERE status = 'active' AND must_change_password) AS must_change,
                COUNT(*) FILTER (
                    WHERE status = 'active' AND locked_until IS NOT NULL AND locked_until > NOW()
                ) AS locked
            FROM users
            "#,
        )
        .fetch_one(&state.pool),
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_logs \
             WHERE action = 'auth.login_failed' \
               AND created_at > NOW() - INTERVAL '7 days'",
        )
        .fetch_one(&state.pool),
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sessions WHERE expires_at > NOW()",)
            .fetch_one(&state.pool),
        sqlx::query_as::<_, (i64, Option<i64>)>(
            "SELECT COUNT(*), MAX(seq) FROM audit_logs WHERE row_hash IS NOT NULL",
        )
        .fetch_one(&state.pool),
    )?;
    let mfa_global = crate::mfa::global_mfa_required(&state.pool).await?;
    let (users_active, mfa_enabled_users, must_change_password, locked_accounts) = users;
    let (audit_chain_rows, audit_chain_head_seq) = chain;

    Ok(Json(SecuritySummary {
        failed_logins_7d: failed,
        locked_accounts,
        must_change_password,
        mfa_enabled_users,
        users_active,
        active_sessions: sessions,
        mfa_required_global: mfa_global,
        password_max_age_days: state.rt().password_max_age_days,
        captcha_enabled: crate::captcha::resolve(&state).await.is_some(),
        audit_chain_rows,
        audit_chain_head_seq,
    }))
}

/// The drill-down behind the posture tiles: `?kind=failed|locked|mfa|sessions`
/// returns the rows the matching counter counted, plus the true total.
///
/// The total is not decoration: the list is capped (`SECURITY_DETAIL_LIMIT`),
/// and a panel that says "first 200 rows" while the counter above says 12,400
/// reads as "there are 200" — the cap has to be visible as a fraction of the
/// real number, or the operator stops looking. One route rather than four: the
/// four lists share the "what does this number mean" shape (a title, rows, a
/// total, a way out), and the dashboard opens them in the same panel.
#[derive(Debug, Deserialize)]
struct SecurityDetailQuery {
    kind: String,
}

/// How many rows one drill-down answers with. Deliberately small enough to
/// paint instantly and large enough to cover the ordinary case; beyond it the
/// panel points at the list page that owns filtering and pagination.
const SECURITY_DETAIL_LIMIT: i64 = 200;

async fn security_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SecurityDetailQuery>,
) -> AppResult<Json<Value>> {
    require_staff_user(&state, &headers).await?;
    match q.kind.as_str() {
        "failed" => {
            // One statement with a window count: the same scan produces the
            // page and the total, so the two cannot disagree under concurrent
            // logins.
            type Counted = (Option<Uuid>, Option<String>, i64, String, i64);
            let rows: Vec<Counted> = sqlx::query_as(
                r#"
                SELECT actor_user_id, actor_email, COUNT(*) AS attempts,
                       MAX(created_at)::text AS last_seen,
                       COUNT(*) OVER () AS total
                FROM audit_logs
                WHERE action = 'auth.login_failed'
                  AND created_at > NOW() - INTERVAL '7 days'
                GROUP BY actor_user_id, actor_email
                ORDER BY attempts DESC, 4 DESC
                LIMIT $1
                "#,
            )
            .bind(SECURITY_DETAIL_LIMIT)
            .fetch_all(&state.pool)
            .await?;
            let total = rows.first().map(|r| r.4).unwrap_or(0);
            Ok(Json(json!({
                "kind": "failed",
                "title": "Failed sign-ins (7 days)",
                "total": total,
                "rows": rows.iter().map(|(id, email, attempts, last_seen, _)| json!({
                    "user_id": id,
                    "email": email,
                    "attempts": attempts,
                    "last_seen": last_seen,
                })).collect::<Vec<_>>(),
            })))
        }
        "locked" => {
            type Row = (Uuid, String, String, String, i64);
            let rows: Vec<Row> = sqlx::query_as(
                r#"
                SELECT id, email, role, locked_until::text,
                       COUNT(*) OVER () AS total
                FROM users
                WHERE status = 'active' AND locked_until IS NOT NULL AND locked_until > NOW()
                ORDER BY locked_until ASC
                LIMIT $1
                "#,
            )
            .bind(SECURITY_DETAIL_LIMIT)
            .fetch_all(&state.pool)
            .await?;
            let total = rows.first().map(|r| r.4).unwrap_or(0);
            Ok(Json(json!({
                "kind": "locked",
                "title": "Locked accounts",
                "total": total,
                "rows": rows.iter().map(|(id, email, role, until, _)| json!({
                    "user_id": id,
                    "email": email,
                    "role": role,
                    "locked_until": until,
                })).collect::<Vec<_>>(),
            })))
        }
        "mfa" => {
            // The complement of the coverage counter: active accounts without
            // a second factor, which is the list an operator would work down.
            type Row = (Uuid, String, String, i64);
            let rows: Vec<Row> = sqlx::query_as(
                r#"
                SELECT id, email, role, COUNT(*) OVER () AS total
                FROM users u
                WHERE status = 'active' AND NOT (
                    totp_enabled OR EXISTS (
                        SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id
                    )
                )
                ORDER BY email
                LIMIT $1
                "#,
            )
            .bind(SECURITY_DETAIL_LIMIT)
            .fetch_all(&state.pool)
            .await?;
            let total = rows.first().map(|r| r.3).unwrap_or(0);
            Ok(Json(json!({
                "kind": "mfa",
                "title": "Active accounts without a second factor",
                "total": total,
                "rows": rows.iter().map(|(id, email, role, _)| json!({
                    "user_id": id,
                    "email": email,
                    "role": role,
                })).collect::<Vec<_>>(),
            })))
        }
        "sessions" => {
            type Row = (Uuid, String, Option<String>, String, String, i64);
            let rows: Vec<Row> = sqlx::query_as(
                r#"
                SELECT s.id, u.email, s.ip, s.last_seen_at::text, s.expires_at::text,
                       COUNT(*) OVER () AS total
                FROM sessions s JOIN users u ON u.id = s.user_id
                WHERE s.expires_at > NOW()
                ORDER BY s.last_seen_at DESC
                LIMIT $1
                "#,
            )
            .bind(SECURITY_DETAIL_LIMIT)
            .fetch_all(&state.pool)
            .await?;
            let total = rows.first().map(|r| r.5).unwrap_or(0);
            Ok(Json(json!({
                "kind": "sessions",
                "title": "Active sessions",
                "total": total,
                "rows": rows.iter().map(|(sid, email, ip, last_seen, expires, _)| json!({
                    "session_id": sid,
                    "email": email,
                    "ip": ip,
                    "last_seen_at": last_seen,
                    "expires_at": expires,
                })).collect::<Vec<_>>(),
            })))
        }
        other => Err(AppError::bad_request(format!("unknown kind {other}"))),
    }
}

async fn stats(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> AppResult<Json<AdminStats>> {
    require_staff_user(&state, &headers).await?;

    let scope_client = q
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "(direct)")
        .map(str::to_string);
    // "(direct)" filters sign-ins without app attribution.
    let direct_only = q.client_id.as_deref() == Some("(direct)");

    // One round trip for every count on the overview page. The `users` and
    // `client_apps` halves are two scans joined by a cross join, which is
    // cheaper than the eight queries this replaces even before counting the
    // round trips: each `COUNT(*) FILTER` reads the same rows the other
    // filters would have read anyway.
    let counts = sqlx::query_as::<_, DashboardCounts>(
        r#"
        SELECT
            u.total          AS users_total,
            u.active_count   AS users_active,
            u.disabled_count AS users_disabled,
            u.admin_count    AS users_admin,
            u.manager_count  AS users_manager,
            c.total          AS clients_total,
            c.enabled_count  AS clients_enabled
        FROM (
            SELECT
                COUNT(*)                                                  AS total,
                COUNT(*) FILTER (WHERE status = 'active')                  AS active_count,
                COUNT(*) FILTER (WHERE status = 'disabled')                AS disabled_count,
                COUNT(*) FILTER (WHERE role = 'admin' AND status = 'active')   AS admin_count,
                COUNT(*) FILTER (WHERE role = 'manager' AND status = 'active') AS manager_count
            FROM users
        ) u
        CROSS JOIN (
            SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE enabled) AS enabled_count
            FROM client_apps
        ) c
        "#,
    )
    .fetch_one(&state.pool)
    .await?;

    // Login metrics scoped by the optional app filter: `scope_client` adds a
    // `client_id = $N` predicate, `direct_only` selects NULL-client rows.
    let client_pred = |idx: usize| -> String {
        match (&scope_client, direct_only) {
            (Some(_), _) => format!("AND client_id = ${idx}"),
            (None, true) => "AND client_id IS NULL".to_string(),
            (None, false) => String::new(),
        }
    };

    // The six login counters from one scan of one 30-day window. Every window
    // is contained in that one, so the counts are identical to what six
    // separate queries would return; the `FILTER` clauses only decide which
    // rows of the single scan they count. Bounding the scan by 30 days is what
    // keeps this off the full history.
    let logins = sqlx::query_as::<_, LoginCounts>(&format!(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '24 hours')::bigint AS logins_24h,
            COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '7 days')::bigint   AS logins_7d,
            COUNT(*)::bigint                                                         AS logins_30d,
            COUNT(DISTINCT actor_user_id) FILTER (
                WHERE created_at > NOW() - INTERVAL '24 hours' AND actor_user_id IS NOT NULL
            )::bigint AS unique_users_24h,
            COUNT(DISTINCT actor_user_id) FILTER (
                WHERE created_at > NOW() - INTERVAL '7 days' AND actor_user_id IS NOT NULL
            )::bigint AS unique_users_7d,
            COUNT(DISTINCT actor_user_id) FILTER (
                WHERE actor_user_id IS NOT NULL
            )::bigint AS unique_users_30d
        FROM audit_logs
        WHERE action = 'auth.login'
          AND created_at > NOW() - INTERVAL '30 days'
          {}
        "#,
        client_pred(1)
    ))
    .bind(&scope_client)
    .fetch_one(&state.pool)
    .await?;

    // The remaining reads are independent of one another and of the counters
    // above, so they go out together: the page's latency is the slowest of them
    // rather than their sum.
    // Every statement below is bound to a local first. `try_join!` holds all of
    // the futures across one await, so a `&format!` temporary would be dropped
    // while the macro's expansion still borrows it.
    let sql_trend = format!(
        r#"
        WITH daily AS (
            SELECT (created_at AT TIME ZONE 'UTC')::date AS day,
                   COUNT(*)::bigint AS logins
            FROM audit_logs
            WHERE action = 'auth.login'
              AND created_at >= ((CURRENT_DATE - INTERVAL '59 days')::timestamp AT TIME ZONE 'UTC')
              {client}
            GROUP BY 1
        ),
        history AS (
            SELECT
                gs::date AS day,
                COALESCE(d.logins, 0)::bigint AS logins_1d
            FROM generate_series(
                (CURRENT_DATE - INTERVAL '59 days')::date,
                CURRENT_DATE,
                '1 day'::interval
            ) AS gs
            LEFT JOIN daily d ON d.day = gs::date
        ),
        rolled AS (
            SELECT
                day,
                logins_1d,
                SUM(logins_1d) OVER (
                    ORDER BY day
                    ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
                )::bigint AS logins_7d,
                SUM(logins_1d) OVER (
                    ORDER BY day
                    ROWS BETWEEN 29 PRECEDING AND CURRENT ROW
                )::bigint AS logins_30d
            FROM history
        )
        SELECT day, logins_1d, logins_7d, logins_30d
        FROM rolled
        WHERE day >= (CURRENT_DATE - INTERVAL '29 days')::date
        ORDER BY day
        "#,
        client = client_pred(1)
    );

    // Hourly grain for the default 24h range: dense hourly buckets so the
    // x-axis is time-of-day, not dates.
    let sql_trend_24h = format!(
        r#"
        WITH buckets AS (
            SELECT
                date_trunc('hour', gs) AS hour,
                0::bigint AS logins
            FROM generate_series(
                date_trunc('hour', NOW() AT TIME ZONE 'UTC') - INTERVAL '23 hours',
                date_trunc('hour', NOW() AT TIME ZONE 'UTC'),
                '1 hour'::interval
            ) AS gs
        ),
        counts AS (
            SELECT
                date_trunc('hour', created_at AT TIME ZONE 'UTC') AS hour,
                COUNT(*)::bigint AS logins
            FROM audit_logs
            WHERE action = 'auth.login'
              AND created_at >= date_trunc('hour', NOW()) - INTERVAL '23 hours'
              {client}
            GROUP BY 1
        )
        SELECT b.hour AS hour, COALESCE(c.logins, 0) AS logins
        FROM buckets b
        LEFT JOIN counts c ON c.hour = b.hour
        ORDER BY b.hour
        "#,
        client = client_pred(1)
    );

    let sql_recent = format!(
        r#"
        SELECT actor_email, ip, browser, os, client_id, created_at
        FROM audit_logs
        WHERE action = 'auth.login'
          AND created_at > NOW() - INTERVAL '7 days'
          {client}
        ORDER BY created_at DESC
        LIMIT 10
        "#,
        client = client_pred(1)
    );

    // Browser / OS distribution over the last 30 days (login events).
    let sql_browsers = format!(
        r#"
        SELECT COALESCE(browser, 'Unknown') AS name, COUNT(*)::bigint AS count
        FROM audit_logs
        WHERE action = 'auth.login'
          AND created_at >= NOW() - INTERVAL '30 days'
          {client}
        GROUP BY 1
        ORDER BY count DESC
        "#,
        client = client_pred(1)
    );

    let sql_oses = format!(
        r#"
        SELECT COALESCE(os, 'Unknown') AS name, COUNT(*)::bigint AS count
        FROM audit_logs
        WHERE action = 'auth.login'
          AND created_at >= NOW() - INTERVAL '30 days'
          {client}
        GROUP BY 1
        ORDER BY count DESC
        "#,
        client = client_pred(1)
    );

    // The remaining reads are independent of one another and of the counters
    // above, so they go out together: the page's latency is the slowest of them
    // rather than their sum.
    let (login_trend, login_trend_24h, recent_logins, by_client, browsers, oses) = tokio::try_join!(
        sqlx::query_as::<_, LoginTrendPoint>(&sql_trend)
            .bind(&scope_client)
            .fetch_all(&state.pool),
        sqlx::query_as::<_, LoginTrendHourPoint>(&sql_trend_24h)
            .bind(&scope_client)
            .fetch_all(&state.pool),
        sqlx::query_as::<_, RecentLogin>(&sql_recent)
            .bind(&scope_client)
            .fetch_all(&state.pool),
        // Per-app aggregates over the last 30 days (global view only; when
        // scoped to one app the front end already knows the single row).
        sqlx::query_as::<_, ClientUsage>(
            r#"
            SELECT COALESCE(client_id, '(direct)')                AS client_id,
                   COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '24 hours')::bigint AS logins_24h,
                   COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '7 days')::bigint  AS logins_7d,
                   COUNT(*)::bigint                               AS logins_30d,
                   COUNT(DISTINCT actor_user_id)::bigint          AS unique_users_30d
            FROM audit_logs
            WHERE action = 'auth.login'
              AND created_at >= NOW() - INTERVAL '30 days'
            GROUP BY 1
            ORDER BY logins_30d DESC
            LIMIT 10
            "#,
        )
        .fetch_all(&state.pool),
        sqlx::query_as::<_, NameCount>(&sql_browsers)
            .bind(&scope_client)
            .fetch_all(&state.pool),
        sqlx::query_as::<_, NameCount>(&sql_oses)
            .bind(&scope_client)
            .fetch_all(&state.pool),
    )?;

    Ok(Json(AdminStats {
        users_total: counts.users_total,
        users_active: counts.users_active,
        users_disabled: counts.users_disabled,
        users_admin: counts.users_admin,
        users_manager: counts.users_manager,
        clients_total: counts.clients_total,
        clients_enabled: counts.clients_enabled,
        logins_24h: logins.logins_24h,
        logins_7d: logins.logins_7d,
        logins_30d: logins.logins_30d,
        unique_users_24h: logins.unique_users_24h,
        unique_users_7d: logins.unique_users_7d,
        unique_users_30d: logins.unique_users_30d,
        login_trend,
        login_trend_24h,
        recent_logins,
        by_client,
        browsers,
        oses,
        scope: StatsScope {
            client_id: q.client_id,
        },
    }))
}

/// Page size for the users list when the client does not ask for one.
///
/// The dashboard's own selector offers 10/20/50/100 and starts at 20.
const USERS_PAGE_DEFAULT: i64 = 20;

/// Ceiling on `limit`.
///
/// The point of the paging is that this endpoint cannot be made to read the
/// whole table, and a client asking for `limit=1000000` would undo that. The
/// dashboard never asks for more than its largest option.
const USERS_PAGE_MAX: i64 = 200;

/// The columns the search box matches, as SQL.
///
/// The dashboard used to filter this in the browser over the full list, so this
/// has to cover the same ground or a search would start missing rows it used to
/// find: the three name fields, the two state columns, the creation source, and
/// the SSO identities behind the `sso` column.
///
/// `$1` is the pattern, or NULL for "no search".
const USER_SEARCH_SQL: &str = r#"
    ($1::text IS NULL
     OR u.email ILIKE $1
     OR COALESCE(u.username, '') ILIKE $1
     OR u.display_name ILIKE $1
     OR u.status ILIKE $1
     OR u.role ILIKE $1
     OR COALESCE(u.provisioned_via, '') ILIKE $1
     OR EXISTS (
         SELECT 1 FROM user_identities ui
         JOIN upstream_providers p ON p.code = ui.provider_code
         WHERE ui.user_id = u.id
           AND (p.display_name ILIKE $1
                OR ui.provider_code ILIKE $1
                OR p.provider_type ILIKE $1)
     ))
"#;

/// The sortable columns, as SQL.
///
/// A whitelist, not interpolation: the value is concatenated into the statement
/// text, and the client's choice of column is not something to take on trust.
/// An unknown key sorts by `created_at`, which is what the dashboard did when
/// its `getValue` had no case for the key.
fn user_sort_column(key: &str) -> &'static str {
    match key {
        "email" => "u.email",
        "display_name" => "u.display_name",
        "role" => "u.role",
        "status" => "u.status",
        _ => "u.created_at",
    }
}

/// Wraps `needle` in `%` for `ILIKE`, escaping the wildcards it contains.
///
/// The browser filtered with `String.prototype.includes`, so a search for `a_b`
/// matched those three literal characters. Passing it to `ILIKE` unescaped would
/// read `_` as "any single character" and return rows the operator did not ask
/// for — the same query meaning two different things before and after the move
/// to the server. Shared with the global search, which must not match less
/// than the list page it jumps to.
pub(crate) fn like_pattern(needle: &str) -> String {
    let escaped = needle
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

#[derive(Debug, Deserialize)]
struct ListUsersQuery {
    q: Option<String>,
    sort: Option<String>,
    dir: Option<String>,
    /// Restrict to one group (`uuid`) or to users in no group (`ungrouped`).
    /// Absent means every user.
    #[serde(default)]
    group_id: Option<String>,
    /// Expand a group to its whole subtree (departments); ignored for
    /// `ungrouped` and when no group is selected.
    #[serde(default)]
    include_descendants: bool,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

/// Resolves the dashboard's group filter into ids.
///
/// `include_descendants` walks the adjacency list once per request and returns
/// the subtree as an array, which the list query then matches with `&&` — the
/// GIN index answers that, whereas a per-row recursive join would not.
async fn resolve_group_filter(
    state: &AppState,
    group_id: Option<&str>,
    include_descendants: bool,
) -> AppResult<(Option<Vec<Uuid>>, bool)> {
    let Some(raw) = group_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, false));
    };
    if raw == "ungrouped" {
        return Ok((None, true));
    }
    let id: Uuid = raw
        .parse()
        .map_err(|_| AppError::bad_request("invalid group_id"))?;
    let ids = if include_descendants {
        sqlx::query_scalar::<_, Uuid>(
            r#"
            WITH RECURSIVE sub AS (
                SELECT id FROM scim_groups WHERE id = $1 AND deleted_at IS NULL
                UNION ALL
                SELECT g.id FROM scim_groups g
                JOIN sub ON g.parent_id = sub.id
                WHERE g.deleted_at IS NULL
            )
            SELECT id FROM sub
            "#,
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await?
    } else {
        vec![id]
    };
    Ok((Some(ids), false))
}

#[derive(Debug, serde::Serialize)]
struct AdminUserList {
    users: Vec<AdminUserListItem>,
    /// Rows matching the search, not rows in this page.
    total: i64,
    limit: i64,
    offset: i64,
}

async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListUsersQuery>,
) -> AppResult<Json<AdminUserList>> {
    require_staff_user(&state, &headers).await?;

    let limit = q
        .limit
        .unwrap_or(USERS_PAGE_DEFAULT)
        .clamp(1, USERS_PAGE_MAX);
    let offset = q.offset.unwrap_or(0).max(0);
    let column = user_sort_column(q.sort.as_deref().unwrap_or("created_at"));
    let direction = if q.dir.as_deref() == Some("asc") {
        "ASC"
    } else {
        "DESC"
    };
    let pattern =
        q.q.as_deref()
            .map(str::trim)
            .filter(|needle| !needle.is_empty())
            .map(like_pattern);
    let (group_ids, ungrouped) =
        resolve_group_filter(&state, q.group_id.as_deref(), q.include_descendants).await?;

    // `u.id` breaks ties. Without it the order of rows sharing a sort key is
    // whatever the plan happens to produce, which differs between the page
    // queries — a directory import stamps hundreds of users with the same
    // `created_at`, and those are exactly the rows a page boundary can drop or
    // repeat.
    let page_sql = format!(
        "SELECT {USER_COLS} FROM users u \
         WHERE {USER_SEARCH_SQL} \
           AND ($2::uuid[] IS NULL OR u.groups && $2::uuid[] OR u.directory_groups && $2::uuid[]) \
           AND (NOT $3 OR (cardinality(u.groups) = 0 AND cardinality(u.directory_groups) = 0)) \
         ORDER BY {column} {direction}, u.id ASC LIMIT $4 OFFSET $5"
    );
    let count_sql = format!(
        "SELECT COUNT(*) FROM users u \
         WHERE {USER_SEARCH_SQL} \
           AND ($2::uuid[] IS NULL OR u.groups && $2::uuid[] OR u.directory_groups && $2::uuid[]) \
           AND (NOT $3 OR (cardinality(u.groups) = 0 AND cardinality(u.directory_groups) = 0))"
    );

    let (users, total) = tokio::try_join!(
        sqlx::query_as::<_, User>(&page_sql)
            .bind(&pattern)
            .bind(&group_ids)
            .bind(ungrouped)
            .bind(limit)
            .bind(offset)
            .fetch_all(&state.pool),
        sqlx::query_scalar::<_, i64>(&count_sql)
            .bind(&pattern)
            .bind(&group_ids)
            .bind(ungrouped)
            .fetch_one(&state.pool),
    )?;

    #[derive(sqlx::FromRow)]
    struct IdentRow {
        user_id: Uuid,
        provider_code: String,
        display_name: String,
        provider_type: String,
    }

    // Scoped to the page. Both of these used to read every row of their table on
    // every request — a full scan of `user_identities` and a sort of the whole
    // `directory_entries` link table — to decorate two dozen users.
    let ids: Vec<Uuid> = users.iter().map(|u| u.id).collect();

    let idents = sqlx::query_as::<_, IdentRow>(
        r#"
        SELECT ui.user_id, ui.provider_code, p.display_name, p.provider_type
        FROM user_identities ui
        JOIN upstream_providers p ON p.code = ui.provider_code
        WHERE ui.user_id = ANY($1::uuid[])
        ORDER BY ui.linked_at ASC
        "#,
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await?;

    #[derive(sqlx::FromRow)]
    struct ManagedRow {
        user_id: Uuid,
        code: String,
        skip_username: bool,
    }

    // Same precedence order as `directory::managing_source`, batched for the
    // whole page rather than one query per row.
    let managed = sqlx::query_as::<_, ManagedRow>(
        r#"
        SELECT e.user_id, s.code, e.skip_username
        FROM directory_entries e
        JOIN directory_sources s ON s.id = e.source_id
        WHERE e.user_id = ANY($1::uuid[])
        ORDER BY s.priority ASC, s.code ASC
        "#,
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await?;

    let mut by_user: std::collections::HashMap<Uuid, Vec<SsoIdentityBrief>> =
        std::collections::HashMap::new();
    for row in idents {
        by_user
            .entry(row.user_id)
            .or_default()
            .push(SsoIdentityBrief {
                provider_code: row.provider_code,
                display_name: row.display_name,
                provider_type: row.provider_type,
            });
    }

    let mut managed_by_user: std::collections::HashMap<Uuid, Vec<String>> =
        std::collections::HashMap::new();
    // Decided by the first row seen for a user, which the ordering above makes
    // the highest-precedence link — the one that owns the attributes.
    let mut username_unmanaged: std::collections::HashMap<Uuid, bool> =
        std::collections::HashMap::new();
    for row in managed {
        managed_by_user
            .entry(row.user_id)
            .or_default()
            .push(row.code);
        username_unmanaged
            .entry(row.user_id)
            .or_insert(row.skip_username);
    }

    #[derive(sqlx::FromRow)]
    struct AppRow {
        user_id: Uuid,
        client_id: String,
        client_name: String,
        enabled: bool,
    }
    // Page-scoped like the two decorations above: the consents join answers
    // "which platforms can this user sign into" for the whole page in one
    // query. A disabled platform still lists - the grant exists, the platform
    // just refuses sign-in.
    let apps = sqlx::query_as::<_, AppRow>(
        r#"
        SELECT o.user_id, c.client_id, c.client_name, c.enabled
        FROM oauth_consents o
        JOIN client_apps c ON c.client_id = o.client_id
        WHERE o.user_id = ANY($1::uuid[])
        ORDER BY c.client_name ASC, c.client_id ASC
        "#,
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await?;

    // Page-scoped session counts: one grouped query for the whole page.
    let session_counts: std::collections::HashMap<Uuid, i64> = sqlx::query_as(
        "SELECT user_id, COUNT(*) FROM sessions \
         WHERE user_id = ANY($1::uuid[]) AND expires_at > NOW() \
         GROUP BY user_id",
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await?
    .into_iter()
    .collect();

    let mut apps_by_user: std::collections::HashMap<Uuid, Vec<UserAppBrief>> =
        std::collections::HashMap::new();
    for row in apps {
        apps_by_user
            .entry(row.user_id)
            .or_default()
            .push(UserAppBrief {
                client_id: row.client_id,
                client_name: row.client_name,
                enabled: row.enabled,
            });
    }

    let users = users
        .into_iter()
        .map(|u| {
            let has_password = !u.password_hash.is_empty();
            let sso_identities = by_user.remove(&u.id).unwrap_or_default();
            let directory_sources = managed_by_user.remove(&u.id).unwrap_or_default();
            let directory_username_unmanaged = username_unmanaged.remove(&u.id).unwrap_or(false);
            let apps = apps_by_user.remove(&u.id).unwrap_or_default();
            let scim_managed = u.scim_managed;
            let active_sessions = *session_counts.get(&u.id).unwrap_or(&0);
            AdminUserListItem {
                user: PublicUser::from(u),
                has_password,
                sso_identities,
                directory_sources,
                directory_username_unmanaged,
                apps,
                scim_managed,
                active_sessions,
            }
        })
        .collect();
    Ok(Json(AdminUserList {
        users,
        total,
        limit,
        offset,
    }))
}

#[derive(Debug, serde::Serialize)]
struct SsoIdentityBrief {
    provider_code: String,
    display_name: String,
    provider_type: String,
}

/// One granted platform in the Directory row: the id is the stable key, the
/// name may be empty for clients that predate self-service registration (the
/// dashboard falls back to the id for display), and `enabled` distinguishes
/// "granted but the platform is off" from a live grant.
#[derive(Debug, serde::Serialize)]
struct UserAppBrief {
    client_id: String,
    client_name: String,
    enabled: bool,
}

#[derive(Debug, serde::Serialize)]
struct AdminUserListItem {
    #[serde(flatten)]
    user: PublicUser,
    has_password: bool,
    sso_identities: Vec<SsoIdentityBrief>,
    /// Directory sources owning this user's managed attributes, highest
    /// precedence first. Empty = not directory-managed, i.e. locally editable.
    directory_sources: Vec<String>,
    /// True when the owning link carries the username exception: the directory
    /// manages the account, but the username is the local admin's to set.
    directory_username_unmanaged: bool,
    /// The platforms this user can sign into: one entry per granted consent.
    /// A disabled platform still lists - the grant exists, sign-in is refused.
    apps: Vec<UserAppBrief>,
    /// True when the SCIM client owns this user's managed attributes. A separate
    /// field from `directory_sources` rather than another entry in it, because a
    /// source code is operator-chosen and `"scim"` is a valid code — one list
    /// could not tell them apart.
    scim_managed: bool,
    /// Live sessions for this account (the count only; the sessions themselves
    /// belong to the person — admins act per user via the sessions dialog).
    active_sessions: i64,
}

#[derive(Debug, Deserialize)]
struct EmailCheckQuery {
    email: String,
}

async fn check_email(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EmailCheckQuery>,
) -> AppResult<Json<serde_json::Value>> {
    require_staff_user(&state, &headers).await?;
    let email = q.email.trim().to_lowercase();
    let exists = if email.is_empty() {
        false
    } else {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&state.pool)
            .await?;
        n > 0
    };
    Ok(Json(json!({ "exists": exists })))
}

#[derive(Debug, Deserialize)]
struct UsernameCheckQuery {
    username: String,
}

async fn check_username(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<UsernameCheckQuery>,
) -> AppResult<Json<serde_json::Value>> {
    require_staff_user(&state, &headers).await?;
    let username = q.username.trim().to_lowercase();
    let exists = if username.is_empty() {
        false
    } else {
        let n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = $1 OR email = $1")
                .bind(&username)
                .fetch_one(&state.pool)
                .await?;
        n > 0
    };
    Ok(Json(json!({ "exists": exists })))
}

#[derive(Debug, Deserialize)]
struct PhoneCheckQuery {
    phone: String,
    exclude_id: Option<Uuid>,
}

async fn check_phone(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PhoneCheckQuery>,
) -> AppResult<Json<serde_json::Value>> {
    require_staff_user(&state, &headers).await?;
    let phone = q.phone.trim().to_string();
    let exists = if phone.is_empty() {
        false
    } else {
        phone_exists(&state.pool, &phone, q.exclude_id).await?
    };
    Ok(Json(json!({ "exists": exists })))
}

/// Returns true when a non-null `phone` already belongs to another user.
pub(crate) async fn phone_exists(
    pool: &sqlx::PgPool,
    phone: &str,
    exclude_id: Option<Uuid>,
) -> AppResult<bool> {
    let n: i64 = match exclude_id {
        Some(id) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE phone = $1 AND id <> $2")
                .bind(phone)
                .bind(id)
                .fetch_one(pool)
                .await?
        }
        None => {
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE phone = $1")
                .bind(phone)
                .fetch_one(pool)
                .await?
        }
    };
    Ok(n > 0)
}

pub(crate) fn normalize_phone(raw: Option<String>) -> AppResult<Option<String>> {
    let Some(raw) = raw else { return Ok(None) };
    let t = raw.trim().to_string();
    if t.is_empty() {
        return Ok(None);
    }
    let valid = t
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | ' ' | '(' | ')'));
    if !valid || t.len() < 6 || t.len() > 20 {
        return Err(AppError::bad_request("invalid phone number"));
    }
    Ok(Some(t))
}

#[derive(Debug, Deserialize)]
struct CreateUserBody {
    email: String,
    /// The first-password rule: a password supplied here is set by SOMEONE
    /// ELSE, so it is a temporary credential — the account is forced to change
    /// it at first login regardless of `must_change_password`. Omitted (the
    /// default) creates a passwordless account and mints a one-time link the
    /// member sets their own password through; nothing is forced afterwards.
    password: Option<String>,
    username: Option<String>,
    display_name: Option<String>,
    role: Option<String>,
    groups: Option<Vec<String>>,
    phone: Option<String>,
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<CreateUserBody>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    let email = body.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::bad_request("invalid email"));
    }
    // Before the uniqueness checks: an address outside the allowlist is not a
    // duplicate problem, and reporting it as one would send the caller looking
    // for an account that does not exist.
    crate::admission::ensure_provision_allowed(
        &state,
        &email,
        crate::admission::via::ADMIN,
        crate::http::extract::user_agent(&headers),
        ip.as_deref(),
    )
    .await?;
    let email_exists: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1 OR username = $1")
            .bind(&email)
            .fetch_one(&state.pool)
            .await?;
    if email_exists > 0 {
        return Err(AppError::bad_request("email already exists"));
    }

    let username = normalize_username(body.username.as_deref());
    if let Some(u) = &username {
        let username_exists: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = $1 OR email = $1")
                .bind(u)
                .fetch_one(&state.pool)
                .await?;
        if username_exists > 0 {
            return Err(AppError::bad_request("username already exists"));
        }
    }
    // The first-password rule (validated when present; absence is the
    // link-provisioned default — see the password assembly below).
    if let Some(password) = body.password.as_deref().filter(|p| !p.is_empty()) {
        validate_password_strength(password, state.rt().password_min_length)
            .map_err(|e| AppError::bad_request(e.to_string()))?;
    }

    let role = Role::parse(body.role.as_deref().unwrap_or("member"))?;
    if !actor.can_assign_role(role) {
        return Err(AppError::forbidden("cannot assign this role"));
    }

    let display_name = body
        .display_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("user").to_string());
    let id = Uuid::new_v4();
    let sub = id.to_string();
    // The first-password rule. A password the caller supplied is someone
    // else's credential: temporary by definition, so the forced change is not
    // an option the body can turn off. No password: a passwordless account
    // whose first password comes from a one-time link — owner-set, so nothing
    // is forced afterwards (and `must_change_password` on a passwordless
    // account would be a trap: it cannot sign in to change anything).
    let supplied_password = body.password.as_deref().filter(|p| !p.is_empty());
    let password_hash = match supplied_password {
        Some(p) => hash_password_offloaded(p).await?,
        None => String::new(),
    };
    let groups = body.groups.unwrap_or_default();
    crate::groups::refuse_upstream_group_names(&state.pool, &groups).await?;
    let phone = normalize_phone(body.phone)?;
    if let Some(p) = &phone {
        if phone_exists(&state.pool, p, None).await? {
            return Err(AppError::bad_request("phone already exists"));
        }
    }

    let mut new_user = NewUser::new(id, &sub, &email, &display_name, &password_hash);
    new_user.role = role.as_str();
    new_user.username = username.as_deref();
    new_user.groups = &groups;
    new_user.phone = phone.as_deref();
    new_user.must_change_password = supplied_password.is_some();

    insert_user(&state.pool, &new_user)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.constraint() == Some("users_email_key") => {
                AppError::bad_request("email already exists")
            }
            sqlx::Error::Database(db) if db.constraint() == Some("users_phone_key") => {
                AppError::bad_request("phone already exists")
            }
            other => AppError::from(other),
        })?;
    // Read back separately: the INSERT's RETURNING evaluates against its
    // statement-start snapshot and cannot resolve brand-new group names that
    // signet_group_ids just created — the response would show empty groups for
    // a first-ever name while the row is correct.
    let user = user_by_id(&state.pool, id).await?;

    if supplied_password.is_some() {
        record_password_history(&state.pool, user.id, &user.password_hash).await?;
    }

    // The passwordless arm mints the member's setup link, exactly like the CLI
    // recovery path: mailed when the relay is configured, carried in the
    // response for the acting administrator when it is not. The token is never
    // logged or audited.
    let mut password_setup_link = None;
    let mut setup_link_notified = false;
    if supplied_password.is_none() {
        let token = random_token(32);
        sqlx::query("DELETE FROM password_reset_tokens WHERE user_id = $1")
            .bind(id)
            .execute(&state.pool)
            .await?;
        sqlx::query(
            "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::new_v4())
        .bind(id)
        .bind(sha256_hex(&token))
        .bind(chrono::Utc::now() + chrono::Duration::minutes(30))
        .execute(&state.pool)
        .await?;
        let link = format!("{}/reset-password?token={token}", state.public_base());
        let configured = crate::email::configured(&state).await;
        if configured {
            crate::outbox::enqueue_email(
                &state,
                &user.email,
                "Set your Signet password",
                &format!(
                    "An account was created for you at {base}.\n\n\
                     Use this link to set your password:\n\n{link}\n\n\
                     The link expires in 30 minutes and can be used once.",
                    base = state.public_base()
                ),
                state.config.dev_log_links,
            )
            .await
            .map_err(|_| {
                AppError::upstream("the setup email could not be queued; try again later")
            })?;
            setup_link_notified = true;
        } else {
            password_setup_link = Some(link);
        }
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "user.create",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({
                "email": user.email,
                "role": user.role,
                "password": if supplied_password.is_some() { "temporary, forced change" } else { "one-time link" },
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(serde_json::json!({
        "user": PublicUser::from(user),
        "password_setup_link": password_setup_link,
        "setup_link_notified": setup_link_notified,
    })))
}

#[derive(Debug, Deserialize)]
struct UpdateUserBody {
    email: Option<String>,
    username: Option<String>,
    display_name: Option<String>,
    role: Option<String>,
    password: Option<String>,
    status: Option<String>,
    mfa_required: Option<bool>,
    must_change_password: Option<bool>,
    groups: Option<Vec<String>>,
    phone: Option<String>,
}

async fn update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateUserBody>,
) -> AppResult<Json<PublicUser>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }

    // The founder account is the deployment's birth record: it cannot be
    // demoted to a lesser role (deletion is refused in `delete_user`). It CAN
    // be disabled — disabling is the one complete kill switch, and the
    // last-administrator guard still demands another active admin for it.
    if is_founder(&state.pool, id).await? && body.role.as_deref().is_some_and(|r| r != "admin") {
        return Err(AppError::forbidden(
            "the founder account cannot be demoted; it can be disabled instead",
        ));
    }

    // Administrators cannot take over another administrator's credential or
    // move their login identity: a directly set password is impersonation, and
    // a changed email or username silently relocates the account. The
    // credential path is the one-time link
    // (`POST /admin/users/{id}/password-reset`) — the owner sets their own
    // password — and the login identity changes through the owner's own
    // verified-email flow. Re-sending the stored value is not a write.
    if target.role == "admin" {
        if body.password.as_deref().is_some_and(|p| !p.is_empty()) {
            return Err(AppError::forbidden(
                "administrators cannot set another administrator's password; \
                 trigger a reset instead (POST /admin/users/{id}/password-reset)",
            ));
        }
        if body
            .email
            .as_deref()
            .map(|e| e.trim().to_lowercase())
            .is_some_and(|e| !e.is_empty() && e != target.email)
        {
            return Err(AppError::forbidden(
                "an administrator's login email is not editable here; the owner \
                 changes it through their own account menu",
            ));
        }
        if body
            .username
            .as_ref()
            .map(|u| normalize_username(Some(u.as_str())))
            .is_some_and(|u| u.as_deref() != target.username.as_deref())
        {
            return Err(AppError::forbidden(
                "an administrator's username is not editable here; the owner \
                 changes it through their own account menu",
            ));
        }
    }

    // Directory-owned attributes are read-only locally (§5). Checked here —
    // before any side effect such as password history or session revocation —
    // and against the *normalized* incoming value, so re-sending the current
    // value is not treated as a write.
    if let Some(authority) = crate::authority::managing_authority(&state.pool, id).await? {
        let attempts = [
            (
                "email",
                body.email
                    .as_deref()
                    .map(|e| e.trim().to_lowercase())
                    .is_some_and(|e| e != target.email),
            ),
            (
                "username",
                body.username.as_ref().is_some_and(|_| {
                    normalize_username(body.username.as_deref()) != target.username
                }),
            ),
            (
                "display_name",
                body.display_name
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|d| !d.is_empty() && d != target.display_name),
            ),
        ];
        for (field, changed) in attempts {
            if !changed {
                continue;
            }
            // The username exception on the owning link leaves the username to
            // the local admin — that is what it is for.
            if field == "username"
                && crate::authority::username_locally_owned(&state.pool, id).await?
            {
                continue;
            }
            if let Some(msg) = authority.write_error(field) {
                audit_managed_write_blocked(
                    &state,
                    &headers,
                    &actor,
                    id,
                    &authority,
                    field,
                    ip.clone(),
                )
                .await;
                return Err(AppError::forbidden(msg));
            }
        }
    }

    let email = if let Some(e) = body.email {
        let e = e.trim().to_lowercase();
        if e.is_empty() || !e.contains('@') {
            return Err(AppError::bad_request("invalid email"));
        }
        e
    } else {
        target.email.clone()
    };

    if email != target.email {
        // Moving an account onto a domain the allowlist excludes is the same act
        // as creating one there, and has to be refused the same way — otherwise
        // the list could be walked around with one `PUT` on an existing account,
        // which is the shape of a hole rather than of a policy.
        crate::admission::ensure_provision_allowed(
            &state,
            &email,
            crate::admission::via::ADMIN,
            crate::http::extract::user_agent(&headers),
            ip.as_deref(),
        )
        .await?;
        let email_exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE (email = $1 OR username = $1) AND id <> $2",
        )
        .bind(&email)
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
        if email_exists > 0 {
            return Err(AppError::bad_request("email already exists"));
        }
    }

    let username = if body.username.is_some() {
        normalize_username(body.username.as_deref())
    } else {
        target.username.clone()
    };
    if let Some(u) = &username {
        if target.username.as_deref() != Some(u.as_str()) {
            let username_exists: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM users WHERE (username = $1 OR email = $1) AND id <> $2",
            )
            .bind(u)
            .bind(id)
            .fetch_one(&state.pool)
            .await?;
            if username_exists > 0 {
                return Err(AppError::bad_request("username already exists"));
            }
        }
    }

    let display_name = body
        .display_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| target.display_name.clone());

    let role = if let Some(r) = body.role {
        let role = Role::parse(&r)?;
        if !actor.can_assign_role(role) {
            return Err(AppError::forbidden("cannot assign this role"));
        }
        // Managers cannot demote/promote involving admins (already blocked by can_mutate)
        role.as_str().to_string()
    } else {
        target.role.clone()
    };

    // One parse feeds the local intent, so an explicit `status` in the body
    // states it and an absent one leaves it as the target already has it.
    let requested_access = match body.status.as_deref() {
        None => None,
        Some("active") => Some(UserAccess::Enabled),
        Some("disabled") => Some(UserAccess::Disabled),
        Some(_) => return Err(AppError::bad_request("invalid status")),
    };
    let local_disabled = requested_access.map_or(target.local_disabled, UserAccess::local_disabled);
    // The state this request leaves behind: the admin states its own intent, the
    // upstream flags are untouched, and `status` is the answer from all three.
    // Used for the guards below; the UPDATE derives the same value in SQL.
    let status = status_from_flags(
        local_disabled,
        target.directory_disabled,
        target.scim_disabled,
    );

    if status == "disabled" && actor.id == id {
        return Err(AppError::bad_request("cannot disable yourself"));
    }

    // The last-admin guard runs *before* any side effect (password history,
    // session revocation) so a refused request leaves nothing half-applied.
    // Demoting or disabling an admin can empty the active admin set and re-arm
    // the public `/setup`, so the guard transaction below must still be held
    // when the UPDATE at the bottom commits.
    let mut admin_guard = None;
    if target.role == "admin" && (role != "admin" || status == "disabled") {
        admin_guard = Some(guard_last_admin(&state.pool, &[id]).await?);
    }

    let mfa_required = body.mfa_required.unwrap_or(target.mfa_required);
    // The first-password rule on updates, too: a password an administrator
    // writes for a member is someone else's credential — the member changes it
    // at first login, whatever the body asks for. (Administrator targets never
    // reach this point with a password at all: refused above.)
    let must_change_password = if body.password.as_deref().is_some_and(|p| !p.is_empty()) {
        true
    } else {
        body.must_change_password
            .unwrap_or(target.must_change_password)
    };
    let groups = body.groups.clone().unwrap_or_else(|| target.groups.clone());
    crate::groups::refuse_upstream_group_names(&state.pool, &groups).await?;
    let phone = if body.phone.is_some() {
        normalize_phone(body.phone)?
    } else {
        target.phone.clone()
    };
    if let Some(p) = &phone {
        if target.phone.as_deref() != Some(p.as_str())
            && phone_exists(&state.pool, p, Some(id)).await?
        {
            return Err(AppError::bad_request("phone already exists"));
        }
    }

    // `local_disabled` was derived above from the same parse as `status`.

    // If a new password is provided, validate strength + history before persisting.
    if let Some(pw) = body.password.as_deref() {
        if !pw.is_empty() {
            set_user_password(
                &state.pool,
                id,
                pw,
                state.rt().password_min_length,
                state.rt().password_history_size,
            )
            .await?;
            // An admin-set password retires everything the old one authorized:
            // the usual reason to reach for it is "this account is compromised",
            // so the attacker's live session and any delegated refresh token
            // must die with the old credential, not at the next login.
            crate::auth::session::revoke_all_sessions_notifying(&state, id).await?;
            crate::oidc::revoke_refresh_tokens_for_user(&state.pool, id).await?;
        }
    }

    // Recorded in the audit detail below: a password write is the one part of
    // this endpoint whose effect is invisible in the returned user row.
    let password_reset = body.password.as_deref().is_some_and(|p| !p.is_empty());

    // Built as a query first so the one statement can run on either executor:
    // the plain pool, or the last-admin guard's transaction. The UPDATE must
    // NOT read the row back in its own RETURNING: `signet_group_ids` creates
    // group rows for names it has never seen, and a statement's RETURNING
    // evaluates against the statement-start snapshot, so brand-new names would
    // resolve to nothing there (stored correctly, reported as empty). The read
    // happens in the statement below, whose snapshot sees the write.
    let update_sql = r#"
        UPDATE users
        SET email = $2, display_name = $3, role = $4,
            mfa_required = $5, must_change_password = $6, groups = signet_group_ids($7), phone = $8,
            username = $9, local_disabled = $10,
            status = CASE WHEN $10 OR directory_disabled OR scim_disabled
                          THEN 'disabled' ELSE 'active' END,
            updated_at = NOW()
        WHERE id = $1
        "#;
    let query = sqlx::query(update_sql)
        .bind(id)
        .bind(&email)
        .bind(&display_name)
        .bind(&role)
        .bind(mfa_required)
        .bind(must_change_password)
        .bind(groups)
        .bind(phone)
        .bind(&username)
        .bind(local_disabled);
    let rows = match admin_guard.as_mut() {
        Some(tx) => query.execute(&mut **tx).await,
        None => query.execute(&state.pool).await,
    }
    .map_err(|e| match e {
        sqlx::Error::Database(db) if db.constraint() == Some("users_email_key") => {
            AppError::bad_request("email already exists")
        }
        sqlx::Error::Database(db) if db.constraint() == Some("users_phone_key") => {
            AppError::bad_request("phone already exists")
        }
        sqlx::Error::Database(db) if db.constraint() == Some("users_username_key") => {
            AppError::bad_request("username already exists")
        }
        other => AppError::from(other),
    })?;
    if rows.rows_affected() == 0 {
        return Err(AppError::not_found("user not found"));
    }
    // Read the row back on the same executor the write ran on: until the
    // guard's transaction commits, the pool cannot see the new row at all.
    let user = match admin_guard.as_mut() {
        Some(tx) => crate::models::user_by_id_on(&mut **tx, id).await,
        None => crate::models::user_by_id_on(&state.pool, id).await,
    }
    .map_err(AppError::from)?;
    if let Some(tx) = admin_guard {
        tx.commit().await?;
    }

    if status == "disabled" {
        crate::auth::session::revoke_all_sessions_notifying(&state, id).await?;
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "user.update",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            // Before/after, plus whether a new password was set: the trail has
            // to distinguish "renamed the display name" from "took the account
            // over", which the old shape (result only) could not.
            detail: json!({
                "password_reset": password_reset,
                "before": {
                    "email": target.email,
                    "role": target.role,
                    "status": target.status,
                    "display_name": target.display_name,
                    "mfa_required": target.mfa_required,
                    "must_change_password": target.must_change_password,
                },
                "after": {
                    "email": user.email,
                    "role": user.role,
                    "status": user.status,
                    "display_name": user.display_name,
                    "mfa_required": user.mfa_required,
                    "must_change_password": user.must_change_password,
                },
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(PublicUser::from(user)))
}

async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if actor.id == id {
        return Err(AppError::bad_request("cannot delete yourself"));
    }
    let target = user_by_id(&state.pool, id).await?;
    // The founder is the deployment's birth record: it survives every
    // administrator change so the instance can always be identified. Disabling
    // it stays possible (the last-admin guard still applies) — that is the one
    // complete kill switch, and it is reversible.
    if is_founder(&state.pool, id).await? {
        return Err(AppError::forbidden(
            "the founder account cannot be deleted; disable it instead",
        ));
    }
    // Upstream deletions only disable (D3) and the same rule holds locally, so a
    // managed user is never hard-deleted — use the local disable intent instead.
    if let Some(authority) = crate::authority::managing_authority(&state.pool, id).await? {
        audit_managed_write_blocked(&state, &headers, &actor, id, &authority, "delete", ip).await;
        return Err(AppError::forbidden(authority.delete_error()));
    }
    // Deleting an admin can empty the active admin set and re-arm the public
    // `/setup`; the guard transaction must still be held when the DELETE
    // commits (see `guard_last_admin`).
    let mut admin_guard = None;
    if target.role == "admin" {
        admin_guard = Some(guard_last_admin(&state.pool, &[id]).await?);
    }
    // The back-channel targets must be collected BEFORE the delete: it
    // cascades the consents, so afterwards there is nothing left to query and
    // the relying parties would never learn the subject is gone.
    let backchannel_targets = crate::oidc::backchannel_targets(&state.pool, id).await;
    let query = sqlx::query("DELETE FROM users WHERE id = $1").bind(id);
    let res = match admin_guard.as_mut() {
        Some(tx) => query.execute(&mut **tx).await?,
        None => query.execute(&state.pool).await?,
    };
    if let Some(tx) = admin_guard {
        tx.commit().await?;
    }
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("user not found".into()));
    }
    if !backchannel_targets.is_empty() {
        let state = state.clone();
        let sub = target.sub.clone();
        tokio::spawn(async move {
            crate::oidc::fire_backchannel_logout_for_targets(&state, &sub, backchannel_targets)
                .await;
        });
    }
    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "user.delete",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({ "email": target.email, "role": target.role }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "user_delete",
        Some(id),
        Some(actor.id),
        crate::notify::events::admin_action(
            "Account deleted",
            &actor.email,
            &[
                ("Account", target.email.clone()),
                ("Role", target.role.clone()),
            ],
        ),
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// Triggers a one-time password-reset link for an account: the credential
/// path for administrators, whose passwords `PUT /admin/users/{id}` refuses to
/// set (a directly set password is impersonation; a link means the owner sets
/// their own).
///
/// With SMTP configured the link is mailed and nothing sensitive is returned.
/// Without one, the link comes back in the response — the caller is an
/// authenticated administrator, and the alternative is a recovery path that
/// does nothing on exactly the deployments that need it. The token is
/// single-use, 30 minutes, stored hashed; a repeat call invalidates the
/// previous link. Managed accounts are refused: their credential belongs to
/// the upstream.
async fn trigger_password_reset(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;

    if let Some(source) = crate::directory::enabled_managing_source(&state.pool, id).await? {
        return Err(AppError::bad_request(format!(
            "this account is managed by directory source {source}; its credential belongs to the directory"
        )));
    }
    if target.scim_managed {
        return Err(AppError::bad_request(
            "this account is managed by SCIM; its credential belongs to the upstream",
        ));
    }

    let token = random_token(32);
    // A repeat request invalidates the previous link, exactly like the public
    // reset path: an old link that someone intercepted stops working.
    sqlx::query("DELETE FROM password_reset_tokens WHERE user_id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?;
    sqlx::query(
        "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(id)
    .bind(sha256_hex(&token))
    .bind(chrono::Utc::now() + chrono::Duration::minutes(30))
    .execute(&state.pool)
    .await?;
    let link = format!("{}/reset-password?token={token}", state.public_base());

    let configured = crate::email::configured(&state).await;
    if configured {
        crate::outbox::enqueue_email(
            &state,
            &target.email,
            "Signet password reset",
            &format!(
                "A password reset was triggered for your account ({}) by an administrator.\n\n\
                 Use this link to set a new password:\n\n{link}\n\n\
                 The link expires in 30 minutes and can be used once.",
                target.email
            ),
            state.config.dev_log_links,
        )
        .await
        .map_err(|_| AppError::upstream("the reset email could not be queued; try again later"))?;
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "user.password_reset_triggered",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({
                "via": "admin",
                "email": target.email,
                "notified": configured,
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "notified": configured,
        // Only present without SMTP: the acting administrator is the delivery
        // channel of last resort. With SMTP configured the link exists solely
        // in the target's mailbox and must never echo back here.
        "link": (!configured).then_some(link),
    })))
}

/// True when `id` is the instance's founder account (migration `046`).
async fn is_founder(pool: &sqlx::PgPool, id: Uuid) -> AppResult<bool> {
    let row: Option<(bool,)> = sqlx::query_as("SELECT is_founder FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|(flag,)| flag).unwrap_or(false))
}

async fn disable_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<PublicUser>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if actor.id == id {
        return Err(AppError::bad_request("cannot disable yourself"));
    }
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }
    let user = set_user_access(&state, id, UserAccess::Disabled).await?;
    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "user.disable",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "email": user.email }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    // The suspended person learns first; the other administrators learn too,
    // because a suspension nobody ordered is an incident either way.
    crate::notify::dispatch(
        &state,
        "account_disabled",
        Some(user.id),
        Some(actor.id),
        crate::notify::events::account_disabled(&user.email),
    )
    .await;
    crate::notify::dispatch(
        &state,
        "account_disabled_admin",
        Some(user.id),
        Some(actor.id),
        crate::notify::events::admin_action(
            "Account suspended",
            &actor.email,
            &[("Account", user.email.clone())],
        ),
    )
    .await;
    Ok(Json(PublicUser::from(user)))
}

async fn enable_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<PublicUser>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }
    let user = set_user_access(&state, id, UserAccess::Enabled).await?;
    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "user.enable",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "email": user.email }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "account_enabled",
        Some(user.id),
        Some(actor.id),
        crate::notify::events::account_enabled(&user.email),
    )
    .await;
    crate::notify::dispatch(
        &state,
        "account_enabled_admin",
        Some(user.id),
        Some(actor.id),
        crate::notify::events::admin_action(
            "Account restored",
            &actor.email,
            &[("Account", user.email.clone())],
        ),
    )
    .await;
    Ok(Json(PublicUser::from(user)))
}

#[derive(Debug, Deserialize)]
struct BatchDisableBody {
    ids: Vec<Uuid>,
}

async fn batch_disable_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<BatchDisableBody>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if body.ids.is_empty() {
        return Err(AppError::bad_request("ids required"));
    }
    if body.ids.contains(&actor.id) {
        return Err(AppError::bad_request("cannot disable yourself"));
    }

    // Which of the ids exist and which the actor may touch, in one query. The
    // per-user version was a `user_by_id` each, and a `set_user_access` and a
    // session delete after that.
    let targets: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, role FROM users WHERE id = ANY($1::uuid[])")
            .bind(&body.ids)
            .fetch_all(&state.pool)
            .await?;

    let allowed: Vec<Uuid> = targets
        .into_iter()
        .filter(|(_, role)| actor.can_mutate_role(role))
        .map(|(id, _)| id)
        .collect();

    // Read back rather than counted: a user deleted between the two statements
    // is not disabled, which is what the loop's `NotFound` arm did too.
    let disabled = disable_users(&state, &allowed).await?;

    // The single-user endpoint records one event per disable; this one recorded
    // none at all, so a bulk disable left no trace of who was affected.
    let events: Vec<AuditEvent> = disabled
        .iter()
        .map(|(id, email)| AuditEvent {
            actor: Some(actor.clone()),
            action: "user.disable",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({ "email": email, "bulk": true }),
            ip: ip.clone(),
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        })
        .collect();
    let count = events.len() as i64;
    // Addresses are collected before the events move into the recorder: the
    // digest needs them, and the audit rows carry the same list in `detail`.
    let emails: Vec<String> = disabled.iter().map(|(_, email)| email.clone()).collect();
    crate::audit::record_many(&state, events).await;

    // The suspended person is told, one message each, exactly like the
    // single-user endpoint: "administrators hear once, the affected person
    // always" is the split, and a bulk action does not change the second half.
    for (id, email) in &disabled {
        crate::notify::dispatch(
            &state,
            "account_disabled",
            Some(*id),
            Some(actor.id),
            crate::notify::events::account_disabled(email),
        )
        .await;
    }

    // The administrators hear once: one message per administrator, not one per
    // account. A bulk disable of two hundred people is one incident, and two
    // hundred mails would be the fastest way to make every later alert
    // ignorable. The name list in the digest is capped: a five-thousand-row
    // import is exactly when nobody reads a five-thousand-line mail, and the
    // audit log holds the full list.
    if !emails.is_empty() {
        const MAX_NAMES: usize = 50;
        let mut list = String::new();
        for email in emails.iter().take(MAX_NAMES) {
            list.push_str(email);
            list.push('\n');
        }
        if emails.len() > MAX_NAMES {
            list.push_str(&format!(
                "… and {} more (the audit log has the full list)\n",
                emails.len() - MAX_NAMES
            ));
        }
        let digest = format!(
            "{} account{} suspended in one action.\n\n{}\n\
             If you did not expect this, review the administrators and the audit log immediately.",
            count,
            if count == 1 { " was" } else { "s were" },
            list,
        );
        for r in crate::notify::admin_peers(&state, &actor).await {
            if let Err(e) = sqlx::query(
                "INSERT INTO user_notifications (id, user_id, alert_key, subject, body) \
                 VALUES ($1, $2, 'account_disabled_admin', $3, $4)",
            )
            .bind(Uuid::new_v4())
            .bind(r.user_id)
            .bind("Signet: accounts suspended in bulk")
            .bind(&digest)
            .execute(&state.pool)
            .await
            {
                tracing::warn!(error = %e, "bulk-disable in-app digest insert failed");
            }
            if let Err(e) = crate::outbox::enqueue_email(
                &state,
                &r.email,
                "Signet: accounts suspended in bulk",
                &digest,
                true,
            )
            .await
            {
                tracing::warn!(error = %e, "bulk-disable digest enqueue failed");
            }
        }
    }

    Ok(Json(serde_json::json!({ "disabled": count })))
}

/// All third-party identities linked to a user, for the admin detail view.
async fn get_user_identities(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    // Both calls guard: staff-only, and the user must exist.
    require_staff_user(&state, &headers).await?;
    user_by_id(&state.pool, id).await?;
    let rows: Vec<(
        String,
        String,
        Option<String>,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT ui.provider_code, p.display_name, ui.email, ui.linked_at \
         FROM user_identities ui \
         JOIN upstream_providers p ON p.code = ui.provider_code \
         WHERE ui.user_id = $1 ORDER BY ui.linked_at",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|(code, name, email, at)| {
            json!({
                "provider_code": code,
                "provider_name": name,
                "email": email,
                "linked_at": at.to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(json!({ "identities": items })))
}

/// Admin force-unlink: removes a third-party identity from a user's account.
///
/// The same guard as the self-service unlink applies — the user must keep at
/// least one login method afterwards — and the owner hears about it (the
/// identity_unlink alert is mandatory, so a hijacker cannot hide the removal
/// and the owner learns either way).
async fn force_unlink_identity(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path((id, provider_code)): Path<(Uuid, String)>,
) -> AppResult<Json<Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }

    // Lockout guard, mirrored from the self-service unlink: the account must
    // keep a usable password or another identity.
    let has_password = !target.password_hash.is_empty();
    let linked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_identities WHERE user_id = $1")
        .bind(target.id)
        .fetch_one(&state.pool)
        .await?;
    if !has_password && linked <= 1 {
        return Err(AppError::bad_request("cannot unlink the last login method"));
    }

    let deleted =
        sqlx::query("DELETE FROM user_identities WHERE user_id = $1 AND provider_code = $2")
            .bind(target.id)
            .bind(&provider_code)
            .execute(&state.pool)
            .await?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::not_found("identity not linked"));
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "auth.identity.unlink",
            resource_type: "user",
            resource_id: Some(target.id.to_string()),
            detail: json!({ "provider": provider_code, "via": "admin" }),
            ip: ip.clone(),
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    // The owner hears (mandatory alert): their login surface changed by an
    // administrator's hand.
    crate::notify::dispatch(
        &state,
        "identity_unlink",
        Some(target.id),
        Some(actor.id),
        crate::notify::events::identity_unlinked(&target.email, &provider_code),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

/// The platforms this user can sign into: one row per granted consent, joined
/// with the client so a disabled platform stays visible (the grant exists, the
/// platform just refuses sign-in). Backs the Directory row's count badge and
/// its detail dialog.
async fn list_user_apps(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    require_staff_user(&state, &headers).await?;
    user_by_id(&state.pool, id).await?;
    Ok(Json(
        json!({ "apps": user_app_rows(&state.pool, id).await? }),
    ))
}

/// One user's consents joined with their client, newest grant first, shaped
/// for the dashboard dialog.
async fn user_app_rows(pool: &PgPool, user_id: Uuid) -> AppResult<Vec<serde_json::Value>> {
    let rows: Vec<(String, String, bool, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        r#"
        SELECT c.client_id, c.client_name, c.enabled, o.scopes, o.granted_at
        FROM oauth_consents o
        JOIN client_apps c ON c.client_id = o.client_id
        WHERE o.user_id = $1
        ORDER BY o.granted_at DESC, c.client_id ASC
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(client_id, client_name, enabled, scopes, granted_at)| {
            json!({
                "client_id": client_id,
                "client_name": client_name,
                "enabled": enabled,
                "scopes": scopes.split_whitespace().collect::<Vec<_>>(),
                "granted_at": granted_at,
            })
        })
        .collect())
}

/// Withdraws one platform's grant on an administrator's judgement: the consent
/// goes, and the platform's outstanding refresh tokens for this user are
/// revoked, so a withdrawn app cannot keep acting for them. The same two
/// effects the self-service revoke applies - driven from the Directory for a
/// leaver or an abused grant the user cannot see.
async fn revoke_user_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path((id, client_id)): Path<(Uuid, String)>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    user_by_id(&state.pool, id).await?;
    let client_name: String =
        sqlx::query_scalar("SELECT client_name FROM client_apps WHERE client_id = $1")
            .bind(&client_id)
            .fetch_optional(&state.pool)
            .await?
            .unwrap_or_default();

    let mut tx = state.pool.begin().await?;
    let deleted = sqlx::query("DELETE FROM oauth_consents WHERE user_id = $1 AND client_id = $2")
        .bind(id)
        .bind(&client_id)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::NotFound("consent not found".into()));
    }
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = NOW() \
         WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL",
    )
    .bind(id)
    .bind(&client_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "oauth.consent_revoke",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({
                "client_id": client_id,
                "client_name": client_name,
                "via": "admin",
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: Some(client_id.clone()),
        },
    )
    .await;

    // The refreshed list is the response, so the dialog updates in one round
    // trip and a stale row cannot be revoked twice against a closed consent.
    Ok(Json(
        json!({ "apps": user_app_rows(&state.pool, id).await? }),
    ))
}

async fn revoke_user_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }
    let revoked = crate::auth::session::revoke_all_sessions_notifying(&state, id).await?;
    let actor_id = actor.id;
    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "user.sessions_revoked",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({ "email": target.email, "revoked": revoked }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    if revoked > 0 {
        // The account hears which of its standing sessions were just ended;
        // the alert is on by default (same class as identity unlink).
        crate::notify::dispatch(
            &state,
            "sessions_revoked",
            Some(id),
            Some(actor_id),
            crate::notify::events::sessions_revoked(&target.email, revoked as usize),
        )
        .await;
    }
    Ok(Json(json!({ "revoked": revoked })))
}

/// The target user's live sessions: the list behind the Directory row's
/// Sessions badge. One row per signed-in device — the platform the dashboard
/// parses from the user agent, the sign-in and last-seen times, the client IP.
async fn get_user_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    require_staff_user(&state, &headers).await?;
    user_by_id(&state.pool, id).await?;
    type SessionRow = (
        Uuid,
        Option<String>,
        Option<String>,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    );
    let rows: Vec<SessionRow> = sqlx::query_as(
        "SELECT id, ip, user_agent, created_at, last_seen_at, expires_at \
         FROM sessions WHERE user_id = $1 \
         ORDER BY last_seen_at DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    let sessions: Vec<Value> = rows
        .iter()
        .map(
            |(sid, ip, user_agent, created_at, last_seen_at, expires_at)| {
                // The platform columns the panel renders come from the same
                // parser the audit rows use, so the Directory panel and the
                // audit log name a device identically.
                let (browser, os) = user_agent
                    .as_deref()
                    .map(crate::http::user_agent::parse)
                    .unwrap_or((None, None));
                json!({
                    "id": sid,
                    "ip": ip,
                    "user_agent": user_agent,
                    "browser": browser,
                    "os": os,
                    "created_at": created_at.to_rfc3339(),
                    "last_seen_at": last_seen_at.to_rfc3339(),
                    "expires_at": expires_at.to_rfc3339(),
                })
            },
        )
        .collect();
    Ok(Json(json!({ "sessions": sessions })))
}

/// Signs out one of the target user's sessions (one device). Deliberately the
/// self-service semantics: no back-channel logout — kicking a single device is
/// not an account-wide sign-out, so the RP notification that ends *every* RP
/// session of the subject stays reserved for the account-wide funnel; the
/// session's access token is short-lived and introspection-aware.
async fn revoke_user_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path((id, sid)): Path<(Uuid, Uuid)>,
) -> AppResult<Json<Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }
    let removed = crate::auth::session::revoke_session_by_id(&state.pool, id, sid).await?;
    if !removed {
        return Err(AppError::NotFound("session not found".into()));
    }
    let actor_id = actor.id;
    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "user.session_revoked",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({ "email": target.email, "session_id": sid.to_string() }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    // The account hears that one of its signed-in devices was just signed out.
    crate::notify::dispatch(
        &state,
        "session_revoked",
        Some(id),
        Some(actor_id),
        crate::notify::events::session_revoked(&target.email),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// The transactional guard for every admin-API write that can shrink the active
/// admin set: demotion and disable in [`update_user`], disable in
/// [`set_user_access`] and [`disable_users`], delete in [`delete_user`].
///
/// `/setup` re-arms the moment no active `admin` row exists, and it accepts an
/// unauthenticated body — that is its job on first boot — so an instance whose
/// admin set reaches zero is takeover-able by anyone who can reach the API.
/// The count below therefore runs inside the same transaction as the write it
/// guards, under the setup advisory lock (`setup::lock_setup`): two admins
/// demoting — or disabling, or deleting — each other concurrently must not both
/// see "another admin remains", and the transition must not interleave with
/// `/setup`'s own `admin_exists` re-check.
///
/// Returns the transaction the caller must run its write on and commit.
/// Dropping it on an error path releases the lock and rolls the transaction
/// back, which is what every refusal wants.
///
/// `pub(crate)` because the guard is not the admin API's alone: SCIM writes
/// disable accounts too, and a push that took down the last administrator
/// would open `/setup` exactly as an admin-API demotion would.
pub(crate) async fn guard_last_admin<'a>(
    pool: &'a sqlx::PgPool,
    leaving: &[Uuid],
) -> AppResult<sqlx::Transaction<'a, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    crate::setup::lock_setup(&mut *tx).await?;
    let others: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users \
         WHERE role = 'admin' AND status = 'active' AND id <> ALL($1)",
    )
    .bind(leaving)
    .fetch_one(&mut *tx)
    .await?;
    if others == 0 {
        return Err(AppError::bad_request(
            "this change would leave no active administrator; promote another admin first",
        ));
    }
    Ok(tx)
}

/// The two states an admin can put an account in.
///
/// A single value rather than a `status` string plus a `local_disabled` bool,
/// because those two are not independent: an explicit local change must record
/// the disable intent, or the next directory sync sees the account as simply
/// "upstream active" and silently re-enables it (migration `024`).
///
/// The value states the *local* intent only. It no longer implies a `status`:
/// since migration `026` an account is disabled when any authority says so, so
/// the admin's enable cannot release a claim the directory or the IdP still
/// holds. `status` is derived from all three flags, never set from here.
///
/// Deliberately not used by SCIM: deactivating a user upstream is not a local
/// admin's disable intent, so SCIM must not set `local_disabled`. Keeping this
/// in the admin module rather than a general entity layer is what stops it
/// being picked up for that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAccess {
    Enabled,
    Disabled,
}

impl UserAccess {
    /// The `users.local_disabled` value: the local intent that must survive the
    /// next sync.
    pub fn local_disabled(self) -> bool {
        matches!(self, Self::Disabled)
    }
}

/// Puts an account into a local access state and revokes its sessions if that
/// state is disabled.
///
/// Writes only `local_disabled` — the admin's own intent — and re-derives
/// `status` from it plus the upstream flags. A local enable therefore cannot
/// release an account the directory or the IdP is still holding disabled, which
/// is the point: no authority can override another (migration `026`).
///
/// One operation instead of a status write plus a paired flag, so the
/// `status`/`local_disabled` pairing cannot be got wrong, and so disabling
/// cannot leave live sessions behind: a disabled account is already refused by
/// `user_from_session_token`'s status filter, but the rows should not linger.
///
/// `Exposed for tests` — `crates/signet/tests/user_access.rs` pins the pairing
/// and the revocation, which no HTTP-level test would reach.
pub async fn set_user_access(state: &AppState, id: Uuid, access: UserAccess) -> AppResult<User> {
    // Disabling an admin can empty the active admin set and re-arm the public
    // `/setup`, so the guard transaction must still be held when the UPDATE
    // commits (see `guard_last_admin`). An enable only ever grows the set, so
    // it skips the guard — and the extra role read with it.
    let mut admin_guard = None;
    if access == UserAccess::Disabled {
        let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.pool)
            .await?;
        if role.as_deref() == Some("admin") {
            admin_guard = Some(guard_last_admin(&state.pool, &[id]).await?);
        }
    }

    let update_sql = format!(
        r#"
        UPDATE users SET
            local_disabled = $2,
            status = CASE WHEN $2 OR directory_disabled OR scim_disabled
                          THEN 'disabled' ELSE 'active' END,
            updated_at = NOW()
        WHERE id = $1
        RETURNING {USER_COLS}
        "#
    );
    let query = sqlx::query_as::<_, User>(&update_sql)
        .bind(id)
        .bind(access.local_disabled());
    let user = match admin_guard.as_mut() {
        Some(tx) => query.fetch_optional(&mut **tx).await,
        None => query.fetch_optional(&state.pool).await,
    }?
    .ok_or_else(|| AppError::not_found("user not found"))?;

    if let Some(tx) = admin_guard {
        tx.commit().await?;
    }
    if access == UserAccess::Disabled {
        crate::auth::session::revoke_all_sessions_notifying(state, id).await?;
        // Same retirement rule as the password events: a disabled account's
        // delegated refresh tokens must not survive into a later re-enable.
        crate::oidc::revoke_refresh_tokens_for_user(&state.pool, id).await?;
    }
    Ok(user)
}

/// Disables every existing user in `ids` in one statement, returning the
/// `(id, email)` of the rows that changed.
///
/// The batch sibling of [`set_user_access`] for [`UserAccess::Disabled`]. That
/// path is two statements per user plus a session delete, so the "disable
/// selected" button on the users list was 3+N round trips for N accounts.
///
/// `status = 'disabled'` is written literally rather than derived from the
/// three flags the way [`set_user_access`] does it, because `local_disabled`
/// is being set: the migration `026` CHECK makes 'disabled' the only status
/// consistent with that, so a row written here cannot disagree with a row
/// written there.
pub async fn disable_users(state: &AppState, ids: &[Uuid]) -> AppResult<Vec<(Uuid, String)>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    // Only a batch that removes an admin can empty the active admin set, so the
    // roles decide whether the guarded (setup-serialized) path is needed at all.
    let targets: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, role FROM users WHERE id = ANY($1)")
            .bind(ids)
            .fetch_all(&state.pool)
            .await?;
    let mut admin_guard = None;
    if targets.iter().any(|(_, role)| role == "admin") {
        admin_guard = Some(guard_last_admin(&state.pool, ids).await?);
    }

    let query = sqlx::query_as::<_, (Uuid, String)>(
        "UPDATE users SET local_disabled = TRUE, status = 'disabled', updated_at = NOW() \
         WHERE id = ANY($1::uuid[]) \
         RETURNING id, email",
    )
    .bind(ids);
    let disabled = match admin_guard.as_mut() {
        Some(tx) => query.fetch_all(&mut **tx).await?,
        None => query.fetch_all(&state.pool).await?,
    };
    if let Some(tx) = admin_guard {
        tx.commit().await?;
    }
    let ids: Vec<Uuid> = disabled.iter().map(|(id, _)| *id).collect();
    // The same funnel the single-user disable uses: sessions revoked and the
    // subjects that lost one told via back-channel logout, so a bulk disable
    // is not a slower path to an RP session that outlives its account.
    crate::auth::session::revoke_sessions_for_notifying(state, &ids).await?;
    // Retire delegated refresh tokens along with the sessions, so a batch
    // disable cannot leave OAuth clients minting tokens for frozen accounts.
    for id in &ids {
        crate::oidc::revoke_refresh_tokens_for_user(&state.pool, *id).await?;
    }
    Ok(disabled)
}

/// Records a refused local write to a directory-owned attribute.
///
/// The refusal itself is visible in the API response; the audit entry keeps the
/// attempt on record even though nothing changed.
async fn audit_managed_write_blocked(
    state: &AppState,
    headers: &HeaderMap,
    actor: &User,
    user_id: Uuid,
    authority: &crate::authority::Authority,
    field: &str,
    ip: Option<String>,
) {
    record(
        state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: crate::directory::AUDIT_MANAGED_WRITE_BLOCKED,
            resource_type: "user",
            resource_id: Some(user_id.to_string()),
            detail: json!({ "source": authority.code(), "field": field }),
            ip,
            user_agent: crate::http::extract::user_agent(headers),
            client_id: None,
        },
    )
    .await;
}

// ── Bulk import / export ─────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct ImportUserRow {
    email: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    groups: Option<Vec<String>>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ImportUsersBody {
    users: Vec<ImportUserRow>,
    /// When true, rows whose email already exists get their profile fields
    /// updated instead of being skipped. Passwords are never updated by import.
    #[serde(default)]
    update: bool,
    /// When true, validate every row and report what *would* happen without
    /// writing anything. The response carries the same created/updated/skipped/
    /// errors shape as a real run, so the operator can review before committing.
    #[serde(default)]
    dry_run: bool,
}

/// One import row's update, on whichever executor its guard dictates.
/// One import row's update. `Option` fields are the row's contract: absent
/// means "keep what is stored", not "reset to the default" — an import whose
/// rows only carry `display_name` must not silently blank groups, phones and
/// roles (that was a mass-demotion-and-data-loss path). The role still applies
/// when the row carries it: imports are the supported way to promote in bulk.
async fn apply_import_update<'c, E>(
    executor: E,
    id: Uuid,
    display_name: Option<&str>,
    role: Option<&str>,
    groups: Option<&[String]>,
    phone: Option<&str>,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error>
where
    E: sqlx::PgExecutor<'c>,
{
    sqlx::query(
        r#"
        UPDATE users SET
            display_name = COALESCE($2, display_name),
            role = COALESCE($3, role),
            groups = signet_group_ids($4),
            phone = COALESCE($5, phone),
            updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(id)
    .bind(display_name)
    .bind(role)
    .bind(groups)
    .bind(phone)
    .execute(executor)
    .await
}

/// Bulk-creates (and optionally updates) users from a JSON array.
///
/// Per-row errors do not abort the batch — a 300-row import should not die on
/// row 297 — but every failure is reported with its index so the operator can
/// fix and re-submit just those rows. Rows are attempted in order and a unique
/// violation from a concurrent write surfaces as that row's error.
///
/// With `dry_run` the handler runs every validation gate and classifies each
/// row exactly as a real run would, but performs no writes: no user rows and
/// no audit events. In-batch duplicates are tracked locally, since a dry run
/// cannot see an earlier row's insert in the database the way a real run does.
/// One already-present account as the import-update branch sees it: the
/// columns a row may merge over.
#[derive(Debug, sqlx::FromRow)]
struct ImportExisting {
    id: Uuid,
    role: String,
    display_name: String,
    groups: Option<Vec<String>>,
    phone: Option<String>,
}

impl ImportExisting {
    fn parts(self) -> (Uuid, String, String, Option<Vec<String>>, Option<String>) {
        (
            self.id,
            self.role,
            self.display_name,
            self.groups,
            self.phone,
        )
    }
}

async fn import_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    ConnectInfo(_addr): ConnectInfo<SocketAddr>,
    Json(body): Json<ImportUsersBody>,
) -> AppResult<Json<Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if body.users.is_empty() {
        return Err(AppError::bad_request("users array is empty"));
    }
    if body.users.len() > 1000 {
        return Err(AppError::bad_request(
            "at most 1000 rows per import; split the file",
        ));
    }

    let mut created: Vec<String> = Vec::new();
    let mut per_row_events: Vec<crate::audit::AuditEvent> = Vec::new();
    let mut updated: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    // Only populated under dry_run: rows the batch itself would create, so a
    // later duplicate row is classified against them like a real run would be.
    let mut seen_emails = HashSet::new();
    let mut seen_usernames = HashSet::new();
    let mut seen_phones = HashSet::new();

    for (idx, row) in body.users.into_iter().enumerate() {
        // Row-local capture so a per-row failure names the row, not the batch.
        let email = row.email.trim().to_lowercase();
        if email.is_empty() || !email.contains('@') {
            errors.push(json!({ "row": idx, "email": email, "error": "invalid email" }));
            continue;
        }
        // The row's role is optional: create-mode defaults to member, while
        // update-mode keeps the account's current role (an import whose rows
        // carry no role must never silently demote anyone).
        let requested_role = match row.role.as_deref() {
            None => None,
            Some(r) => match Role::parse(r) {
                Ok(r) => Some(r),
                Err(e) => {
                    errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
                    continue;
                }
            },
        };

        // Under dry_run the seen-set stands in for the database: an earlier
        // row's insert is not observable there, so a duplicate is reported as
        // "already present" exactly as the real run's SELECT would find it.
        // The placeholder id is never bound — dry_run skips every write.
        let already_touched = body.dry_run && !seen_emails.insert(email.clone());
        let existing: Option<ImportExisting> = if already_touched {
            Some(ImportExisting {
                id: Uuid::nil(),
                role: String::new(),
                display_name: String::new(),
                groups: None,
                phone: None,
            })
        } else {
            sqlx::query_as(
                "SELECT id, role, display_name, \
                 signet_group_names(groups) AS groups, \
                 phone FROM users WHERE email = $1 OR username = $1",
            )
            .bind(&email)
            .fetch_optional(&state.pool)
            .await?
        };

        if let Some(existing) = existing {
            let (id, existing_role, existing_display, existing_groups, existing_phone) =
                existing.parts();
            if !body.update {
                skipped.push(email);
                continue;
            }
            // Update-only profile fields; role honored, passwords untouched.
            // An omitted field keeps what is stored: an import whose rows only
            // carry display_name must not blank groups, phones and roles.
            let role = requested_role
                .unwrap_or_else(|| Role::parse(&existing_role).unwrap_or(Role::Member));
            if !actor.can_assign_role(role) {
                errors.push(
                    json!({ "row": idx, "email": email, "error": "cannot assign this role" }),
                );
                continue;
            }
            let display_name = row
                .display_name
                .clone()
                .unwrap_or_else(|| existing_display.clone());
            let groups = row
                .groups
                .clone()
                .unwrap_or_else(|| existing_groups.unwrap_or_default());
            crate::groups::refuse_upstream_group_names(&state.pool, &groups).await?;
            let phone = match row.phone.clone() {
                Some(p) => normalize_phone(Some(p))?,
                None => existing_phone.clone(),
            };
            // `/setup` re-arms when the last active administrator goes, so a
            // row that would demote the only one is refused — the same answer
            // the admin API gives, reported as this row's error. A dry run
            // answers too: the guard's transaction is only ever rolled back.
            let demotes_admin = existing_role == "admin" && role.as_str() != "admin";
            let guard = if demotes_admin {
                match guard_last_admin(&state.pool, &[id]).await {
                    Ok(tx) => Some(tx),
                    Err(e) => {
                        errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
                        continue;
                    }
                }
            } else {
                None
            };
            if body.dry_run {
                updated.push(email);
                continue;
            }
            let result = match guard {
                Some(mut tx) => match apply_import_update(
                    &mut *tx,
                    id,
                    Some(&display_name),
                    Some(role.as_str()),
                    Some(&groups),
                    phone.as_deref(),
                )
                .await
                {
                    Ok(_) => tx.commit().await.map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                },
                None => apply_import_update(
                    &state.pool,
                    id,
                    Some(&display_name),
                    Some(role.as_str()),
                    Some(&groups),
                    phone.as_deref(),
                )
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            };
            match result {
                Ok(()) => {
                    per_row_events.push(crate::audit::AuditEvent {
                        actor: Some(actor.clone()),
                        action: "user.update",
                        resource_type: "user",
                        resource_id: Some(id.to_string()),
                        detail: json!({ "via": "import", "email": email }),
                        ip: ip.clone(),
                        user_agent: crate::http::extract::user_agent(&headers),
                        client_id: None,
                    });
                    updated.push(email);
                }
                Err(error) => {
                    errors.push(json!({ "row": idx, "email": email, "error": error }));
                }
            }
            continue;
        }

        // New row: same validation gates the single-create handler applies.
        if body.dry_run {
            // The shared admission helper audits every blocked attempt; a
            // preview is not an attempt, so apply the same domain rule
            // without the audit write.
            let domains =
                crate::admission::allowed_domains(&state.pool, &state.config.allowed_email_domains)
                    .await?;
            if !crate::admission::allows(&domains, &email) {
                let msg = match crate::admission::domain_of(&email) {
                    Some(domain) => format!("the {domain} email domain is not allowed"),
                    None => "this email domain is not allowed".to_string(),
                };
                errors.push(json!({ "row": idx, "email": email, "error": msg }));
                continue;
            }
        } else if let Err(e) = crate::admission::ensure_provision_allowed(
            &state,
            &email,
            crate::admission::via::ADMIN,
            crate::http::extract::user_agent(&headers),
            ip.as_deref(),
        )
        .await
        {
            errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
            continue;
        }
        let password_hash = match row.password.as_deref() {
            Some(pw) if !pw.is_empty() => {
                match validate_password_strength(pw, state.rt().password_min_length) {
                    // dry_run never stores the hash, so skip the expensive
                    // argon2 pass; strength is what the preview reports on.
                    Ok(()) if body.dry_run => String::new(),
                    Ok(()) => hash_password_offloaded(pw).await?,
                    Err(e) => {
                        errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
                        continue;
                    }
                }
            }
            // No password: the account starts passwordless (SSO/reset only),
            // exactly like a JIT-provisioned member.
            _ => String::new(),
        };
        let username = normalize_username(row.username.as_deref());
        if let Some(u) = &username {
            let username_exists: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = $1 OR email = $1")
                    .bind(u)
                    .fetch_one(&state.pool)
                    .await?;
            if username_exists > 0 || (body.dry_run && !seen_usernames.insert(u.clone())) {
                errors.push(
                    json!({ "row": idx, "email": email, "error": "username already exists" }),
                );
                continue;
            }
        }
        let phone_check = match normalize_phone(row.phone.clone()) {
            Ok(p) => p,
            Err(e) => {
                errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
                continue;
            }
        };
        if let Some(p) = &phone_check {
            if phone_exists(&state.pool, p, None).await?
                || (body.dry_run && !seen_phones.insert(p.clone()))
            {
                errors.push(json!({ "row": idx, "email": email, "error": "phone already exists" }));
                continue;
            }
        }
        let display_name = row
            .display_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| email.split('@').next().unwrap_or("user").to_string());
        let id = Uuid::new_v4();
        let role = requested_role.unwrap_or(Role::Member);
        if !actor.can_assign_role(role) {
            errors.push(json!({ "row": idx, "email": email, "error": "cannot assign this role" }));
            continue;
        }
        let sub = id.to_string();
        let groups = row.groups.clone().unwrap_or_default();
        crate::groups::refuse_upstream_group_names(&state.pool, &groups).await?;
        let phone = match normalize_phone(row.phone.clone()) {
            Ok(p) => p,
            Err(e) => {
                errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
                continue;
            }
        };
        let mut new_user =
            crate::models::NewUser::new(id, &sub, &email, &display_name, &password_hash);
        new_user.role = role.as_str();
        new_user.username = username.as_deref();
        new_user.phone = phone.as_deref();
        new_user.groups = &groups;
        // The first-password rule: a password the import carries was written by
        // whoever prepared the file, so the member changes it at first login.
        // A passwordless row starts like a link-provisioned account — nothing
        // to change until a credential exists.
        new_user.must_change_password = !password_hash.is_empty();
        if body.dry_run {
            created.push(email);
            continue;
        }
        match crate::models::insert_user(&state.pool, &new_user).await {
            // Per-row user.create events: the aggregate import event records
            // the batch, but the audit trail's promise is one traceable event
            // per account.
            Ok(()) => {
                per_row_events.push(crate::audit::AuditEvent {
                    actor: Some(actor.clone()),
                    action: "user.create",
                    resource_type: "user",
                    resource_id: Some(new_user.id.to_string()),
                    detail: json!({ "via": "import", "email": email }),
                    ip: ip.clone(),
                    user_agent: crate::http::extract::user_agent(&headers),
                    client_id: None,
                });
                created.push(email);
            }
            Err(e) => {
                let msg = match &e {
                    sqlx::Error::Database(db) if db.constraint() == Some("users_email_key") => {
                        "email already exists".to_string()
                    }
                    sqlx::Error::Database(db) if db.constraint() == Some("users_username_key") => {
                        "username already exists".to_string()
                    }
                    other => other.to_string(),
                };
                errors.push(json!({ "row": idx, "email": email, "error": msg }));
            }
        }
    }

    if !body.dry_run {
        crate::audit::record_many(&state, per_row_events).await;

        record(
            &state,
            AuditEvent {
                actor: Some(actor),
                action: "user.import",
                resource_type: "user",
                resource_id: None,
                detail: json!({
                    "created": created.len(),
                    "updated": updated.len(),
                    "skipped": skipped.len(),
                    "errors": errors.len(),
                }),
                ip,
                user_agent: crate::http::extract::user_agent(&headers),
                client_id: None,
            },
        )
        .await;
    }

    Ok(Json(json!({
        "dry_run": body.dry_run,
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "errors": errors,
    })))
}

#[derive(Debug, Deserialize)]
struct ExportUsersQuery {
    group_id: Option<String>,
    #[serde(default)]
    include_descendants: bool,
}

/// CSV export of the user directory (same shape the list API returns).
///
/// Formula-neutralizing like the audit export: user-chosen fields (emails,
/// names, groups) land in spreadsheet cells unescaped otherwise.
async fn export_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ExportUsersQuery>,
) -> AppResult<axum::response::Response> {
    require_staff_user(&state, &headers).await?;
    let (group_ids, ungrouped) =
        resolve_group_filter(&state, q.group_id.as_deref(), q.include_descendants).await?;
    #[derive(sqlx::FromRow)]
    struct ExportRow {
        email: String,
        username: Option<String>,
        display_name: String,
        role: String,
        status: String,
        groups: Vec<String>,
        phone: Option<String>,
    }
    let rows: Vec<ExportRow> = sqlx::query_as(
        "SELECT email, username, display_name, role, status, \
                signet_group_names(groups) AS groups, phone FROM users u \
         WHERE ($1::uuid[] IS NULL OR u.groups && $1::uuid[] OR u.directory_groups && $1::uuid[]) \
           AND (NOT $2 OR (cardinality(u.groups) = 0 AND cardinality(u.directory_groups) = 0)) \
         ORDER BY u.created_at",
    )
    .bind(&group_ids)
    .bind(ungrouped)
    .fetch_all(&state.pool)
    .await?;

    let mut out = String::from("email,username,display_name,role,status,groups,phone\n");
    for ExportRow {
        email,
        username,
        display_name,
        role,
        status,
        groups,
        phone,
    } in rows
    {
        let groups = groups.join(" ");
        out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            crate::audit::csv_cell(&email),
            crate::audit::csv_cell(username.as_deref().unwrap_or_default()),
            crate::audit::csv_cell(&display_name),
            crate::audit::csv_cell(&role),
            crate::audit::csv_cell(&status),
            crate::audit::csv_cell(&groups),
            crate::audit::csv_cell(phone.as_deref().unwrap_or_default()),
        ));
    }

    let mut response = axum::response::Response::builder()
        .status(axum::http::StatusCode::OK)
        .body(axum::body::Body::from(out))
        .expect("static CSV response parts");
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    response.headers_mut().insert(
        axum::http::header::CONTENT_DISPOSITION,
        axum::http::HeaderValue::from_static("attachment; filename=\"users.csv\""),
    );
    Ok(response)
}
