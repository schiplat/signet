use super::require_staff_user;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/stats", get(stats))
        .route("/admin/stats/failed-logins", get(failed_login_stats))
        .route("/admin/stats/security", get(security_stats))
        .route("/admin/stats/security/detail", get(security_detail))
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
