//! Runtime settings: operational policy that an administrator can change from
//! the dashboard instead of editing `.env` and redeploying.
//!
//! Precedence is **DB > env > built-in default**, per field. A key is written
//! to `app_settings` only when an administrator changes it, so an operator's
//! existing environment keeps working untouched: the DB layer starts empty and
//! every value reports where it came from.
//!
//! What deliberately stays in the environment: the database URL, listen address,
//! key file paths, the trusted-proxy list and the outbound-private switch. Those
//! are needed *before* the database can be read or are network/trust boundaries
//! rather than policy. See `Config` for their rationale.
//!
//! The issuer is the one exception with a stricter contract (see the "Server
//! identity" section below): a value saved from the dashboard wins over the
//! environment, the first save locks the field until an administrator
//! explicitly allows repeated changes, and DELETE restores the environment/
//! default value.
//!
//! Changes apply live. The one exception would be something baked into a
//! long-lived object at boot; today nothing in [`RuntimeSettings`] is, and the
//! rate limiter reads its limit per request (see
//! [`crate::http::ratelimit::RateLimiter::set_limit`]).

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use crate::audit::{record, AuditEvent};
use crate::config::Config;
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::roles::require_admin_role;
use crate::state::AppState;
use axum::extract::{Extension, Query, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashMap;
use uuid::Uuid;

/// Prefix for the `app_settings` keys this module owns.
const PREFIX: &str = "runtime.";

/// The operational knobs an administrator can change without a redeploy.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct RuntimeSettings {
    pub session_ttl_hours: i64,
    pub auth_code_ttl_secs: i64,
    pub access_token_ttl_secs: i64,
    pub id_token_ttl_secs: i64,
    pub refresh_token_ttl_days: i64,
    pub max_login_attempts: i64,
    pub lockout_minutes: i64,
    pub password_min_length: usize,
    pub password_history_size: i64,
    /// Days after which a sign-in must change the password (0 = never expires).
    /// The check rides the existing `must_change_password` pipeline.
    pub password_max_age_days: i64,
    pub audit_retention_days: i64,
    pub rate_limit_per_minute: usize,
}

impl RuntimeSettings {
    /// The values the environment (or the built-in defaults) asks for. These are
    /// the fallbacks for every field the database does not override.
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            session_ttl_hours: cfg.session_ttl_hours,
            auth_code_ttl_secs: cfg.auth_code_ttl_secs,
            access_token_ttl_secs: cfg.access_token_ttl_secs,
            id_token_ttl_secs: cfg.id_token_ttl_secs,
            refresh_token_ttl_days: cfg.refresh_token_ttl_days,
            max_login_attempts: cfg.max_login_attempts,
            lockout_minutes: cfg.lockout_minutes,
            password_min_length: cfg.password_min_length,
            password_history_size: cfg.password_history_size,
            password_max_age_days: cfg.password_max_age_days,
            audit_retention_days: cfg.audit_retention_days,
            rate_limit_per_minute: cfg.rate_limit_per_minute,
        }
    }

    /// Range checks shared by the write path and the boot-time read.
    ///
    /// Ranges are wide enough to express real intent and narrow enough that a
    /// typo cannot disable a control: a session TTL of 0 would expire on
    /// creation, a password minimum of 1 is not a policy, and a retention of 0
    /// deletes the whole audit trail.
    fn validate(&self) -> Result<(), String> {
        let checks: [(&str, i64, i64, i64); 9] = [
            ("session_ttl_hours", self.session_ttl_hours, 1, 720),
            ("auth_code_ttl_secs", self.auth_code_ttl_secs, 30, 3600),
            (
                "access_token_ttl_secs",
                self.access_token_ttl_secs,
                60,
                86_400,
            ),
            ("id_token_ttl_secs", self.id_token_ttl_secs, 60, 86_400),
            (
                "refresh_token_ttl_days",
                self.refresh_token_ttl_days,
                1,
                365,
            ),
            ("max_login_attempts", self.max_login_attempts, 1, 100),
            ("lockout_minutes", self.lockout_minutes, 1, 1440),
            ("password_history_size", self.password_history_size, 0, 24),
            ("password_max_age_days", self.password_max_age_days, 0, 3650),
        ];
        for (name, value, min, max) in checks {
            if !(min..=max).contains(&value) {
                return Err(format!("{name} must be between {min} and {max}"));
            }
        }
        if !(8..=128).contains(&self.password_min_length) {
            return Err("password_min_length must be between 8 and 128".into());
        }
        if !(1..=3650).contains(&self.audit_retention_days) {
            return Err("audit_retention_days must be between 1 and 3650".into());
        }
        if !(1..=100_000).contains(&self.rate_limit_per_minute) {
            return Err("rate_limit_per_minute must be between 1 and 100000".into());
        }
        Ok(())
    }
}

/// Reads the DB overrides and layers them over `cfg`.
///
/// A row that cannot be parsed is ignored with a warning rather than failing
/// boot: the field keeps its env/default value, which is the safer reading of a
/// hand-edited row. (Contrast `crypto.encryption_key_fingerprint`, which is a
/// correctness invariant and does fail closed.)
pub async fn load(pool: &PgPool, cfg: &Config) -> (RuntimeSettings, Vec<&'static str>) {
    let mut settings = RuntimeSettings::from_config(cfg);
    let rows: HashMap<String, Value> = match sqlx::query_as::<_, (String, Value)>(
        "SELECT key, value FROM app_settings WHERE key LIKE $1",
    )
    .bind(format!("{PREFIX}%"))
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows.into_iter().collect(),
        Err(e) => {
            tracing::warn!(error = %e, "could not read runtime settings; using env/defaults");
            return (settings, Vec::new());
        }
    };

    let mut overridden = Vec::new();
    macro_rules! int_field {
        ($field:ident, $ty:ty) => {
            if let Some(v) = rows
                .get(concat!("runtime.", stringify!($field)))
                .and_then(Value::as_i64)
            {
                settings.$field = v as $ty;
                overridden.push(stringify!($field));
            }
        };
    }
    int_field!(session_ttl_hours, i64);
    int_field!(auth_code_ttl_secs, i64);
    int_field!(access_token_ttl_secs, i64);
    int_field!(id_token_ttl_secs, i64);
    int_field!(refresh_token_ttl_days, i64);
    int_field!(max_login_attempts, i64);
    int_field!(lockout_minutes, i64);
    int_field!(password_min_length, usize);
    int_field!(password_history_size, i64);
    int_field!(password_max_age_days, i64);
    int_field!(audit_retention_days, i64);
    int_field!(rate_limit_per_minute, usize);

    if let Err(e) = settings.validate() {
        // A stored value outside its range (hand-edited row, older release)
        // falls back wholesale rather than serving a broken policy.
        tracing::warn!(error = %e, "stored runtime settings invalid; using env/defaults");
        return (RuntimeSettings::from_config(cfg), Vec::new());
    }
    (settings, overridden)
}

/// The PATCH body: every field optional, absent means "leave it".
#[derive(Debug, Deserialize)]
pub struct RuntimePatch {
    session_ttl_hours: Option<i64>,
    auth_code_ttl_secs: Option<i64>,
    access_token_ttl_secs: Option<i64>,
    id_token_ttl_secs: Option<i64>,
    refresh_token_ttl_days: Option<i64>,
    max_login_attempts: Option<i64>,
    lockout_minutes: Option<i64>,
    password_min_length: Option<usize>,
    password_history_size: Option<i64>,
    password_max_age_days: Option<i64>,
    audit_retention_days: Option<i64>,
    rate_limit_per_minute: Option<usize>,
}

/// Re-reads the database periodically so every replica converges on the saved
/// policy without a restart.
///
/// The PATCH path publishes to its own process instantly; this task is what
/// carries a change *across* replicas (and picks up a hand-edited
/// `app_settings` row). Interval over immediacy: a 30-second worst case is
/// fine for operational policy, and per-request DB reads on the token-mint
/// path would cost far more than they could ever buy. A failed re-read keeps
/// the previous snapshot — stale policy beats an unavailable IdP.
/// The effective session cookie `Domain` attribute for forward-auth:
/// `session.cookie_domain` row over `SIGNET_SESSION_COOKIE_DOMAIN`, empty =
/// host-only. Published on the state so cookie issuance and the verify
/// endpoint read a snapshot rather than the database per login.
pub async fn effective_cookie_domain(pool: &PgPool, cfg: &crate::config::Config) -> String {
    let row: Option<Value> =
        sqlx::query_scalar("SELECT value FROM app_settings WHERE key = 'session.cookie_domain'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let stored = row
        .and_then(|v| v.as_str().map(str::to_string))
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    stored.unwrap_or_else(|| cfg.session_cookie_domain.clone().unwrap_or_default())
}

/// True when the value is a plain host shape (lowercase letters/digits/hyphens
/// with dots, no scheme, no path, no wildcard). Empty is allowed = clear.
pub(crate) fn valid_cookie_domain(value: &str) -> bool {
    !value.is_empty()
        && !value.contains("://")
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
}

pub fn spawn_refresher(state: AppState) {
    // Supervised (`crate::supervise`): this loop is how replicas converge and
    // how a hot-reloaded setting reaches every other process — a dead
    // refresher means edits only ever took effect on the replica that served
    // them, with nothing in the logs to say so.
    crate::supervise::spawn("settings-refresher", state, |state| async move {
        let mut ticker = tokio::time::interval(REFRESH_INTERVAL);
        ticker.tick().await; // the boot load already ran; skip tick zero
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let (next, overridden) = load(&state.pool, &state.config).await;
            state.publish_settings(next);
            state.replace_overridden(overridden);
            state.rate_limiter.set_limit(next.rate_limit_per_minute);
            // The issuer is not part of the Copy snapshot: it lives behind its
            // own lock because token minting/validation read it per request.
            match effective_issuer(&state.pool, &state.config).await {
                Ok(issuer) => {
                    state.publish_issuer(issuer.clone());
                    // The relying party follows the issuer (or its own saved
                    // override): rebuild so a peer converges too, not just the
                    // replica that served the PATCH.
                    match crate::settings::build_webauthn(&issuer) {
                        Ok(webauthn) => state.webauthn.store(std::sync::Arc::new(webauthn)),
                        Err(e) => {
                            tracing::warn!(error = %e, "webauthn refresh failed; keeping the last value")
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "issuer refresh failed; keeping the last value")
                }
            }
            // The HTTPS policy rides the same convergence loop: stale-but-on
            // beats an unavailable database, matching the issuer semantics.
            match effective_require_https(&state.pool).await {
                Ok(on) => state.publish_require_https(on),
                Err(e) => {
                    tracing::warn!(error = %e, "require_https refresh failed; keeping the last value")
                }
            }
            // The cookie domain rides it too: forward-auth's rd validation and
            // cookie issuance both read the snapshot.
            state.publish_cookie_domain(effective_cookie_domain(&state.pool, &state.config).await);
        }
    });
}

/// How often the background re-reader converges replicas.
const REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/admin/settings/runtime",
            get(get_runtime).patch(patch_runtime).delete(reset_runtime),
        )
        .route(
            "/admin/settings/smtp",
            get(get_smtp).patch(patch_smtp).delete(reset_smtp),
        )
        .route("/admin/settings/smtp/test", post(test_smtp))
        .route(
            "/admin/settings/captcha",
            get(get_captcha).patch(patch_captcha).delete(reset_captcha),
        )
        .route("/admin/settings/branding", get(get_branding))
        .route(
            "/admin/settings/branding/logo",
            post(put_branding_logo).delete(delete_branding_logo),
        )
        .route(
            "/admin/settings/server",
            get(get_server).patch(patch_server).delete(reset_server),
        )
        .route(
            "/admin/settings/alerts",
            get(get_admin_alerts).patch(patch_admin_alerts),
        )
        // The account's own alert preferences: any signed-in user, own rows
        // only. Not under /admin — a plain member must be able to reach it.
        .route("/me/alerts", get(get_my_alerts).patch(patch_my_alerts))
}

/// `Some(["a","b"])` -> "a, b"; `None` (the reset-all form) -> "all".
fn fields_label(requested: &Option<Vec<String>>) -> String {
    match requested {
        Some(fields) if !fields.is_empty() => fields.join(", "),
        _ => "all".to_string(),
    }
}

// --- Security alerts ---
//
// The catalogue lives in `crate::notify::catalog`; this handler is the socket
// the dashboard turns it through, not a second statement of the event list.

async fn get_admin_alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    Ok(Json(crate::notify::admin_settings_view(&state).await))
}

async fn get_my_alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    Ok(Json(
        crate::notify::account_settings_view(&state, actor.id).await,
    ))
}

#[derive(Debug, Deserialize)]
struct MyAlertsPatch {
    alerts: Option<Vec<AlertSwitch>>,
}

/// A user edits their own account-alert preferences. The instance master switch
/// is not theirs: an unknown or administrator key is refused.
async fn patch_my_alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MyAlertsPatch>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    let changes: HashMap<String, bool> = body
        .alerts
        .unwrap_or_default()
        .into_iter()
        .map(|s| (s.key, s.enabled))
        .collect();
    crate::notify::apply_account_settings(&state.pool, actor.id, &changes).await?;
    Ok(Json(
        crate::notify::account_settings_view(&state, actor.id).await,
    ))
}

#[derive(Debug, Deserialize)]
struct AlertSwitch {
    key: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct AlertsPatch {
    /// The master switch, when the caller included it.
    enabled: Option<bool>,
    /// Per-alert switches, keyed by `AlertSpec::key`.
    alerts: Option<Vec<AlertSwitch>>,
}

async fn patch_admin_alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<AlertsPatch>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    let before = crate::notify::admin_settings_view(&state).await;
    let changes: HashMap<String, bool> = body
        .alerts
        .unwrap_or_default()
        .into_iter()
        .map(|s| (s.key, s.enabled))
        .collect();
    crate::notify::apply_admin_settings(&state.pool, body.enabled, &changes).await?;
    let after = crate::notify::admin_settings_view(&state).await;

    // Which switches actually moved, in the reader's terms.
    let flipped: Vec<Value> = crate::notify::catalog::ALERTS
        .iter()
        .filter_map(|spec| {
            let was = before["alerts"]
                .as_array()
                .and_then(|rows| rows.iter().find(|r| r["key"] == spec.key))
                .and_then(|r| r["enabled"].as_bool())
                .unwrap_or(spec.default_on);
            let now = after["alerts"]
                .as_array()
                .and_then(|rows| rows.iter().find(|r| r["key"] == spec.key))
                .and_then(|r| r["enabled"].as_bool())
                .unwrap_or(spec.default_on);
            (was != now)
                .then(|| json!({ "key": spec.key, "label": spec.label, "was": was, "now": now }))
        })
        .collect();
    let master_before = before["enabled"].as_bool().unwrap_or(true);
    let master_after = after["enabled"].as_bool().unwrap_or(true);

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "settings.alerts_update",
            resource_type: "settings",
            resource_id: Some("alerts".into()),
            detail: json!({
                "enabled": { "before": master_before, "after": master_after },
                "flipped": flipped,
            }),
            ip: ip.clone(),
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    // Deliberately NOT routed through the switches: this is the message that
    // says the switches were touched. A hijacker with admin rights turns the
    // alerts off first; if this notice respected the switch it would be the
    // one message that never arrives. It goes to the other administrators, and
    // to the actor when there are no others (a single-admin instance would
    // otherwise get silence, which is the state this message exists to break).
    let mut lines = Vec::new();
    if master_before != master_after {
        lines.push(format!(
            "All security alerts were {}.",
            if master_after { "enabled" } else { "disabled" }
        ));
    }
    for row in &flipped {
        let was = row["was"].as_bool().unwrap_or(false);
        let now = row["now"].as_bool().unwrap_or(false);
        lines.push(format!(
            "{}: {} -> {}",
            row["label"].as_str().unwrap_or("alert"),
            if was { "on" } else { "off" },
            if now { "on" } else { "off" },
        ));
    }
    if !lines.is_empty() || master_before != master_after {
        let body_text = format!(
            "The security-alert settings of this Signet instance were changed by {}.

{}

             If this was not you, review the administrators and the audit log immediately.",
            actor.email,
            lines.join(
                "
"
            ),
        );
        for r in crate::notify::admin_peers(&state, &actor).await {
            if let Err(e) = sqlx::query(
                "INSERT INTO user_notifications (id, user_id, alert_key, subject, body) \
                 VALUES ($1, $2, 'alerts_settings', $3, $4)",
            )
            .bind(Uuid::new_v4())
            .bind(r.user_id)
            .bind("Signet security-alert settings changed")
            .bind(&body_text)
            .execute(&state.pool)
            .await
            {
                tracing::warn!(error = %e, "alert-settings in-app notice insert failed");
            }
            if let Err(e) = crate::outbox::enqueue_email(
                &state,
                &r.email,
                "Signet security-alert settings changed",
                &body_text,
                true,
            )
            .await
            {
                tracing::warn!(error = %e, "alert-settings notice enqueue failed");
            }
        }
    }

    Ok(Json(after))
}

/// `?fields=session_ttl_hours,lockout_minutes`, or no query for "all".
///
/// Query parameters rather than a JSON body: a bodiless DELETE is the natural
/// shape for "remove these rows", and it keeps the empty-body case unambiguous
/// (no content-type to negotiate).
#[derive(Debug, Deserialize)]
pub struct RuntimeReset {
    fields: Option<String>,
}

/// Field names accepted by the reset endpoint; mirrors every field the patch
/// body has.
const KNOWN_FIELDS: &[&str] = &[
    "session_ttl_hours",
    "auth_code_ttl_secs",
    "access_token_ttl_secs",
    "id_token_ttl_secs",
    "refresh_token_ttl_days",
    "max_login_attempts",
    "lockout_minutes",
    "password_min_length",
    "password_history_size",
    "password_max_age_days",
    "audit_retention_days",
    "rate_limit_per_minute",
];

/// Drops saved overrides so the environment applies again.
///
/// Without this, a value saved once is permanent even after the environment
/// changes — the only way back would be a hand-run DELETE, and the "env" marker
/// in the UI would become a lie. The in-memory snapshot is reloaded from the
/// database and the environment before answering, so the next request already
/// sees the fallback.
async fn reset_runtime(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Query(query): Query<RuntimeReset>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    let requested: Option<Vec<String>> = query.fields.map(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    });
    let before = state.rt();
    let deleted = match &requested {
        Some(fields) => {
            for field in fields {
                if !KNOWN_FIELDS.contains(&field.as_str()) {
                    return Err(AppError::bad_request(format!("unknown field {field}")));
                }
            }
            let keys: Vec<String> = fields.iter().map(|f| format!("{PREFIX}{f}")).collect();
            sqlx::query("DELETE FROM app_settings WHERE key = ANY($1)")
                .bind(&keys)
                .execute(&state.pool)
                .await?
                .rows_affected()
        }
        None => sqlx::query("DELETE FROM app_settings WHERE key LIKE $1")
            .bind(format!("{PREFIX}%"))
            .execute(&state.pool)
            .await?
            .rows_affected(),
    };

    let (next, overridden) = load(&state.pool, &state.config).await;
    state.publish_settings(next);
    state.rate_limiter.set_limit(next.rate_limit_per_minute);
    state.replace_overridden(overridden);

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "settings.runtime_reset",
            resource_type: "settings",
            resource_id: Some("runtime".into()),
            detail: json!({
                "fields": requested,
                "rows_deleted": deleted,
                "before": before,
                "after": next,
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "settings_runtime_reset",
        None,
        Some(actor.id),
        crate::notify::events::admin_action(
            "Runtime policies reset",
            &actor.email,
            &[("Fields cleared", fields_label(&requested))],
        ),
    )
    .await;

    Ok(Json(json!({
        "settings": next,
        "overridden": state.overridden(),
    })))
}

async fn get_runtime(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let overridden = state.overridden();
    let settings = state.rt();
    Ok(Json(json!({
        "settings": settings,
        "overridden": overridden,
        // Nothing here is baked into a boot-time object; kept in the payload so
        // the UI can grow a flag when that stops being true.
        "restart_required": [],
    })))
}

async fn patch_runtime(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<RuntimePatch>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    let before = state.rt();
    let mut next = before;
    let mut changed: Vec<&'static str> = Vec::new();
    macro_rules! apply {
        ($field:ident, $label:literal) => {
            if let Some(v) = body.$field {
                if next.$field != v {
                    next.$field = v;
                    changed.push($label);
                }
            }
        };
    }
    apply!(session_ttl_hours, "session_ttl_hours");
    apply!(auth_code_ttl_secs, "auth_code_ttl_secs");
    apply!(access_token_ttl_secs, "access_token_ttl_secs");
    apply!(id_token_ttl_secs, "id_token_ttl_secs");
    apply!(refresh_token_ttl_days, "refresh_token_ttl_days");
    apply!(max_login_attempts, "max_login_attempts");
    apply!(lockout_minutes, "lockout_minutes");
    apply!(password_min_length, "password_min_length");
    apply!(password_history_size, "password_history_size");
    apply!(password_max_age_days, "password_max_age_days");
    apply!(audit_retention_days, "audit_retention_days");
    apply!(rate_limit_per_minute, "rate_limit_per_minute");

    next.validate().map_err(AppError::bad_request)?;
    if changed.is_empty() {
        return Ok(Json(json!({ "settings": next, "changed": [] })));
    }

    // One transaction: a partial write would leave half a policy in force.
    let mut tx = state.pool.begin().await?;
    for field in &changed {
        let value = match *field {
            "session_ttl_hours" => json!(next.session_ttl_hours),
            "auth_code_ttl_secs" => json!(next.auth_code_ttl_secs),
            "access_token_ttl_secs" => json!(next.access_token_ttl_secs),
            "id_token_ttl_secs" => json!(next.id_token_ttl_secs),
            "refresh_token_ttl_days" => json!(next.refresh_token_ttl_days),
            "max_login_attempts" => json!(next.max_login_attempts),
            "lockout_minutes" => json!(next.lockout_minutes),
            "password_min_length" => json!(next.password_min_length),
            "password_history_size" => json!(next.password_history_size),
            "password_max_age_days" => json!(next.password_max_age_days),
            "audit_retention_days" => json!(next.audit_retention_days),
            "rate_limit_per_minute" => json!(next.rate_limit_per_minute),
            other => return Err(AppError::bad_request(format!("unknown field {other}"))),
        };
        sqlx::query(
            r#"
            INSERT INTO app_settings (key, value, updated_at)
            VALUES ($1, $2, NOW())
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
            "#,
        )
        .bind(format!("{PREFIX}{field}"))
        .bind(value)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    // Publish the new snapshot before answering, so the next request already
    // sees it — including the rate limiter, which is why it is not rebuilt.
    state.publish_settings(next);
    state.mark_overridden(&changed);
    state.rate_limiter.set_limit(next.rate_limit_per_minute);

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "settings.runtime_update",
            resource_type: "settings",
            resource_id: Some("runtime".into()),
            detail: json!({
                "changed": changed,
                "before": before,
                "after": next,
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "settings_runtime",
        None,
        Some(actor.id),
        crate::notify::events::admin_action(
            "Runtime policies changed",
            &actor.email,
            &[("Changed", changed.join(", "))],
        ),
    )
    .await;

    Ok(Json(json!({
        "settings": next,
        "changed": changed,
        "overridden": state.overridden(),
    })))
}

// --- Server identity: the issuer -------------------------------------------
//
// The issuer is the setting whose wrongness breaks the most at once: every
// token carries it as `iss`, every client's discovery URL is derived from it,
// and third-party SSO callbacks are composed from it. It therefore gets a
// stricter contract than runtime policy:
//
//   * The database wins over the environment, so the setting stays editable
//     from the web even when `SIGNET_ISSUER` is present: the variable only
//     seeds the value until the first dashboard save and remains the fallback
//     afterwards. A value saved by mistake is repaired by clearing the
//     override (DELETE below) or from outside the database.
//   * The first save locks the field. Further edits need
//     `server.issuer_allow_repeat` switched on explicitly (an audited action),
//     so a stray click cannot silently rotate the identity of the deployment.
//   * Changes apply immediately in this process; peer replicas converge via the
//     30-second refresher like every other DB-backed setting. A rolling
//     restart after the change closes the mixed-issuer window on HA setups.
//
// Validated harder than the environment variable (kept lenient for existing
// deployments): the dashboard accepts a bare origin only — http(s), host,
// optional port, no path/query/fragment/credentials.

const ISSUER_KEY: &str = "server.issuer";
const ISSUER_ALLOW_REPEAT_KEY: &str = "server.issuer_allow_repeat";
const REQUIRE_HTTPS_KEY: &str = "server.require_https";

#[derive(Debug, Serialize)]
struct ServerSettings {
    /// The session cookie's `Domain` attribute for forward-auth (empty =
    /// host-only). Web-managed like the issuer: DB row over the env default.
    cookie_domain: String,
    issuer: String,
    /// Where the effective value came from: `environment`, `database` or
    /// `default`. The UI uses it for the badge.
    source: &'static str,
    /// `SIGNET_ISSUER` is present: it is used only until a value is saved here.
    env_fallback: bool,
    allow_repeat_changes: bool,
    /// While on, an http issuer cannot be saved and Reset cannot fall back to
    /// one (see [`reset_server`]); `Strict-Transport-Security` is sent while
    /// the issuer itself is https.
    require_https: bool,
    /// A value is stored and repeated changes are not allowed: editing needs
    /// `allow_repeat_changes` turned on first.
    locked: bool,
    /// `SIGNET_PUBLIC_BASE_URL` when configured: absolute links then keep using
    /// it, so changing the issuer alone does not move them.
    public_base_url: Option<String>,
    /// The WebAuthn relying-party identity, **derived from the issuer**
    /// (`effective_webauthn`). Read-only by design: a separately stored pair
    /// drifts from the web-editable issuer, and a mismatch is rejected by the
    /// browser in a way the server cannot observe.
    webauthn: WebauthnSettings,
}

#[derive(Debug, Serialize)]
struct WebauthnSettings {
    rp_id: String,
    rp_origin: String,
}

#[derive(Debug, Deserialize)]
struct ServerPatch {
    issuer: Option<String>,
    allow_repeat_changes: Option<bool>,
    require_https: Option<bool>,
    /// The session cookie's `Domain` attribute for forward-auth. Empty string
    /// clears it (back to host-only). Changing it does not invalidate existing
    /// sessions; new logins carry the new attribute.
    cookie_domain: Option<String>,
}

const COOKIE_DOMAIN_KEY: &str = "session.cookie_domain";

async fn stored_issuer(pool: &PgPool) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value #>> '{}' FROM app_settings WHERE key = $1")
        .bind(ISSUER_KEY)
        .fetch_optional(pool)
        .await
}

async fn issuer_allow_repeat(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let stored: Option<bool> =
        sqlx::query_scalar("SELECT (value #>> '{}')::boolean FROM app_settings WHERE key = $1")
            .bind(ISSUER_ALLOW_REPEAT_KEY)
            .fetch_optional(pool)
            .await?;
    Ok(stored.unwrap_or(false))
}

async fn stored_require_https(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let stored: Option<bool> =
        sqlx::query_scalar("SELECT (value #>> '{}')::boolean FROM app_settings WHERE key = $1")
            .bind(REQUIRE_HTTPS_KEY)
            .fetch_optional(pool)
            .await?;
    Ok(stored.unwrap_or(false))
}

/// The `server.require_https` policy as stored (write path + boot read).
pub async fn effective_require_https(pool: &PgPool) -> Result<bool, sqlx::Error> {
    stored_require_https(pool).await
}

/// The issuer every token, discovery document and public link must use:
/// the saved dashboard value, else `SIGNET_ISSUER`, else the built-in default.
pub async fn effective_issuer(pool: &PgPool, cfg: &Config) -> Result<String, sqlx::Error> {
    if let Some(stored) = stored_issuer(pool).await? {
        return Ok(stored);
    }
    Ok(cfg.issuer.clone())
}

/// The effective `(rp_id, rp_origin)` for WebAuthn: **derived from the
/// issuer, not configurable**.
///
/// WebAuthn requires the RP origin to be the origin the page is actually on,
/// and the RP ID to be that origin's host or a parent of it. Signet is a
/// single-issuer deployment, so the only correct pair is the issuer and its
/// hostname. A separately configured pair would be a second source of truth:
/// it drifts from the (web-editable) issuer, and a mismatch is rejected by the
/// browser in a way the server cannot observe.
pub fn effective_webauthn(issuer: &str) -> (String, String) {
    let origin = issuer.trim_end_matches('/').to_string();
    let rp_id = url::Url::parse(&origin)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".to_string());
    (rp_id, origin)
}

/// Builds the `Webauthn` instance for the given effective issuer.
///
/// Called at boot and whenever the effective issuer changes (the settings
/// refresher and the PATCH path both rebuild it), so a dashboard change applies
/// to the next ceremony without a restart.
pub fn build_webauthn(issuer: &str) -> anyhow::Result<webauthn_rs::Webauthn> {
    let (rp_id, rp_origin) = effective_webauthn(issuer);
    let origin = url::Url::parse(&rp_origin)
        .map_err(|e| anyhow::anyhow!("invalid WebAuthn RP origin {rp_origin}: {e}"))?;
    webauthn_rs::WebauthnBuilder::new(&rp_id, &origin)
        .map_err(|e| anyhow::anyhow!("invalid webauthn configuration: {e}"))?
        .build()
        .map_err(|e| anyhow::anyhow!("invalid webauthn configuration: {e}"))
}

async fn server_settings(state: &AppState) -> AppResult<ServerSettings> {
    let env_fallback = state.config.issuer_from_env;
    let stored = stored_issuer(&state.pool).await?;
    let allow_repeat = issuer_allow_repeat(&state.pool).await?;
    let (issuer, source) = match &stored {
        Some(v) => (v.clone(), "database"),
        None if env_fallback => (state.config.issuer.clone(), "environment"),
        None => (state.config.issuer.clone(), "default"),
    };
    let (rp_id, rp_origin) = effective_webauthn(&issuer);
    Ok(ServerSettings {
        cookie_domain: effective_cookie_domain(&state.pool, &state.config).await,
        issuer,
        source,
        env_fallback,
        allow_repeat_changes: allow_repeat,
        require_https: stored_require_https(&state.pool).await?,
        locked: stored.is_some() && !allow_repeat,
        public_base_url: state.config.public_base_url.clone(),
        webauthn: WebauthnSettings { rp_id, rp_origin },
    })
}

/// A bare origin only: scheme, host, optional port. The environment variable
/// stays more lenient so existing deployments keep booting; anything typed in
/// the dashboard is held to this shape because a path here would be glued onto
/// every OIDC endpoint.
///
/// The returned value is the **canonical origin**, not the input as typed: the
/// URL parser accepts several spellings of one origin (`HTTPS://SSO.EXAMPLE.COM`,
/// `https:example.com`, `https:///example.com`, an explicit default port) and
/// the raw string is what would travel into `iss`, discovery and every client
/// config. Rebuilding from the parsed parts lowercases scheme and host, drops
/// the default port and trims a trailing slash, so one origin can only be
/// stored one way.
fn normalize_issuer(
    raw: &str,
    cookie_secure_forced: bool,
    require_https: bool,
) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::bad_request("issuer is required"));
    }
    let url = url::Url::parse(trimmed)
        .map_err(|_| AppError::bad_request("issuer must be an absolute http(s) URL"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(AppError::bad_request("issuer must use http or https"));
    }
    if require_https && url.scheme() != "https" {
        return Err(AppError::bad_request(
            "HTTPS is required, so the issuer must be https",
        ));
    }
    if url.host_str().is_none() {
        return Err(AppError::bad_request("issuer must include a host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::bad_request("issuer must not contain credentials"));
    }
    if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
        return Err(AppError::bad_request(
            "issuer must be an origin only (no path, query or fragment)",
        ));
    }
    if cookie_secure_forced && url.scheme() == "http" {
        return Err(AppError::bad_request(
            "SIGNET_COOKIE_SECURE forces Secure cookies, so the issuer must be https",
        ));
    }
    let host = url.host_str().unwrap_or_default();
    let mut canonical = format!(
        "{}://{}",
        url.scheme(),
        host.strip_suffix('.').unwrap_or(host)
    );
    if let Some(port) = url.port() {
        canonical.push_str(&format!(":{port}"));
    }
    Ok(canonical)
}

async fn upsert_setting(pool: &PgPool, key: &str, value: Value) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO app_settings (key, value, updated_at)
        VALUES ($1, $2, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        "#,
    )
    .bind(key)
    .bind(value)
    .execute(pool)
    .await?;
    Ok(())
}

async fn get_server(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    Ok(Json(json!(server_settings(&state).await?)))
}

async fn patch_server(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<ServerPatch>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let before = server_settings(&state).await?;

    // The resulting policy governs this whole PATCH, so a single request may
    // set an https issuer and turn enforcement on together.
    let require_https_after = body.require_https.unwrap_or(before.require_https);

    // Cookie domain: empty string clears (host-only again). Validated to a
    // plain host shape; a scheme or path would silently produce a cookie no
    // browser would match.
    let mut cookie_domain_change: Option<(String, String)> = None;
    if let Some(raw) = body.cookie_domain.as_deref() {
        let next = raw.trim().trim_start_matches('.').to_ascii_lowercase();
        if !valid_cookie_domain(&next) {
            return Err(AppError::bad_request(
                "cookie_domain must be empty or a plain host like corp.example",
            ));
        }
        if next != before.cookie_domain {
            sqlx::query(
                "INSERT INTO app_settings (key, value, updated_at) VALUES ($1, $2, NOW()) \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
            )
            .bind(COOKIE_DOMAIN_KEY)
            .bind(json!(next))
            .execute(&state.pool)
            .await?;
            cookie_domain_change = Some((before.cookie_domain.clone(), next.clone()));
            state.publish_cookie_domain(next);
        }
    }

    let mut issuer_change: Option<(String, String)> = None;
    if let Some(raw) = body.issuer.as_deref() {
        if before.locked {
            return Err(AppError::conflict(
                "issuer is locked; enable allow_repeat_changes first",
            ));
        }
        let next = normalize_issuer(raw, state.config.cookie_secure_forced, require_https_after)?;
        if next != before.issuer {
            upsert_setting(&state.pool, ISSUER_KEY, json!(next)).await?;
            issuer_change = Some((before.issuer.clone(), next));
        }
    }

    let mut policy_change = false;
    if let Some(allow) = body.allow_repeat_changes {
        if allow != before.allow_repeat_changes {
            upsert_setting(&state.pool, ISSUER_ALLOW_REPEAT_KEY, json!(allow)).await?;
            policy_change = true;
        }
    }

    let mut https_change = false;
    if let Some(on) = body.require_https {
        if on != before.require_https {
            // Enforcement is only meaningful over an https issuer. Resolving
            // through `before.issuer` (stored > env > default) also covers the
            // case where the *fallback* is http: an operator must not be able
            // to switch enforcement on and then reach an http issuer via
            // Reset.
            let effective = issuer_change
                .as_ref()
                .map(|(_, next)| next.clone())
                .unwrap_or_else(|| before.issuer.clone());
            if on && !effective.starts_with("https://") {
                return Err(AppError::bad_request(format!(
                    "HTTPS is required, so the issuer must be https (it is {effective})"
                )));
            }
            upsert_setting(&state.pool, REQUIRE_HTTPS_KEY, json!(on)).await?;
            https_change = true;
        }
    }

    if issuer_change.is_some() || policy_change || https_change {
        let effective = effective_issuer(&state.pool, &state.config).await?;
        state.publish_issuer(effective.clone());
        state.publish_require_https(require_https_after);
        // The relying party is derived from the issuer, so it must move with
        // it: rebuild the live instance now. This can fail even for a legal
        // issuer: WebAuthn requires a registrable-domain RP ID, so an
        // IP-literal origin (a bare-IP deployment, or a test host) has no
        // usable relying party at all. That is a passkey limitation, not an
        // issuer error — the save succeeds and passkey ceremonies keep the
        // previous instance (and fail, correctly, until the origin is a
        // hostname).
        match build_webauthn(&effective) {
            Ok(rebuilt) => state.webauthn.store(std::sync::Arc::new(rebuilt)),
            Err(e) => tracing::warn!(
                error = %e,
                issuer = %effective,
                "the derived relying party is unusable; passkeys stay on the previous origin \
                 (WebAuthn requires a domain, not an IP)"
            ),
        }

        // Named constants, not bare literals: the alert catalogue and the
        // exhaustiveness scan both key off the identifier as much as the text.
        const AUDIT_ISSUER_UPDATE: &str = "settings.issuer_update";
        const AUDIT_HTTPS_POLICY: &str = "settings.https_policy";
        const AUDIT_ISSUER_REPEAT_POLICY: &str = "settings.issuer_repeat_policy";
        let (action, detail) = match (&issuer_change, https_change) {
            (Some((old, new)), _) => (
                AUDIT_ISSUER_UPDATE,
                json!({ "before": old, "after": new, "allow_repeat_changes": before.allow_repeat_changes, "require_https": require_https_after }),
            ),
            (None, true) => (
                AUDIT_HTTPS_POLICY,
                json!({ "enabled": require_https_after }),
            ),
            (None, false) => (
                AUDIT_ISSUER_REPEAT_POLICY,
                json!({ "allowed": body.allow_repeat_changes }),
            ),
        };
        // The label and the catalogue key travel with the action: one of three
        // switches moved, and the message says which.
        let (label, alert_key) = match action {
            AUDIT_ISSUER_UPDATE => ("Issuer changed", "settings_issuer"),
            AUDIT_HTTPS_POLICY => ("HTTPS policy changed", "settings_https_policy"),
            _ => (
                "Issuer repeat-change policy changed",
                "settings_issuer_repeat",
            ),
        };
        record(
            &state,
            AuditEvent {
                actor: Some(actor.clone()),
                action,
                resource_type: "settings",
                resource_id: Some("issuer".into()),
                detail: detail.clone(),
                ip: ip.clone(),
                user_agent: crate::http::extract::user_agent(&headers),
                client_id: None,
            },
        )
        .await;
        crate::notify::dispatch(
            &state,
            alert_key,
            None,
            Some(actor.id),
            crate::notify::events::admin_action(
                label,
                &actor.email,
                &[("Change", detail.to_string())],
            ),
        )
        .await;
    }

    // The cookie domain is its own event: it decides which hosts forward-auth
    // can protect, and widening it has the subdomain-injection trade-off the
    // docs spell out.
    if let Some((old_domain, new_domain)) = cookie_domain_change {
        record(
            &state,
            AuditEvent {
                actor: Some(actor.clone()),
                action: "settings.cookie_domain_update",
                resource_type: "settings",
                resource_id: Some("session.cookie_domain".into()),
                detail: json!({ "before": old_domain, "after": new_domain }),
                ip: ip.clone(),
                user_agent: crate::http::extract::user_agent(&headers),
                client_id: None,
            },
        )
        .await;
        crate::notify::dispatch(
            &state,
            "settings_cookie_domain",
            None,
            Some(actor.id),
            crate::notify::events::admin_action(
                "Session cookie domain changed",
                &actor.email,
                &[("Before", old_domain), ("After", new_domain)],
            ),
        )
        .await;
    }

    Ok(Json(json!(server_settings(&state).await?)))
}

/// Clears the dashboard override, falling back to `SIGNET_ISSUER` (when set)
/// or the built-in default.
///
/// This is the recovery path that replaces "the environment always wins": a
/// saved value can be wrong enough to break sign-in (an https issuer while the
/// dashboard is served over http turns on Secure cookies), and the operator
/// must be able to undo it. The same effect is reachable from SQL:
/// `DELETE FROM app_settings WHERE key = 'server.issuer';`.
async fn reset_server(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let before = server_settings(&state).await?;

    if before.source != "database" {
        return Ok(Json(json!(before)));
    }

    // Enforcement must not be reset around: falling back to `SIGNET_ISSUER`
    // or the default while Require HTTPS is on would silently downgrade to an
    // http issuer. The switch itself is the way out, and switching it off is
    // an audited action.
    if stored_require_https(&state.pool).await.unwrap_or(false)
        && !state
            .config
            .issuer
            .get(..8)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
    {
        return Err(AppError::conflict(format!(
            "HTTPS is required, so the issuer cannot fall back to {} - turn off Require HTTPS first",
            state.config.issuer
        )));
    }

    sqlx::query("DELETE FROM app_settings WHERE key = ANY($1)")
        .bind(vec![ISSUER_KEY, ISSUER_ALLOW_REPEAT_KEY])
        .execute(&state.pool)
        .await?;

    let effective = effective_issuer(&state.pool, &state.config).await?;
    state.publish_issuer(effective.clone());
    // The relying party is derived from the issuer, so the reset moved it too
    // (unless the fallback origin has no usable domain — see the PATCH path).
    if let Ok(webauthn) = crate::settings::build_webauthn(&effective) {
        state.webauthn.store(std::sync::Arc::new(webauthn));
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "settings.issuer_reset",
            resource_type: "settings",
            resource_id: Some("issuer".into()),
            detail: json!({ "before": before.issuer, "after": effective }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(json!(server_settings(&state).await?)))
}

// --- SMTP relay settings ---
//
// Mail configuration lives under its own `smtp.*` key namespace (not
// `runtime.*`), so the runtime-policy reset cannot silently unhook the mailer
// an operator relies on for password resets. The password is stored encrypted
// with the application key — same as webhook and TOTP secrets — and is
// write-only over the API: the GET reports `password_set`, never the value.

/// `app_settings` keys this section owns, without the `smtp.` prefix.
const SMTP_FIELDS: &[&str] = &["host", "port", "username", "password", "from"];

async fn smtp_overridden(pool: &PgPool) -> AppResult<Vec<&'static str>> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT key FROM app_settings WHERE key LIKE 'smtp.%'")
            .fetch_all(pool)
            .await?;
    let mut fields: Vec<&'static str> = rows
        .into_iter()
        .filter_map(|(k,)| k.strip_prefix("smtp.").map(str::to_owned))
        .filter_map(|f| SMTP_FIELDS.iter().find(|known| **known == f).copied())
        .collect();
    fields.sort_unstable();
    Ok(fields)
}

/// Renders the effective relay view for GET/PATCH responses — always without
/// the password itself.
fn smtp_view(smtp: &Option<crate::email::EffectiveSmtp>) -> Value {
    match smtp {
        Some(s) => json!({
            "host": s.host,
            "port": s.port,
            "username": s.username,
            "from": s.from,
            "password_set": s.password.is_some(),
            "configured": true,
        }),
        None => json!({
            "host": null,
            "port": null,
            "username": null,
            "from": null,
            "password_set": false,
            "configured": false,
        }),
    }
}

async fn get_smtp(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let smtp = crate::email::resolve(&state).await;
    let mut view = smtp_view(&smtp);
    view["overridden"] = json!(smtp_overridden(&state.pool).await?);
    view["restart_required"] = json!([]);
    Ok(Json(view))
}

/// Keeps "explicit null" distinct from "absent" on an optional field: JSON
/// `null` becomes `Some(None)`, a value becomes `Some(Some(v))`, and an
/// absent field stays `None` (via `#[serde(default)]`).
///
/// The derived `Option<Option<T>>` cannot do this — serde_json's
/// `deserialize_option` maps `null` to the *outer* `None` — which is exactly
/// the distinction the PATCH semantics need.
fn double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

#[derive(Debug, Deserialize)]
pub struct SmtpPatch {
    /// Three states per field (see [`double_option`]): absent (leave the
    /// stored override), `null` (clear it; the environment answers again),
    /// and a value (set it). An empty string is refused — clearing is null.
    #[serde(default, deserialize_with = "double_option")]
    host: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    port: Option<Option<u16>>,
    #[serde(default, deserialize_with = "double_option")]
    username: Option<Option<String>>,
    /// Write-only: a value stores the password encrypted; `null` clears the
    /// stored one. The plaintext is never sent back.
    #[serde(default, deserialize_with = "double_option")]
    password: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    from: Option<Option<String>>,
}

/// The validated text of a set-field, trimmed and refused when empty.
fn set_text(v: String, what: &str) -> AppResult<String> {
    let v = v.trim().to_string();
    if v.is_empty() {
        return Err(AppError::bad_request(format!(
            "use null to clear {what}, not an empty string"
        )));
    }
    Ok(v)
}

async fn patch_smtp(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<SmtpPatch>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    // Validate everything before writing anything: a relay the mailer cannot
    // use must never make it into app_settings.
    let host = match &body.host {
        Some(Some(v)) => {
            let v = set_text(v.clone(), "host")?;
            if v.len() > 253 {
                return Err(AppError::bad_request("host must be at most 253 characters"));
            }
            Some(v)
        }
        _ => None,
    };
    let port = match body.port {
        // `Some(None)` (explicit null) and `None` (absent) both mean no port
        // write; only a real value is validated here.
        Some(Some(p)) => {
            if !(1..=65535).contains(&p) {
                return Err(AppError::bad_request("port must be 1-65535"));
            }
            Some(p)
        }
        _ => None,
    };
    let username = match &body.username {
        Some(Some(v)) => Some(set_text(v.clone(), "username")?),
        _ => None,
    };
    let password = match &body.password {
        Some(Some(v)) => {
            if v.trim().is_empty() {
                return Err(AppError::bad_request(
                    "use null to clear the password, not an empty string",
                ));
            }
            if v.len() > 1024 {
                return Err(AppError::bad_request("password is too long"));
            }
            Some(v.clone())
        }
        _ => None,
    };
    let from = match &body.from {
        Some(Some(v)) => {
            let v = set_text(v.clone(), "from")?;
            v.parse::<lettre::message::Mailbox>().map_err(|_| {
                AppError::bad_request(
                    "from is not a mailbox (e.g. \"Signet <no-reply@example.com>\")",
                )
            })?;
            Some(v)
        }
        _ => None,
    };

    let mut changed: Vec<&'static str> = Vec::new();
    let mut clear: Vec<&'static str> = Vec::new();

    let before = crate::email::resolve(&state).await.map(|s| s.redacted());

    let mut tx = state.pool.begin().await?;
    for (field, spec) in [
        ("host", host.map(|v| json!(v))),
        ("port", port.map(|v| json!(v))),
        ("username", username.map(|v| json!(v))),
        // Encrypted at rest; the plaintext never lands in the database or a
        // log line.
        (
            "password",
            password.map(|v| json!(state.encryptor.encrypt(&v))),
        ),
        ("from", from.map(|v| json!(v))),
    ] {
        match (body_field(&body, field), spec) {
            (None, _) => {
                continue; // absent: leave the stored override as it is
            }
            // Explicit null: drop the override so the env applies again.
            (Some(false), _) => {
                sqlx::query("DELETE FROM app_settings WHERE key = $1")
                    .bind(format!("smtp.{field}"))
                    .execute(&mut *tx)
                    .await?;
                clear.push(field);
            }
            (Some(true), Some(stored)) => {
                sqlx::query(
                    r#"
                    INSERT INTO app_settings (key, value, updated_at)
                    VALUES ($1, $2, NOW())
                    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
                    "#,
                )
                .bind(format!("smtp.{field}"))
                .bind(stored)
                .execute(&mut *tx)
                .await?;
                changed.push(field);
            }
            // A validated set-value whose field cannot be re-read from the
            // body cannot happen (the pair above is built from the same body).
            (Some(true), None) => {
                return Err(AppError::bad_request("invalid field value"));
            }
        }
    }
    tx.commit().await?;

    let after = crate::email::resolve(&state).await.map(|s| s.redacted());

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "settings.smtp_update",
            resource_type: "settings",
            resource_id: Some("smtp".into()),
            detail: json!({
                "changed": changed,
                "cleared": clear,
                "before": before,
                "after": after,
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "settings_smtp",
        None,
        Some(actor.id),
        crate::notify::events::admin_action(
            "Email relay changed",
            &actor.email,
            &[(
                "Relay",
                after
                    .as_ref()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "none".into()),
            )],
        ),
    )
    .await;

    let mut view = smtp_view(&crate::email::resolve(&state).await);
    view["changed"] = json!(changed);
    view["cleared"] = json!(clear);
    view["overridden"] = json!(smtp_overridden(&state.pool).await?);
    Ok(Json(view))
}

/// Whether the patch body carries `field`: `None` = absent, `Some(false)` =
/// explicit null (clear the override), `Some(true)` = a value to set.
fn body_field(body: &SmtpPatch, field: &str) -> Option<bool> {
    match field {
        "host" => body.host.as_ref().map(|v| v.is_some()),
        "port" => body.port.as_ref().map(|v| v.is_some()),
        "username" => body.username.as_ref().map(|v| v.is_some()),
        "password" => body.password.as_ref().map(|v| v.is_some()),
        "from" => body.from.as_ref().map(|v| v.is_some()),
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
pub struct SmtpReset {
    fields: Option<String>,
}

/// Drops saved SMTP overrides so the environment applies again.
async fn reset_smtp(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Query(query): Query<SmtpReset>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    let requested: Option<Vec<String>> = query.fields.map(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    });
    let before = crate::email::resolve(&state).await.map(|s| s.redacted());
    let deleted = match &requested {
        Some(fields) => {
            for field in fields {
                if !SMTP_FIELDS.contains(&field.as_str()) {
                    return Err(AppError::bad_request(format!("unknown field {field}")));
                }
            }
            let keys: Vec<String> = fields.iter().map(|f| format!("smtp.{f}")).collect();
            sqlx::query("DELETE FROM app_settings WHERE key = ANY($1)")
                .bind(&keys)
                .execute(&state.pool)
                .await?
                .rows_affected()
        }
        None => sqlx::query("DELETE FROM app_settings WHERE key LIKE 'smtp.%'")
            .execute(&state.pool)
            .await?
            .rows_affected(),
    };

    let after = crate::email::resolve(&state).await.map(|s| s.redacted());
    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "settings.smtp_reset",
            resource_type: "settings",
            resource_id: Some("smtp".into()),
            detail: json!({
                "fields": requested,
                "rows_deleted": deleted,
                "before": before,
                "after": after,
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "settings_smtp_reset",
        None,
        Some(actor.id),
        crate::notify::events::admin_action(
            "Email relay reset",
            &actor.email,
            &[("Fields cleared", fields_label(&requested))],
        ),
    )
    .await;

    let smtp = crate::email::resolve(&state).await;
    Ok(Json(json!({
        "configured": smtp.is_some(),
        "rows_deleted": deleted,
        "overridden": smtp_overridden(&state.pool).await?,
    })))
}

#[derive(Debug, Deserialize)]
pub struct SmtpTest {
    to: String,
}

/// Sends one test message through the *effective* relay, reporting the
/// transport error verbatim on failure — this endpoint exists precisely so an
/// operator sees "why does my mail not go out" without reading server logs.
async fn test_smtp(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<SmtpTest>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let to = body.to.trim().to_string();

    let outcome = if !crate::email::configured(&state).await {
        Err("no SMTP relay is configured (set it here or via SIGNET_SMTP_HOST)".to_string())
    } else {
        crate::email::send(
            &state,
            &to,
            "Signet test message",
            "This is a test message from your Signet instance. If you can read this, \
             the relay settings work.",
            false,
        )
        .await
        .map_err(|e| e.to_string())
    };

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "settings.smtp_test",
            resource_type: "settings",
            resource_id: Some("smtp".into()),
            detail: json!({
                "to": to,
                "ok": outcome.is_ok(),
                "error": outcome.as_ref().err(),
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    match outcome {
        Ok(()) => Ok(Json(json!({ "ok": true }))),
        Err(e) => Ok(Json(json!({ "ok": false, "error": e }))),
    }
}

// --- CAPTCHA gate settings ---
//
// Turnstile or hCaptcha on the unauthenticated doors (login, password-reset
// request). Same three-state PATCH semantics and encrypted-secret handling as
// the SMTP section; the gate is enabled only when provider, site key and
// secret are all present, so a half-saved row cannot lock everyone out.

/// `app_settings` keys this section owns, without the `captcha.` prefix.
const CAPTCHA_FIELDS: &[&str] = &["provider", "site_key", "secret_key"];

async fn captcha_overridden(pool: &PgPool) -> AppResult<Vec<&'static str>> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT key FROM app_settings WHERE key LIKE 'captcha.%'")
            .fetch_all(pool)
            .await?;
    let mut fields: Vec<&'static str> = rows
        .into_iter()
        .filter_map(|(k,)| k.strip_prefix("captcha.").map(str::to_owned))
        .filter_map(|f| CAPTCHA_FIELDS.iter().find(|known| **known == f).copied())
        .collect();
    fields.sort_unstable();
    Ok(fields)
}

/// The view without the secret — provider + site key are public knowledge
/// (the site key ships to every browser), but the secret never comes back.
fn captcha_view(gate: &Option<crate::captcha::Enabled>) -> Value {
    match gate {
        Some(g) => json!({
            "enabled": true,
            "provider": g.provider.as_str(),
            "site_key": g.site_key,
            "secret_set": true,
        }),
        None => json!({
            "enabled": false,
            "provider": null,
            "site_key": null,
            "secret_set": false,
        }),
    }
}

async fn get_captcha(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let gate = crate::captcha::resolve(&state).await;
    let mut view = captcha_view(&gate);
    view["overridden"] = json!(captcha_overridden(&state.pool).await?);
    Ok(Json(view))
}

#[derive(Debug, Deserialize)]
pub struct CaptchaPatch {
    /// `turnstile` | `hcaptcha` — the same siteverify shape, one endpoint each.
    #[serde(default, deserialize_with = "double_option")]
    provider: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    site_key: Option<Option<String>>,
    /// Write-only; stored encrypted like the SMTP password.
    #[serde(default, deserialize_with = "double_option")]
    secret_key: Option<Option<String>>,
}

async fn patch_captcha(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<CaptchaPatch>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    let provider = match &body.provider {
        Some(Some(v)) => {
            let v = set_text(v.clone(), "provider")?;
            if v != "off" && crate::captcha::Provider::parse(&v).is_none() {
                return Err(AppError::bad_request(
                    "provider must be \"off\", \"turnstile\" or \"hcaptcha\"",
                ));
            }
            Some(if v == "off" {
                String::new() // stored as an explicit off-marker
            } else {
                v
            })
        }
        _ => None,
    };
    let site_key = match &body.site_key {
        Some(Some(v)) => Some(set_text(v.clone(), "site_key")?),
        _ => None,
    };
    let secret_key = match &body.secret_key {
        Some(Some(v)) => {
            if v.trim().is_empty() {
                return Err(AppError::bad_request(
                    "use null to clear the secret, not an empty string",
                ));
            }
            if v.len() > 512 {
                return Err(AppError::bad_request("secret is too long"));
            }
            Some(v.clone())
        }
        _ => None,
    };

    let before = crate::captcha::resolve(&state)
        .await
        .map(|g| json!({ "enabled": true, "provider": g.provider.as_str() }));
    let mut changed: Vec<&'static str> = Vec::new();
    let mut clear: Vec<&'static str> = Vec::new();

    let mut tx = state.pool.begin().await?;
    for (field, spec, value) in [
        (
            "provider",
            body.provider.as_ref().map(|p| p.is_some()),
            provider.clone().map(|v| json!(v)),
        ),
        (
            "site_key",
            body.site_key.as_ref().map(|p| p.is_some()),
            site_key.clone().map(|v| json!(v)),
        ),
        (
            "secret_key",
            body.secret_key.as_ref().map(|p| p.is_some()),
            secret_key
                .clone()
                .map(|v| json!(state.encryptor.encrypt(&v))),
        ),
    ] {
        match (spec, value) {
            (None, _) | (Some(false), None) => continue, // absent: untouched
            (Some(false), _) => {
                sqlx::query("DELETE FROM app_settings WHERE key = $1")
                    .bind(format!("captcha.{field}"))
                    .execute(&mut *tx)
                    .await?;
                clear.push(field);
            }
            (Some(true), Some(stored)) => {
                sqlx::query(
                    r#"
                    INSERT INTO app_settings (key, value, updated_at)
                    VALUES ($1, $2, NOW())
                    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
                    "#,
                )
                .bind(format!("captcha.{field}"))
                .bind(stored)
                .execute(&mut *tx)
                .await?;
                changed.push(field);
            }
            (Some(true), None) => {
                return Err(AppError::bad_request("invalid field value"));
            }
        }
    }
    tx.commit().await?;

    let after = crate::captcha::resolve(&state)
        .await
        .map(|g| json!({ "enabled": true, "provider": g.provider.as_str() }));

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "settings.captcha_update",
            resource_type: "settings",
            resource_id: Some("captcha".into()),
            detail: json!({ "changed": changed, "cleared": clear, "before": before, "after": after }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "settings_captcha",
        None,
        Some(actor.id),
        crate::notify::events::admin_action(
            "CAPTCHA settings changed",
            &actor.email,
            &[
                ("Changed", changed.join(", ")),
                ("Cleared", clear.join(", ")),
            ],
        ),
    )
    .await;

    let gate = crate::captcha::resolve(&state).await;
    let mut view = captcha_view(&gate);
    view["changed"] = json!(changed);
    view["cleared"] = json!(clear);
    view["overridden"] = json!(captcha_overridden(&state.pool).await?);
    Ok(Json(view))
}

#[derive(Debug, Deserialize)]
pub struct CaptchaReset {
    fields: Option<String>,
}

async fn reset_captcha(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Query(query): Query<CaptchaReset>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    let requested: Option<Vec<String>> = query.fields.map(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    });
    let before = crate::captcha::resolve(&state)
        .await
        .map(|g| json!({ "enabled": true, "provider": g.provider.as_str() }));
    let deleted = match &requested {
        Some(fields) => {
            for field in fields {
                if !CAPTCHA_FIELDS.contains(&field.as_str()) {
                    return Err(AppError::bad_request(format!("unknown field {field}")));
                }
            }
            let keys: Vec<String> = fields.iter().map(|f| format!("captcha.{f}")).collect();
            sqlx::query("DELETE FROM app_settings WHERE key = ANY($1)")
                .bind(&keys)
                .execute(&state.pool)
                .await?
                .rows_affected()
        }
        None => sqlx::query("DELETE FROM app_settings WHERE key LIKE 'captcha.%'")
            .execute(&state.pool)
            .await?
            .rows_affected(),
    };

    let after = crate::captcha::resolve(&state)
        .await
        .map(|g| json!({ "enabled": true, "provider": g.provider.as_str() }));
    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "settings.captcha_reset",
            resource_type: "settings",
            resource_id: Some("captcha".into()),
            detail: json!({
                "fields": requested,
                "rows_deleted": deleted,
                "before": before,
                "after": after,
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "settings_captcha_reset",
        None,
        Some(actor.id),
        crate::notify::events::admin_action(
            "CAPTCHA settings reset",
            &actor.email,
            &[("Fields cleared", fields_label(&requested))],
        ),
    )
    .await;

    let gate = crate::captcha::resolve(&state).await;
    let mut view = captcha_view(&gate);
    view["rows_deleted"] = json!(deleted);
    view["overridden"] = json!(captcha_overridden(&state.pool).await?);
    Ok(Json(view))
}

// --- Branding ---
//
// The product name the UI shows on the sign-in page, the setup wizard, the
// sidebar and the document title. One string, env (`SIGNET_BRAND_NAME`)
// > "Signet" — not editable from the dashboard (migration 048 dropped the
// stored override; the value is a deployment decision, not a settings row).
// Rendered as text everywhere (never HTML), and served publicly because the
// pages that show it are unauthenticated.

pub const BRANDING_ENV: &str = "SIGNET_BRAND_NAME";
const DEFAULT_BRAND: &str = "Signet";

/// The effective product name: the environment over the built-in default.
pub fn brand_name() -> String {
    std::env::var(BRANDING_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_BRAND.to_string())
}

const LOGO_KEY: &str = "branding.logo";

/// The unauthenticated read the sign-in/reset/setup pages mount on.
pub async fn public_branding(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "name": brand_name(),
        "logo_url": logo_url(&state.pool).await.ok().flatten(),
    }))
}

/// A versioned URL for the logo, or `None` when no image is stored.
///
/// The version (row `updated_at` in milliseconds) makes the immutable cache
/// header safe: replacing the logo changes the URL, so no client keeps the
/// old image after an upload.
async fn logo_url(pool: &PgPool) -> Result<Option<String>, sqlx::Error> {
    let version: Option<i64> = sqlx::query_scalar(
        "SELECT (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint \
         FROM app_settings WHERE key = 'branding.logo'",
    )
    .fetch_optional(pool)
    .await?;
    Ok(version.map(|v| format!("/api/v1/branding/logo?v={v}")))
}

/// The stored logo as `(mime, bytes)`, validated again on the way out.
async fn stored_logo(pool: &PgPool) -> AppResult<Option<(String, Vec<u8>)>> {
    let stored: Option<Value> = sqlx::query_scalar("SELECT value FROM app_settings WHERE key = $1")
        .bind(LOGO_KEY)
        .fetch_optional(pool)
        .await?;
    let Some(value) = stored else {
        return Ok(None);
    };
    let mime = value
        .get("mime")
        .and_then(Value::as_str)
        .unwrap_or("image/png")
        .to_string();
    let data = value
        .get("data")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let bytes = STANDARD
        .decode(data)
        .map_err(|_| anyhow::anyhow!("stored logo is not valid base64"))?;
    Ok(Some((mime, bytes)))
}

/// Public image endpoint for the configured logo (404 when unset).
pub async fn public_branding_logo(State(state): State<AppState>) -> AppResult<Response> {
    let Some((mime, bytes)) = stored_logo(&state.pool).await? else {
        return Err(AppError::NotFound("no logo configured".into()));
    };
    let content_type = match mime.as_str() {
        "image/png" => "image/png",
        "image/jpeg" => "image/jpeg",
        "image/webp" => "image/webp",
        _ => return Err(AppError::NotFound("no logo configured".into())),
    };
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

async fn get_branding(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    Ok(Json(json!({
        "name": brand_name(),
        "env_fallback": std::env::var(BRANDING_ENV).ok(),
        "logo_set": stored_logo(&state.pool).await?.is_some(),
        "logo_url": logo_url(&state.pool).await?,
    })))
}

/// Logo upload payload: a base64 data URL produced by the browser file input.
#[derive(Debug, Deserialize)]
pub struct BrandingLogoPatch {
    data_url: String,
}

/// 256 KiB decoded. Logos are shown at 32–40 px; anything larger is a mistake
/// and only bloats every settings read.
const LOGO_MAX_BYTES: usize = 256 * 1024;

/// Parses and validates an uploaded logo.
///
/// SVG is deliberately not accepted: served from this origin, a navigated-to
/// SVG can execute script (stored XSS), and `<img>` is not a sufficient
/// sandbox for every browser. Raster formats are checked against their magic
/// bytes so a mislabeled payload cannot be stored under an image MIME.
fn decode_logo(data_url: &str) -> AppResult<(String, Vec<u8>)> {
    let (meta, payload) = data_url
        .split_once(',')
        .ok_or_else(|| AppError::bad_request("logo must be a base64 data URL"))?;
    let mime = meta
        .strip_prefix("data:")
        .and_then(|m| m.strip_suffix(";base64"))
        .ok_or_else(|| AppError::bad_request("logo must be a base64 data URL"))?;
    if !matches!(mime, "image/png" | "image/jpeg" | "image/webp") {
        return Err(AppError::bad_request(
            "logo must be PNG, JPEG or WebP (SVG is not accepted)",
        ));
    }
    let bytes = STANDARD
        .decode(payload)
        .map_err(|_| AppError::bad_request("logo is not valid base64"))?;
    if bytes.is_empty() {
        return Err(AppError::bad_request("logo is empty"));
    }
    if bytes.len() > LOGO_MAX_BYTES {
        return Err(AppError::bad_request(format!(
            "logo must be at most {} KB",
            LOGO_MAX_BYTES / 1024
        )));
    }
    let magic_ok = match mime {
        "image/png" => bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
        "image/jpeg" => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
        "image/webp" => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        _ => false,
    };
    if !magic_ok {
        return Err(AppError::bad_request(
            "logo does not look like a PNG, JPEG or WebP image",
        ));
    }
    Ok((mime.to_string(), bytes))
}

async fn put_branding_logo(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<BrandingLogoPatch>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let (mime, bytes) = decode_logo(&body.data_url)?;
    let encoded = STANDARD.encode(&bytes);

    sqlx::query(
        r#"
        INSERT INTO app_settings (key, value, updated_at)
        VALUES ($1, $2, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        "#,
    )
    .bind(LOGO_KEY)
    .bind(json!({ "mime": mime, "data": encoded }))
    .execute(&state.pool)
    .await?;

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "settings.branding_logo_update",
            resource_type: "settings",
            resource_id: Some("branding".into()),
            detail: json!({ "mime": mime, "bytes": bytes.len() }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(json!({
        "logo_set": true,
        "logo_url": logo_url(&state.pool).await?,
    })))
}

async fn delete_branding_logo(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let removed = sqlx::query("DELETE FROM app_settings WHERE key = $1")
        .bind(LOGO_KEY)
        .execute(&state.pool)
        .await?
        .rows_affected()
        > 0;

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "settings.branding_logo_remove",
            resource_type: "settings",
            resource_id: Some("branding".into()),
            detail: json!({ "removed": removed }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(json!({ "logo_set": false, "logo_url": null })))
}
