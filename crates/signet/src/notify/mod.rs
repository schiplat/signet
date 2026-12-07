//! Security-alert notifications.
//!
//! The catalogue ([`catalog`]) says which event alerts whom; this module owns
//! the machinery around it: reading the switches, resolving recipients,
//! batching, and handing the result to the outbox.
//!
//! Two things are deliberately **not** here:
//!
//! * Flow email (reset links, signup verification, address confirmation). Those
//!   are part of a flow — switching them off would break account recovery — so
//!   they stay where they are and never pass through this module.
//! * Delivery goes to **two channels per recipient**: an in-app notification
//!   row (the bell in the top bar) and an email via [`crate::outbox`]
//!   (durability, retry, log fallback when no relay). The in-app channel needs
//!   no relay, so alerts stay visible exactly when a broken or absent relay
//!   matters most. A per-recipient hourly cap bounds each alert type - see
//!   [`RATE_PER_HOUR`].
//!
//! No audit hook: dispatch is an explicit, typed call. Two reasons. `setup.complete`
//! is written by `record_in_tx`, which has no fan-out by design (nothing is
//! configured yet at setup time), so a hook on `audit::write` would silently
//! miss it. And a hook could only see the event's `detail` string, while the
//! templates want named facts.

pub mod api;
pub mod catalog;
pub mod composer;
pub mod events;

use crate::notify::catalog::{AlertSpec, Audience};
use crate::notify::composer::Email;
use crate::state::AppState;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// `app_settings` key holding one alert's switch.
fn switch_key(spec: &AlertSpec) -> String {
    format!("alerts.{}", spec.key)
}

/// Key of the master switch.
const MASTER_KEY: &str = "alerts.enabled";

/// The most messages of one alert type one recipient can receive per hour.
///
/// Every switch can be turned off, but nothing stopped a loop from burying one
/// inbox - and an inbox buried in alerts is how alerts end up switched off for
/// everyone. The cap is per recipient AND per alert type: a busy day of
/// password changes and passkey edits still delivers each stream at full rate.
/// Counted over the in-app rows (both channels write one), so the mail side is
/// bounded by the same gate. The audit log keeps everything; the cap only
/// drops the notification copies.
const RATE_PER_HOUR: i64 = 20;

/// The instance master switch state (default on).
pub async fn master_enabled(pool: &PgPool) -> bool {
    let master: Option<Value> = sqlx::query_scalar("SELECT value FROM app_settings WHERE key = $1")
        .bind(MASTER_KEY)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    master.and_then(|v| v.as_bool()).unwrap_or(true)
}

/// The effective state of the **administrator** alerts, from `app_settings`.
///
/// Account alerts are not here: they are per-user preferences (see
/// [`user_switches`]). A missing row reads its `default_on`, so an upgraded
/// instance keeps every alert it already had and never silently loses one to a
/// table that predates the catalogue.
pub async fn admin_switches(pool: &PgPool) -> Vec<(&'static AlertSpec, bool)> {
    let rows: Vec<(String, Value)> =
        sqlx::query_as("SELECT key, value FROM app_settings WHERE key LIKE 'alerts.%'")
            .fetch_all(pool)
            .await
            .unwrap_or_default();
    let stored: std::collections::HashMap<&str, bool> = rows
        .iter()
        .filter_map(|(k, v)| v.as_bool().map(|b| (k.as_str(), b)))
        .collect();
    catalog::ALERTS
        .iter()
        .filter(|spec| spec.audience == Audience::AdminsExceptActor)
        .map(|spec| {
            let on = stored
                .get(switch_key(spec).as_str())
                .copied()
                .unwrap_or(spec.default_on);
            (spec, on)
        })
        .collect()
}

/// The effective state of this user's **account** alerts, from
/// `user_alert_preferences`.
///
/// A missing row reads the catalogue default, so an upgrade never silently
/// changes what a person receives.
pub async fn user_switches(pool: &PgPool, user_id: Uuid) -> Vec<(&'static AlertSpec, bool)> {
    let rows: Vec<(String, bool)> =
        sqlx::query_as("SELECT alert_key, enabled FROM user_alert_preferences WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
    let stored: std::collections::HashMap<&str, bool> =
        rows.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    catalog::ALERTS
        .iter()
        .filter(|spec| spec.audience == Audience::Account)
        .map(|spec| {
            let on = stored.get(spec.key).copied().unwrap_or(spec.default_on);
            (spec, on)
        })
        .collect()
}

/// True when this alert may send to this account right now: the instance
/// master switch is on and the account's own preference is on.
///
/// A [`catalog::MANDATORY_ACCOUNT_ALERTS`] key skips the stored preference:
/// takeover signals reach the owner even if an older row - or a hijacked
/// session - said otherwise. The master switch still governs them; it is the
/// incident brake an administrator needs, and the settings-change notice is
/// what guards it.
async fn allowed_for_account(pool: &PgPool, spec: &AlertSpec, account_id: Uuid) -> bool {
    if !master_enabled(pool).await {
        return false;
    }
    if catalog::is_mandatory(spec.key) {
        return true;
    }
    let own: Option<bool> = sqlx::query_scalar(
        "SELECT enabled FROM user_alert_preferences WHERE user_id = $1 AND alert_key = $2",
    )
    .bind(account_id)
    .bind(spec.key)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    own.unwrap_or(spec.default_on)
}

/// True when this alert may send to the administrators: the instance master
/// switch and the instance-level switch are both on.
async fn allowed_for_admins(pool: &PgPool, spec: &AlertSpec) -> bool {
    if !master_enabled(pool).await {
        return false;
    }
    let own: Option<Value> = sqlx::query_scalar("SELECT value FROM app_settings WHERE key = $1")
        .bind(switch_key(spec))
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    own.and_then(|v| v.as_bool()).unwrap_or(spec.default_on)
}

/// The one gate both dispatch paths use, chosen by the spec's audience.
async fn allowed(pool: &PgPool, spec: &AlertSpec, account_id: Option<Uuid>) -> bool {
    match spec.audience {
        Audience::AdminsExceptActor => allowed_for_admins(pool, spec).await,
        // Actor-only (setup) and account alerts both follow the account's
        // preference; setup runs before any preference exists, so the default
        // applies.
        Audience::Account | Audience::Actor => match account_id {
            Some(id) => allowed_for_account(pool, spec, id).await,
            None => master_enabled(pool).await,
        },
    }
}

/// One recipient: who to tell, and where.
pub struct Recipient {
    pub user_id: Uuid,
    pub email: String,
}

/// Resolves the audience to recipients, excluding `actor_id`.
///
/// Returns an empty list rather than an error when nobody qualifies: a
/// single-administrator instance has no peers to alert, and that is a normal
/// state, not a failure.
async fn recipients(
    pool: &PgPool,
    audience: Audience,
    account_id: Option<Uuid>,
    actor_id: Option<Uuid>,
) -> Vec<Recipient> {
    match audience {
        Audience::Account => {
            let Some(id) = account_id else {
                return Vec::new();
            };
            let row: Option<(Uuid, String, String)> =
                sqlx::query_as("SELECT id, email, status FROM users WHERE id = $1")
                    .bind(id)
                    .fetch_optional(pool)
                    .await
                    .ok()
                    .flatten();
            // A suspended account still needs the "you were suspended" mail;
            // a deleted one has no address to read.
            row.map(|(id, email, _)| vec![Recipient { user_id: id, email }])
                .unwrap_or_default()
        }
        Audience::AdminsExceptActor => {
            let rows: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT id, email FROM users \
                 WHERE role = 'admin' AND status = 'active' AND ($1::uuid IS NULL OR id <> $1) \
                 ORDER BY email",
            )
            .bind(actor_id)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
            rows.into_iter()
                .map(|(user_id, email)| Recipient { user_id, email })
                .collect()
        }
        Audience::Actor => {
            let Some(id) = actor_id else {
                return Vec::new();
            };
            let row: Option<(Uuid, String)> =
                sqlx::query_as("SELECT id, email FROM users WHERE id = $1")
                    .bind(id)
                    .fetch_optional(pool)
                    .await
                    .ok()
                    .flatten();
            row.map(|(id, email)| vec![Recipient { user_id: id, email }])
                .unwrap_or_default()
        }
    }
}

/// Sends one alert, if its switches allow it.
///
/// `account_id` is the account the event concerns (for [`Audience::Account`]);
/// `actor_id` is who performed it (excluded from [`Audience::AdminsExceptActor`]
/// and the recipient of [`Audience::Actor`]).
///
/// Never fails the caller's operation: a mail problem is logged and dropped.
pub async fn dispatch(
    state: &AppState,
    key: &str,
    account_id: Option<Uuid>,
    actor_id: Option<Uuid>,
    message: Email,
) {
    send(state, key, account_id, actor_id, message).await;
}

/// Sends several alerts, batching by `(action, recipient)`.
///
/// A batch is one INSERT per distinct recipient: the bulk-disable path can
/// name two hundred accounts and produces one message per administrator, not
/// two hundred. Every message in the batch carries the same action (the caller
/// groups by nature of the operation); the digest body lists the targets.
pub async fn dispatch_many(
    state: &AppState,
    key: &str,
    account_ids: &[Option<Uuid>],
    actor_id: Option<Uuid>,
    build: impl Fn(&[Option<Uuid>]) -> Email,
) {
    let Some(spec) = catalog::spec_for_key(key) else {
        return;
    };
    let Some(first) = account_ids.first() else {
        return;
    };
    if !allowed(&state.pool, spec, *first).await {
        return;
    }
    let message = build(account_ids);
    let to = recipients(&state.pool, spec.audience, *first, actor_id).await;
    if to.is_empty() {
        tracing::debug!(
            key,
            audience = spec.audience.as_str(),
            "security alert has no recipients"
        );
        return;
    }
    let subject = message.subject_line().to_string();
    let body = message.render();
    for r in to {
        deliver(state, spec, r.user_id, &r.email, &subject, &body).await;
    }
}

async fn send(
    state: &AppState,
    key: &str,
    account_id: Option<Uuid>,
    actor_id: Option<Uuid>,
    message: Email,
) {
    let Some(spec) = catalog::spec_for_key(key) else {
        return;
    };
    if !allowed(&state.pool, spec, account_id).await {
        return;
    }
    let to = recipients(&state.pool, spec.audience, account_id, actor_id).await;
    if to.is_empty() {
        tracing::debug!(
            key,
            audience = spec.audience.as_str(),
            "security alert has no recipients"
        );
        return;
    }
    let subject = message.subject_line().to_string();
    let body = message.render();
    for r in to {
        deliver(state, spec, r.user_id, &r.email, &subject, &body).await;
    }
}

/// Delivers one message to one recipient on both channels.
///
/// The in-app row counts toward [`RATE_PER_HOUR`]: when the cap trips, both
/// channels fall silent for that (recipient, alert) pair until the hour rolls,
/// and the audit log keeps the events. The mail half still goes through the
/// outbox, so a configured-later relay delivers what was enqueued.
async fn deliver(
    state: &AppState,
    spec: &AlertSpec,
    user_id: Uuid,
    to: &str,
    subject: &str,
    body: &str,
) {
    let recent: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_notifications \
         WHERE user_id = $1 AND alert_key = $2 AND created_at > NOW() - INTERVAL '1 hour'",
    )
    .bind(user_id)
    .bind(spec.key)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if recent >= RATE_PER_HOUR {
        tracing::warn!(
            key = spec.key,
            user = %user_id,
            recent,
            "alert rate cap reached; dropping this copy (the audit log keeps the event)"
        );
        return;
    }

    if let Err(e) = sqlx::query(
        "INSERT INTO user_notifications (id, user_id, alert_key, subject, body) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(spec.key)
    .bind(subject)
    .bind(body)
    .execute(&state.pool)
    .await
    {
        tracing::warn!(error = %e, "in-app alert insert failed");
    }

    // The relay's own state decides email delivery: with no relay configured
    // the outbox row sits and the worker's log fallback records it. Nothing
    // here asks `email::configured` - a relay configured *after* the alert was
    // enqueued should still deliver it.
    if let Err(e) = crate::outbox::enqueue_email(
        state, to, subject, body,
        // Alert bodies carry no one-time credentials, so the dev log fallback
        // may print them; that is what makes the fallback usable.
        true,
    )
    .await
    {
        tracing::warn!(error = %e, to, subject, "security alert enqueue failed");
    }
}

// ── The settings API ─────────────────────────────────────────────────────

/// One alert row, in the shape the page renders.
fn alert_row(spec: &AlertSpec, enabled: bool) -> Value {
    json!({
        "key": spec.key,
        "action": spec.action,
        "audience": spec.audience.as_str(),
        "label": spec.label,
        "description": spec.description,
        "default": spec.default_on,
        "prominent": spec.prominent,
        "mandatory": catalog::is_mandatory(spec.key),
        "enabled": enabled,
    })
}

/// The account's own alert settings (any signed-in user).
///
/// Account alerts belong to the person they describe: everyone decides for
/// themselves. The instance master switch is reported (and can silence
/// everything), but it is not theirs to change — `admin` does.
pub async fn account_settings_view(state: &AppState, user_id: Uuid) -> Value {
    let switches = user_switches(&state.pool, user_id).await;
    let items: Vec<Value> = switches
        .iter()
        .map(|(spec, on)| alert_row(spec, *on))
        .collect();
    json!({
        "enabled": master_enabled(&state.pool).await,
        "smtp_configured": crate::email::configured(state).await,
        "alerts": items,
    })
}

/// The instance settings (administrators only).
///
/// Administrator alerts are instance configuration, and this view includes them
/// plus the master switch and the current recipient list. An account alert is
/// never in here: it has no instance-level switch to show.
pub async fn admin_settings_view(state: &AppState) -> Value {
    let pool = &state.pool;
    let switches = admin_switches(pool).await;
    let admin_recipients: Vec<String> = recipients(pool, Audience::AdminsExceptActor, None, None)
        .await
        .into_iter()
        .map(|r| r.email)
        .collect();
    let items: Vec<Value> = switches
        .iter()
        .map(|(spec, on)| alert_row(spec, *on))
        .collect();
    json!({
        "enabled": master_enabled(pool).await,
        "smtp_configured": crate::email::configured(state).await,
        // Named so the page can say "no one would receive these" instead of
        // letting the switches look effective while mailing nobody.
        "admin_recipients": admin_recipients,
        "alerts": items,
    })
}

/// The CLI half: the same switches and recipients, but enqueueing with the
/// encryptor directly (the command has a pool and a config, not an AppState).
///
/// Used by `signet admin create`, which is a recovery path — the instance's
/// other administrators should learn that a new one exists even when the
/// person who ran the command is standing at a shell.
pub async fn dispatch_cli(
    pool: &PgPool,
    encryptor: &crate::crypto::encryption::Encryptor,
    key: &str,
    actor_label: &str,
    message: Email,
) {
    let Some(spec) = catalog::spec_for_key(key) else {
        return;
    };
    if !allowed_for_admins(pool, spec).await {
        return;
    }
    let to = recipients(pool, spec.audience, None, None).await;
    if to.is_empty() {
        tracing::debug!(key, "CLI alert has no recipients");
        return;
    }
    let subject = message.subject_line().to_string();
    let body = message.render();
    for r in to {
        // The in-app row: the CLI path has no AppState, so the insert runs on
        // the pool directly, same as the outbox row below.
        if let Err(e) = sqlx::query(
            "INSERT INTO user_notifications (id, user_id, alert_key, subject, body) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(Uuid::new_v4())
        .bind(r.user_id)
        .bind(spec.key)
        .bind(&subject)
        .bind(&body)
        .execute(pool)
        .await
        {
            tracing::warn!(error = %e, "CLI in-app alert insert failed");
        }
        let sealed = encryptor.encrypt(&body);
        if let Err(e) = sqlx::query(
            "INSERT INTO outbox (id, kind, email_to, email_subject, email_body_enc, email_log_body) \
             VALUES ($1, 'email', $2, $3, $4, TRUE)",
        )
        .bind(Uuid::new_v4())
        .bind(&r.email)
        .bind(&subject)
        .bind(&sealed)
        .execute(pool)
        .await
        {
            tracing::warn!(error = %e, to = %r.email, actor = actor_label, "CLI alert enqueue failed");
        }
    }
}

/// Who to tell that the alert settings changed: the other administrators, or
/// the actor alone when there are none.
///
/// The fallback is what keeps the message deliverable on a single-admin
/// instance. Everywhere else, "not to the actor" is the rule; here, telling
/// nobody would defeat the purpose of the message, which exists precisely for
/// the case where alerts were switched off.
pub async fn admin_peers(state: &AppState, actor: &crate::models::User) -> Vec<Recipient> {
    let peers = recipients(
        &state.pool,
        Audience::AdminsExceptActor,
        None,
        Some(actor.id),
    )
    .await;
    if peers.is_empty() {
        vec![Recipient {
            user_id: actor.id,
            email: actor.email.clone(),
        }]
    } else {
        peers
    }
}

/// Applies the **account** alert preferences for one user.
///
/// Only account-audience keys are accepted: an administrator alert is instance
/// configuration and a user must not be able to switch it off for everyone.
/// Unknown keys are refused — a typo must not create a dead row that reads as
/// configured.
pub async fn apply_account_settings(
    pool: &PgPool,
    user_id: Uuid,
    changes: &std::collections::HashMap<String, bool>,
) -> crate::error::AppResult<()> {
    for key in changes.keys() {
        match catalog::spec_for_key(key) {
            Some(spec) if spec.audience == Audience::Account => {
                // Takeover signals are not opt-out. Turning one ON is fine (it
                // is the default anyway); turning it OFF is refused with the
                // reason, so the client can render why.
                if changes.get(key) == Some(&false) && catalog::is_mandatory(key) {
                    return Err(crate::error::AppError::forbidden(format!(
                        "{key} is a mandatory security alert and cannot be switched off"
                    )));
                }
            }
            Some(_) => {
                return Err(crate::error::AppError::forbidden(
                    "administrator alerts are instance configuration".to_string(),
                ))
            }
            None => {
                return Err(crate::error::AppError::bad_request(format!(
                    "unknown alert key: {key}"
                )))
            }
        }
    }
    for (key, on) in changes {
        sqlx::query(
            "INSERT INTO user_alert_preferences (user_id, alert_key, enabled, updated_at) \
             VALUES ($1, $2, $3, NOW()) \
             ON CONFLICT (user_id, alert_key) DO UPDATE \
             SET enabled = EXCLUDED.enabled, updated_at = NOW()",
        )
        .bind(user_id)
        .bind(key)
        .bind(on)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Applies the instance settings: the master switch and/or administrator alert
/// switches. Administrator-only at the route; account keys are refused here so
/// the two stores cannot be written through each other.
pub async fn apply_admin_settings(
    pool: &PgPool,
    master: Option<bool>,
    changes: &std::collections::HashMap<String, bool>,
) -> crate::error::AppResult<()> {
    for key in changes.keys() {
        match catalog::spec_for_key(key) {
            Some(spec) if spec.audience == Audience::AdminsExceptActor => {}
            Some(_) => {
                return Err(crate::error::AppError::bad_request(format!(
                    "{key} is a per-account preference, not an instance setting"
                )))
            }
            None => {
                return Err(crate::error::AppError::bad_request(format!(
                    "unknown alert key: {key}"
                )))
            }
        }
    }
    if let Some(on) = master {
        sqlx::query(
            "INSERT INTO app_settings (key, value, updated_at) VALUES ($1, $2, NOW()) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
        )
        .bind(MASTER_KEY)
        .bind(json!(on))
        .execute(pool)
        .await?;
    }
    for (key, on) in changes {
        let Some(spec) = catalog::spec_for_key(key) else {
            continue;
        };
        sqlx::query(
            "INSERT INTO app_settings (key, value, updated_at) VALUES ($1, $2, NOW()) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
        )
        .bind(switch_key(spec))
        .bind(json!(on))
        .execute(pool)
        .await?;
    }
    Ok(())
}
