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
//! * Delivery. [`crate::outbox`] owns durability and retry; a dispatch is one
//!   INSERT per message or one INSERT for a batch.
//!
//! No audit hook: dispatch is an explicit, typed call. Two reasons. `setup.complete`
//! is written by `record_in_tx`, which has no fan-out by design (nothing is
//! configured yet at setup time), so a hook on `audit::write` would silently
//! miss it. And a hook could only see the event's `detail` string, while the
//! templates want named facts.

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

/// The effective state of every switch, for the settings API and this module.
///
/// A missing row reads its `default_on`, so an upgraded instance keeps every
/// alert it already had and never silently loses one to a table that predates
/// the catalogue.
pub async fn switches(pool: &PgPool) -> Vec<(&'static AlertSpec, bool)> {
    let rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT key, value FROM app_settings WHERE key = 'alerts.enabled' OR key LIKE 'alerts.%'",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let stored: std::collections::HashMap<&str, bool> = rows
        .iter()
        .filter_map(|(k, v)| v.as_bool().map(|b| (k.as_str(), b)))
        .collect();
    catalog::ALERTS
        .iter()
        .map(|spec| {
            let on = stored
                .get(switch_key(spec).as_str())
                .copied()
                .unwrap_or(spec.default_on);
            (spec, on)
        })
        .collect()
}

/// True when this alert may send right now: the master switch is on and the
/// event's own switch is on.
async fn allowed(pool: &PgPool, spec: &AlertSpec) -> bool {
    let master: Option<Value> = sqlx::query_scalar("SELECT value FROM app_settings WHERE key = $1")
        .bind(MASTER_KEY)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    if !master.and_then(|v| v.as_bool()).unwrap_or(true) {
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

/// Resolves the addresses an audience names, excluding `actor_id`.
///
/// Returns an empty list rather than an error when nobody qualifies: a
/// single-administrator instance has no peers to alert, and that is a normal
/// state, not a failure.
async fn recipients(
    pool: &PgPool,
    audience: Audience,
    account_id: Option<Uuid>,
    actor_id: Option<Uuid>,
) -> Vec<String> {
    match audience {
        Audience::Account => {
            let Some(id) = account_id else {
                return Vec::new();
            };
            let row: Option<(String, String)> =
                sqlx::query_as("SELECT email, status FROM users WHERE id = $1")
                    .bind(id)
                    .fetch_optional(pool)
                    .await
                    .ok()
                    .flatten();
            // A suspended account still needs the "you were suspended" mail;
            // a deleted one has no address to read.
            row.map(|(email, _)| vec![email]).unwrap_or_default()
        }
        Audience::AdminsExceptActor => {
            let rows: Vec<(String,)> = sqlx::query_as(
                "SELECT email FROM users \
                 WHERE role = 'admin' AND status = 'active' AND ($1::uuid IS NULL OR id <> $1) \
                 ORDER BY email",
            )
            .bind(actor_id)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
            rows.into_iter().map(|(e,)| e).collect()
        }
        Audience::Actor => {
            let Some(id) = actor_id else {
                return Vec::new();
            };
            let row: Option<(String,)> = sqlx::query_as("SELECT email FROM users WHERE id = $1")
                .bind(id)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
            row.map(|(e,)| vec![e]).unwrap_or_default()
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
    if !allowed(&state.pool, spec).await {
        return;
    }
    let Some(first) = account_ids.first() else {
        return;
    };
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
    for address in to {
        enqueue(state, &address, &subject, &body).await;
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
    if !allowed(&state.pool, spec).await {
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
    for address in to {
        enqueue(state, &address, &subject, &body).await;
    }
}

async fn enqueue(state: &AppState, to: &str, subject: &str, body: &str) {
    // The relay's own state decides delivery: with no relay configured the
    // outbox row sits and the worker's log fallback records it. Nothing here
    // asks `email::configured` — a relay configured *after* the alert was
    // enqueued should still deliver it.
    if let Err(e) = crate::outbox::enqueue_email(
        state, to, subject, body,
        // Alert bodies carry no one-time credentials, so the dev log fallback
        // may print them; that is what makes the fallback usable.
        true,
    )
    .await
    {
        tracing::warn!(error = %e, to = %to, subject, "security alert enqueue failed");
    }
}

// ── The settings API ─────────────────────────────────────────────────────

/// The settings payload: the master switch, every alert's state, and who the
/// administrator alerts would currently reach.
pub async fn settings_view(state: &AppState) -> Value {
    let pool = &state.pool;
    let switches = switches(pool).await;
    let master: Option<Value> = sqlx::query_scalar("SELECT value FROM app_settings WHERE key = $1")
        .bind(MASTER_KEY)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    let admin_recipients = recipients(pool, Audience::AdminsExceptActor, None, None).await;
    let items: Vec<Value> = switches
        .iter()
        .map(|(spec, on)| {
            json!({
                "key": spec.key,
                "action": spec.action,
                "audience": spec.audience.as_str(),
                "label": spec.label,
                "description": spec.description,
                "default": spec.default_on,
                "enabled": on,
            })
        })
        .collect();
    json!({
        "enabled": master.and_then(|v| v.as_bool()).unwrap_or(true),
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
    if !allowed(pool, spec).await {
        return;
    }
    let to = recipients(pool, spec.audience, None, None).await;
    if to.is_empty() {
        tracing::debug!(key, "CLI alert has no recipients");
        return;
    }
    let subject = message.subject_line().to_string();
    let body = message.render();
    for address in to {
        let sealed = encryptor.encrypt(&body);
        if let Err(e) = sqlx::query(
            "INSERT INTO outbox (id, kind, email_to, email_subject, email_body_enc, email_log_body) \
             VALUES ($1, 'email', $2, $3, $4, TRUE)",
        )
        .bind(Uuid::new_v4())
        .bind(&address)
        .bind(&subject)
        .bind(&sealed)
        .execute(pool)
        .await
        {
            tracing::warn!(error = %e, to = %address, actor = actor_label, "CLI alert enqueue failed");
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
pub async fn admin_peers(state: &AppState, actor: &crate::models::User) -> Vec<String> {
    let peers = recipients(
        &state.pool,
        Audience::AdminsExceptActor,
        None,
        Some(actor.id),
    )
    .await;
    if peers.is_empty() {
        vec![actor.email.clone()]
    } else {
        peers
    }
}

/// Applies a patch: the master switch and/or a set of per-alert values.
///
/// Unknown keys are refused — a typo must not create a dead settings row that
/// reads as configured.
pub async fn apply_settings(
    pool: &PgPool,
    master: Option<bool>,
    changes: &std::collections::HashMap<String, bool>,
) -> crate::error::AppResult<()> {
    for key in changes.keys() {
        if catalog::spec_for_key(key).is_none() {
            return Err(crate::error::AppError::bad_request(format!(
                "unknown alert key: {key}"
            )));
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
