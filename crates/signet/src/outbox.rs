//! Durable outbound delivery: webhooks, email and OIDC back-channel logout,
//! with backoff.
//!
//! Both sides of this module used to be best-effort in the worst way. Webhook
//! dispatch was a spawned task with a single attempt — a restart lost in-flight
//! dispatches and a receiver blip lost the event permanently. The reset email
//! was awaited inline, coupling the account-recovery request to whatever the
//! SMTP relay felt like that day.
//!
//! The outbox inverts the ownership: callers *enqueue* (one synchronous INSERT,
//! cheap and durable), and a background worker delivers with backoff
//! (`1m → 5m → 30m`, five attempts, then the row is dropped with its last
//! error). Delivery latency is the poll interval, which is fine for operational
//! notifications; the guarantee is "enqueued means at-least-five-attempts",
//! which fire-and-forget never had.

use crate::state::AppState;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::time::Duration;
use uuid::Uuid;

/// Delivery attempt schedule. Index = attempt number; the 6th failure drops
/// the row.
const BACKOFF: &[Duration] = &[
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(30 * 60),
    Duration::from_secs(30 * 60),
    Duration::from_secs(30 * 60),
];

/// How often the worker looks for due rows.
const POLL: Duration = Duration::from_secs(10);

/// One webhook delivery, enqueued durably.
pub async fn enqueue_webhook(state: &AppState, event_id: Uuid, payload: &Value) -> Result<()> {
    // Only webhooks subscribed to this action - or to everything (an empty
    // `events` array is the pre-subscription behaviour, and what existing
    // rows read as).
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM webhooks WHERE enabled AND kind IS NOT NULL \
         AND (events = '{}' OR $1::text = ANY(events))",
    )
    .bind(payload.get("action").and_then(|a| a.as_str()).unwrap_or(""))
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        return Ok(());
    }
    for (webhook_id,) in &rows {
        sqlx::query(
            r#"
            INSERT INTO outbox (id, kind, webhook_id, event_id, payload)
            VALUES ($1, 'webhook', $2, $3, $4)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(webhook_id)
        .bind(event_id)
        .bind(payload)
        .execute(&state.pool)
        .await
        .map_err(|e| anyhow!("enqueue webhook delivery: {e}"))?;
    }
    Ok(())
}

/// One operational health alert, enqueued durably for every receiver that
/// opted in (`webhooks.health_alerts`).
///
/// The payload is Alertmanager-webhook-shaped (see `crate::health`), so an
/// Alertmanager receiver or any JSON consumer can parse it unchanged. These
/// deliveries carry no audit event — `event_id` stays NULL and the delivery
/// history shows the alert itself.
pub async fn enqueue_health_alert(state: &AppState, payload: &Value) -> Result<()> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM webhooks WHERE enabled AND kind IS NOT NULL AND health_alerts",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    for (webhook_id,) in &rows {
        sqlx::query(
            r#"
            INSERT INTO outbox (id, kind, webhook_id, payload)
            VALUES ($1, 'webhook', $2, $3)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(webhook_id)
        .bind(payload)
        .execute(&state.pool)
        .await
        .map_err(|e| anyhow!("enqueue health alert delivery: {e}"))?;
    }
    Ok(())
}

/// One email, enqueued durably.
///
/// `log_body` rides along for the dev fallback (see [`crate::email`]). The body
/// can carry a one-time reset link, so it is sealed with the application key
/// before it touches the table.
pub async fn enqueue_email(
    state: &AppState,
    to: &str,
    subject: &str,
    body: &str,
    log_body: bool,
) -> Result<()> {
    let sealed = state.encryptor.encrypt(body);
    sqlx::query(
        r#"
        INSERT INTO outbox (id, kind, email_to, email_subject, email_body_enc, email_log_body)
        VALUES ($1, 'email', $2, $3, $4, $5)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(to)
    .bind(subject)
    .bind(&sealed)
    .bind(log_body)
    .execute(&state.pool)
    .await
    .map_err(|e| anyhow!("enqueue email: {e}"))?;
    Ok(())
}

/// One OIDC Back-Channel Logout notification per relying party, enqueued
/// durably.
///
/// The row stores the subject and the already-resolved target (client id and
/// its `backchannel_logout_uri`) rather than a signed logout token: the
/// token's `exp` is short (120 s), so a retry minutes later needs a fresh
/// signature, and the worker mints one per attempt. The `sid` rides along so
/// the logout token can name the RP session that was ended.
pub async fn enqueue_backchannel_logout(
    state: &AppState,
    sub: &str,
    sid: Option<Uuid>,
    targets: &[(String, String)],
) -> Result<()> {
    for (client_id, uri) in targets {
        let payload = serde_json::json!({
            "sub": sub,
            "client_id": client_id,
            "uri": uri,
            "sid": sid.map(|s| s.to_string()),
        });
        sqlx::query(
            r#"
            INSERT INTO outbox (id, kind, payload)
            VALUES ($1, 'backchannel', $2)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(&payload)
        .execute(&state.pool)
        .await
        .map_err(|e| anyhow!("enqueue back-channel logout: {e}"))?;
    }
    Ok(())
}

/// Starts the delivery worker. Called once from `build_app`.
///
/// Supervised (`crate::supervise`): this loop is the only thing standing
/// between a webhook subscriber and silence, so a panic in one delivery pass
/// restarts the worker rather than quietly ending delivery for the life of
/// the process.
pub fn spawn(state: AppState) {
    crate::supervise::spawn("outbox", state, |state| async move {
        let mut ticker = tokio::time::interval(POLL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(e) = drain_due(&state).await {
                tracing::warn!(error = %e, "outbox delivery pass failed; retrying next tick");
            }
        }
    });
}

/// One row claimed for delivery. A struct instead of a ten-tuple:
/// `sqlx::FromRow` keeps the SELECT honest about column names, and the match
/// below reads like the domain.
#[derive(sqlx::FromRow)]
struct OutboxRow {
    id: Uuid,
    kind: String,
    webhook_id: Option<Uuid>,
    event_id: Option<Uuid>,
    payload: Option<Value>,
    email_to: Option<String>,
    email_subject: Option<String>,
    email_body_enc: Option<String>,
    email_log_body: Option<bool>,
    attempts: i32,
}

/// Delivers every row whose backoff has elapsed. Bounded per pass by the
/// due-index select; a large backlog drains over ticks.
///
/// Public so DB-backed tests can drive one pass without waiting for the poll
/// interval (the worker loop is the only production caller).
pub async fn drain_due(state: &AppState) -> Result<()> {
    // Queue depth for the alerting gauge, read at the top of every pass.
    // Computed before the claim so a wedged worker (one that stops draining)
    // leaves the number high instead of hiding behind its own successful
    // claims.
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM outbox WHERE attempts < 5 AND next_attempt_at <= NOW()",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    crate::metrics::set_outbox_pending(pending);

    let rows = claim_due(state).await?;
    for row in rows {
        deliver_row(state, row).await?;
    }
    Ok(())
}

/// Delivers just the outbox row with `id`, regardless of how much unrelated
/// traffic is queued ahead of it.
///
/// Tests use this to drive their own notification deterministically: the
/// production pass is bounded at 200 rows and shared across every test in the
/// binary, so a concurrent test's email or webhook backlog can (and does)
/// push a fresh row out of one batch. The production worker never calls this.
/// Returns `Ok(false)` when the row is gone (already delivered, dropped, or
/// claimed by another pass).
pub async fn deliver_row_by_id(state: &AppState, id: Uuid) -> Result<bool> {
    let Some(row) = claim_row(state, id).await? else {
        return Ok(false);
    };
    deliver_row(state, row).await?;
    Ok(true)
}

/// Claims every due row (one atomic `UPDATE ... FOR UPDATE SKIP LOCKED`) and
/// counts the attempts.
///
/// The claim is one atomic UPDATE whose row selector takes `FOR UPDATE SKIP
/// LOCKED`, so two replicas polling together each get disjoint rows - the
/// plain SELECT this used to be would let both workers take the same batch and
/// deliver every webhook and email twice. The claim itself counts the attempt
/// and pushes `next_attempt_at` two minutes out: a worker that dies
/// mid-delivery leaves the row to be retried, and a row poisoned enough to
/// crash the worker every pass still runs out of attempts and drops like any
/// other failure.
async fn claim_due(state: &AppState) -> Result<Vec<OutboxRow>> {
    let rows: Vec<OutboxRow> = sqlx::query_as(
        r#"
            WITH due AS (
                SELECT id FROM outbox
                WHERE attempts < 5 AND next_attempt_at <= NOW()
                ORDER BY next_attempt_at
                LIMIT 200
                FOR UPDATE SKIP LOCKED
            )
            UPDATE outbox o
            SET attempts = o.attempts + 1, next_attempt_at = NOW() + INTERVAL '2 minutes'
            FROM due
            WHERE o.id = due.id
            RETURNING o.id, o.kind, o.webhook_id, o.event_id, o.payload,
                      o.email_to, o.email_subject, o.email_body_enc,
                      o.email_log_body, o.attempts
            "#,
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(rows)
}

/// Claims one specific row with the same bookkeeping as [`claim_due`].
async fn claim_row(state: &AppState, id: Uuid) -> Result<Option<OutboxRow>> {
    let row: Option<OutboxRow> = sqlx::query_as(
        r#"
            UPDATE outbox o
            SET attempts = o.attempts + 1, next_attempt_at = NOW() + INTERVAL '2 minutes'
            WHERE o.id = $1 AND o.attempts < 5 AND o.next_attempt_at <= NOW()
            RETURNING o.id, o.kind, o.webhook_id, o.event_id, o.payload,
                      o.email_to, o.email_subject, o.email_body_enc,
                      o.email_log_body, o.attempts
            "#,
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    Ok(row)
}

/// Delivers one claimed row and settles it: deleted on success, rescheduled
/// with backoff on failure, dropped after the final attempt.
async fn deliver_row(state: &AppState, row: OutboxRow) -> Result<()> {
    let result = match row.kind.as_str() {
        // `event_id` is `None` for health-alert deliveries — they have no
        // audit event behind them, and the delivery history renders the alert
        // itself instead of an event link.
        "webhook" => match (row.webhook_id, row.payload) {
            (Some(webhook_id), Some(payload)) => {
                deliver_webhook(state, webhook_id, row.event_id, row.attempts, &payload).await
            }
            _ => Err(anyhow!("outbox row {} is missing webhook fields", row.id)),
        },
        "email" => match (&row.email_to, &row.email_subject, &row.email_body_enc) {
            (Some(to), Some(subject), Some(sealed)) => {
                let body = state
                    .encryptor
                    .decrypt(sealed)
                    .ok_or_else(|| anyhow!("outbox row {} body cannot be decrypted", row.id))?;
                crate::email::send(
                    state,
                    to,
                    subject,
                    &body,
                    row.email_log_body.unwrap_or(false),
                )
                .await
            }
            _ => Err(anyhow!("outbox row {} is missing email fields", row.id)),
        },
        "backchannel" => match &row.payload {
            Some(payload) => deliver_backchannel_logout(state, payload).await,
            None => Err(anyhow!(
                "outbox row {} is missing backchannel payload",
                row.id
            )),
        },
        other => Err(anyhow!("outbox row {} has unknown kind {other}", row.id)),
    };

    match result {
        Ok(()) => {
            sqlx::query("DELETE FROM outbox WHERE id = $1")
                .bind(row.id)
                .execute(&state.pool)
                .await?;
        }
        Err(e) => {
            // `attempts` was already counted at claim time, so this is the
            // attempt number that just failed: schedule the retry after the
            // matching backoff, or drop when the last one failed.
            if let Some(backoff) = BACKOFF.get((row.attempts - 1) as usize) {
                sqlx::query(
                    "UPDATE outbox SET next_attempt_at = NOW() + $2::interval, \
                     last_error = $3 WHERE id = $1",
                )
                .bind(row.id)
                .bind(backoff.as_secs().to_string() + " seconds")
                .bind(e.to_string())
                .execute(&state.pool)
                .await?;
            } else {
                tracing::warn!(error = %e, row = %row.id, attempts = row.attempts, "outbox row dropped after final attempt");
                crate::metrics::inc_outbox_dropped();
                sqlx::query("DELETE FROM outbox WHERE id = $1")
                    .bind(row.id)
                    .execute(&state.pool)
                    .await?;
            }
        }
    }
    Ok(())
}

/// The single-attempt delivery moved verbatim from `webhooks::dispatch` —
/// same validation, same pinning, same recording; only the ownership changed.
async fn deliver_webhook(
    state: &AppState,
    webhook_id: Uuid,
    event_id: Option<Uuid>,
    attempt: i32,
    payload: &Value,
) -> Result<()> {
    let wh: Option<(Uuid, String, Option<String>, String)> =
        sqlx::query_as("SELECT id, url, secret_enc, kind FROM webhooks WHERE id = $1 AND enabled")
            .bind(webhook_id)
            .fetch_optional(&state.pool)
            .await?;
    let Some((id, url, secret_enc, kind)) = wh else {
        // Receiver deleted or disabled while the row waited: nothing to
        // deliver, and retrying would never help.
        return Ok(());
    };
    let wh = crate::webhooks::WebhookRef {
        id,
        url,
        secret_enc,
        kind,
    };
    crate::webhooks::attempt_delivery(state, &wh, event_id, attempt, payload).await
}

/// Delivers one OIDC Back-Channel Logout notification.
///
/// Each attempt mints a fresh logout token (the previous attempt's token may
/// have expired while the row waited in backoff): `iss`/`aud`/`sub`/`iat`/
/// `exp`/`jti`/`events` per the spec, plus `sid` when the enqueue carried one.
/// `sub` is the OIDC subject. A non-2xx answer is an error so the outbox
/// retries it; the token is short-lived and single-use (`jti`), so an RP that
/// rejects a retry has not seen the first one.
async fn deliver_backchannel_logout(state: &AppState, payload: &Value) -> Result<()> {
    let sub = payload
        .get("sub")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("backchannel payload has no sub"))?;
    let client_id = payload
        .get("client_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("backchannel payload has no client_id"))?;
    let uri = payload
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("backchannel payload has no uri"))?;
    let sid = payload
        .get("sid")
        .and_then(Value::as_str)
        .map(str::to_string);

    let now = chrono::Utc::now().timestamp();
    let mut claims = serde_json::json!({
        "iss": state.issuer(),
        "aud": client_id,
        "sub": sub,
        "iat": now,
        "exp": now + 120,
        "jti": Uuid::new_v4().to_string(),
        "events": {
            "http://schemas.openid.net/event/backchannel-logout": {}
        },
    });
    if let Some(sid) = &sid {
        claims["sid"] = serde_json::json!(sid);
    }
    let token = state
        .keys
        .load()
        .encode(&claims)
        .map_err(|e| anyhow!("sign back-channel logout token: {e}"))?;
    let target = url::Url::parse(uri).map_err(|e| anyhow!("backchannel_logout_uri: {e}"))?;
    let (client, pinned) =
        crate::outbound::pinned_client(uri, state.config.outbound_allow_private).await?;
    // form-encoded `logout_token=...` per the spec; 200 expected, body ignored.
    let resp = client
        .post(pinned)
        .form(&[("logout_token", token.as_str())])
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| anyhow!("back-channel logout request to {target}: {e}"))?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(anyhow!(
            "back-channel logout to {target} rejected with status {}",
            resp.status()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::BACKOFF;
    use std::time::Duration;

    /// The retry contract the docs, the alert rules and the dropped-row
    /// metric all assume: five attempts on a 1m → 5m → 30m ladder, then the
    /// row is gone. `deliver_row` drops exactly when the schedule has no
    /// entry for the failed attempt, so both halves are pinned here.
    #[test]
    fn the_retry_schedule_is_five_attempts_then_drop() {
        assert_eq!(BACKOFF.len(), 5);
        assert_eq!(BACKOFF[0], Duration::from_secs(60));
        assert_eq!(BACKOFF[1], Duration::from_secs(5 * 60));
        assert_eq!(BACKOFF.last(), Some(&Duration::from_secs(30 * 60)));

        // `attempts` is counted at claim time, so the first failure is
        // attempt 1 and lands on BACKOFF[0].
        for attempt in 1..=5i32 {
            assert!(
                BACKOFF.get((attempt - 1) as usize).is_some(),
                "attempt {attempt} must be retried"
            );
        }
        for attempt in 6..=9i32 {
            assert!(
                BACKOFF.get((attempt - 1) as usize).is_none(),
                "attempt {attempt} must be dropped"
            );
        }
    }
}
