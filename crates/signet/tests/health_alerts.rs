//! Push-based health alerts (deploy.md §4.8): the evaluator's contract with
//! the outbox and the damping state.
//!
//! Pinned here: the first sighting starts the hold clock and notifies on the
//! *next* evaluation (once the hold has elapsed), a still-firing condition
//! does not re-notify inside the re-notify cadence, clearing the condition
//! sends one resolved push, and only receivers with `health_alerts` enabled
//! receive anything — audit-event subscribers are left alone.

mod common;

use serde_json::{json, Value};
use uuid::Uuid;

/// Inserts a generic webhook and returns its id.
async fn create_webhook(pool: &sqlx::PgPool, health_alerts: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO webhooks (id, url, kind, events, health_alerts) \
         VALUES ($1, 'https://ops.example.com/signet-hook', 'generic', '{}', $2)",
    )
    .bind(id)
    .bind(health_alerts)
    .execute(pool)
    .await
    .expect("insert webhook");
    id
}

/// A scheduled source whose `created_at` is 25 hours back: it has never run,
/// so the stale condition holds immediately.
async fn create_stale_source(pool: &sqlx::PgPool) -> uuid::Uuid {
    let id = Uuid::new_v4();
    let code = format!("stale-{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO directory_sources (id, code, name, kind, enabled, priority, config, \
         interval_minutes, created_at) \
         VALUES ($1, $2, $2, 'ldap', TRUE, 100, '{\"url\":\"ldaps://x\",\"bind_dn\":\"cn=a\",\
         \"base_dn\":\"dc=x\",\"username_attribute\":\"uid\",\"external_id_attribute\":\"entryUUID\"}', \
         60, NOW() - INTERVAL '25 hours')",
    )
    .bind(id)
    .bind(&code)
    .execute(pool)
    .await
    .expect("insert stale source");
    id
}

/// Resets the evaluator's damping state so a previous test's firings cannot
/// pre-condition this run.
async fn clear_alert_state(pool: &sqlx::PgPool) {
    sqlx::query("DELETE FROM app_settings WHERE key = 'health.alert_state'")
        .execute(pool)
        .await
        .expect("clear alert state");
}

/// The outbox rows enqueued for this webhook, newest last.
async fn deliveries(pool: &sqlx::PgPool, webhook_id: Uuid) -> Vec<Value> {
    sqlx::query_as::<_, (Value,)>(
        "SELECT payload FROM outbox WHERE kind = 'webhook' AND webhook_id = $1 \
         ORDER BY created_at ASC, id ASC",
    )
    .bind(webhook_id)
    .fetch_all(pool)
    .await
    .expect("outbox rows")
    .into_iter()
    .map(|(p,)| p)
    .collect()
}

#[tokio::test]
async fn a_stale_source_fires_once_then_resolves_when_fixed() {
    let Some(state) = common::state().await else {
        return;
    };
    clear_alert_state(&state.pool).await;

    let opted_in = create_webhook(&state.pool, true).await;
    let audit_only = create_webhook(&state.pool, false).await;
    let source = create_stale_source(&state.pool).await;

    // ── Evaluation 1: first sighting. The hold clock starts; nothing is sent.
    signet::health::evaluate(&state).await.expect("evaluate");
    assert!(
        deliveries(&state.pool, opted_in).await.is_empty(),
        "the first sighting only arms the condition"
    );

    // ── Evaluation 2: the hold (zero for the stale window) has elapsed, so
    // the first notification goes out — to the opted-in receiver only.
    signet::health::evaluate(&state).await.expect("evaluate");
    let rows = deliveries(&state.pool, opted_in).await;
    assert_eq!(rows.len(), 1, "one firing push: {rows:?}");
    assert_eq!(rows[0]["status"], json!("firing"), "{rows:?}");
    assert_eq!(
        rows[0]["alerts"][0]["labels"]["alertname"],
        json!("SignetDirectorySyncStale"),
        "{rows:?}"
    );
    assert!(
        deliveries(&state.pool, audit_only).await.is_empty(),
        "an audit-event subscriber must not receive health alerts"
    );

    // ── Evaluation 3: still firing, well inside the re-notify cadence —
    // silence.
    signet::health::evaluate(&state).await.expect("evaluate");
    assert_eq!(deliveries(&state.pool, opted_in).await.len(), 1);

    // ── The condition clears: one resolved push.
    sqlx::query("DELETE FROM directory_sources WHERE id = $1")
        .bind(source)
        .execute(&state.pool)
        .await
        .expect("remove the stale source");
    signet::health::evaluate(&state).await.expect("evaluate");
    let rows = deliveries(&state.pool, opted_in).await;
    assert_eq!(rows.len(), 2, "firing + resolved: {rows:?}");
    assert_eq!(rows[1]["status"], json!("resolved"), "{rows:?}");
    assert_eq!(
        rows[1]["alerts"][0]["labels"]["alertname"],
        json!("SignetDirectorySyncStale"),
        "{rows:?}"
    );
    assert!(
        rows[1]["alerts"][0]["endsAt"].is_string(),
        "the resolved alert names when it cleared: {rows:?}"
    );
    let ends = rows[1]["alerts"][0]["endsAt"].as_str().unwrap_or_default();
    let starts = rows[1]["alerts"][0]["startsAt"]
        .as_str()
        .unwrap_or_default();
    assert!(
        ends > starts,
        "endsAt is the clearing moment, after the firing began: {rows:?}"
    );

    // The damping state is clean: the condition was removed from it.
    let state_left: Option<Value> =
        sqlx::query_scalar("SELECT value FROM app_settings WHERE key = 'health.alert_state'")
            .fetch_one(&state.pool)
            .await
            .expect("state row");
    // Only the stale entry must be gone; the shared test database may
    // legitimately hold other firing conditions (concurrent suite runs leave
    // outbox rows behind, which arms the backlog condition).
    let stale_gone = state_left
        .as_ref()
        .and_then(|v| v.as_object())
        .map(|o| !o.contains_key("SignetDirectorySyncStale"))
        .unwrap_or(true);
    assert!(stale_gone, "the stale entry must be gone: {state_left:?}");

    // Cleanup: the webhook rows and any enqueued deliveries.
    for id in [opted_in, audit_only] {
        sqlx::query("DELETE FROM webhooks WHERE id = $1")
            .bind(id)
            .execute(&state.pool)
            .await
            .expect("delete webhook");
    }
    clear_alert_state(&state.pool).await;
}
