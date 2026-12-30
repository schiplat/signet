//! Push-based operational health alerts (deploy.md §4.8).
//!
//! The Prometheus rule set (`deploy/prometheus-alerts.yml`) is the pull-based
//! half of alerting; this module is the push half for deployments that run no
//! scraper: every five minutes it evaluates the same conditions the rules
//! watch — a scheduled directory source that has not fully succeeded in over
//! a day, unresolved sync conflicts, an outbox backlog — and delivers
//! Alertmanager-webhook-shaped payloads to every receiver that opted in
//! (`webhooks.health_alerts`), through the durable outbox like every other
//! notification.
//!
//! Firing follows the rule set's `for:` semantics: a condition must hold
//! across evaluations for its hold time before the first notification, and a
//! still-firing condition re-notifies on a slow cadence rather than every
//! tick. The firing state lives in `app_settings` (`health.alert_state`), so a
//! restart does not re-spam a condition that has been firing for days. A
//! condition that clears sends one `resolved` notification — the receiving
//! side of an on-call rotation needs the all-clear as much as the page.
//!
//! Single-active-instance is the supported topology (deploy.md §4.7): two
//! replicas evaluating concurrently would at worst double a notification, so
//! no cross-replica lock is taken.

use crate::state::AppState;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::time::Duration;

/// Evaluation cadence. Conditions carry their own hold times, so the tick is
/// only ever a handful of COUNT queries.
const EVALUATE_INTERVAL: Duration = Duration::from_secs(300);

/// How long a condition must hold before its first notification — the
/// `for:` clause of the matching Prometheus rule.
const SYNC_STALE_HOLD_SECS: i64 = 0; // the stale window itself is the hold
const CONFLICTS_HOLD_SECS: i64 = 3600; // matches `for: 1h`
const OUTBOX_HOLD_SECS: i64 = 900; // matches `for: 15m`

/// Re-notification cadence while a condition keeps firing.
const RENOTIFY_AFTER_SECS: i64 = 12 * 3600;

/// A scheduled source that has not fully succeeded in this long is stale —
/// the same 24h the `SignetDirectorySyncStale` rule fires on.
const SYNC_STALE_AFTER_SECS: i64 = 86_400;

/// The outbox backlog size that reads as "the worker is not draining" —
/// the same threshold the `SignetOutboxBacklog` rule fires on.
const OUTBOX_BACKLOG_ROWS: i64 = 50;

/// Where the firing state lives. One JSONB row, keyed by alert name.
const STATE_KEY: &str = "health.alert_state";

/// Starts the evaluator. Called once from `build_app`.
///
/// Supervised (`crate::supervise`): pushed alerts are the only channel that
/// volunteers an outage to the operator, so a panic in one evaluation
/// restarts the evaluator rather than silencing alerts for the life of the
/// process.
pub fn spawn(state: AppState) {
    crate::supervise::spawn("health-alerts", state, |state| async move {
        let mut ticker = tokio::time::interval(EVALUATE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(e) = evaluate(&state).await {
                tracing::warn!(error = %e, "health alert evaluation failed; retrying next tick");
            }
        }
    });
}

/// One evaluated condition: whether it is firing right now, and what the
/// notification should say.
struct Finding {
    name: &'static str,
    summary: String,
    description: String,
}

/// Reads the operational surface and returns the conditions currently firing.
async fn findings(state: &AppState) -> Result<Vec<Finding>, anyhow::Error> {
    let mut out = Vec::new();

    // Scheduled sources that have not fully succeeded inside their own day
    // window. Per source, because one wedged source should not hide behind
    // four healthy ones the way a single global timestamp does.
    let stale: Vec<(String,)> = sqlx::query_as(
        r#"
        SELECT s.code
        FROM directory_sources s
        LEFT JOIN LATERAL (
            SELECT MAX(r.started_at) AS last_success
            FROM directory_sync_runs r
            WHERE r.source_id = s.id AND r.status = 'succeeded'
        ) lr ON TRUE
        WHERE s.enabled AND s.interval_minutes IS NOT NULL
          AND COALESCE(lr.last_success, s.created_at)
              < NOW() - ($1 || ' seconds')::interval
        ORDER BY s.code
        "#,
    )
    .bind(SYNC_STALE_AFTER_SECS.to_string())
    .fetch_all(&state.pool)
    .await?;
    if !stale.is_empty() {
        let sources: Vec<String> = stale.into_iter().map(|(c,)| c).collect();
        out.push(Finding {
            name: "SignetDirectorySyncStale",
            summary: "Signet directory sync has not fully succeeded in over 24h".into(),
            description: format!(
                "Scheduled source(s) without a fully successful run in over a day: {}.",
                sources.join(", ")
            ),
        });
    }

    let open: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM directory_conflicts WHERE status = 'open'")
            .fetch_one(&state.pool)
            .await?;
    if open > 0 {
        out.push(Finding {
            name: "SignetDirectorySyncConflictsOpen",
            summary: format!("Signet has {open} directory sync conflict(s) waiting"),
            description: "Entries are held, nothing was written. Decide on the \
                          Directory sync page; the run summary and the audit log \
                          carry the details."
                .into(),
        });
    }

    let backlog: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE attempts < 5")
        .fetch_one(&state.pool)
        .await?;
    if backlog > OUTBOX_BACKLOG_ROWS {
        out.push(Finding {
            name: "SignetOutboxBacklog",
            summary: format!("Signet outbox backlog is {backlog} rows"),
            description: "Due deliveries are accumulating. If the worker were \
                          healthy the backlog would drain within a poll interval \
                          (10s); a sustained backlog points at the mail relay or \
                          a webhook receiver."
                .into(),
        });
    }

    Ok(out)
}

/// One condition's entry in the damping state.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct FiringState {
    firing_since: DateTime<Utc>,
    last_notified: DateTime<Utc>,
    /// Whether the first notification went out. Separated from `last_notified`
    /// so a hold of zero (the stale condition, whose 24h window *is* the hold)
    /// does not re-arm on every tick: the first branch fires once, the slow
    /// re-notify cadence owns everything after it.
    notified: bool,
}

/// Evaluates every condition and settles notifications against the damping
/// state.
///
/// `Exposed for tests`: the spawned task calls this on its tick, and the
/// test drives it directly to hold time still.
pub async fn evaluate(state: &AppState) -> Result<(), anyhow::Error> {
    let found = findings(state).await?;
    let now = Utc::now();

    let mut firing: std::collections::HashMap<String, FiringState> =
        sqlx::query_scalar::<_, Value>("SELECT value FROM app_settings WHERE key = $1")
            .bind(STATE_KEY)
            .fetch_optional(&state.pool)
            .await?
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();

    let mut notifications: Vec<Value> = Vec::new();
    let mut changed = false;

    for finding in &found {
        let entry = firing.get(finding.name);
        let (firing_since, last_notified, notified) = match entry {
            Some(state) => (state.firing_since, state.last_notified, state.notified),
            None => {
                // First sighting: start the hold clock, notify nothing yet —
                // the next tick, after the hold has elapsed, is the first
                // notification's turn.
                firing.insert(
                    finding.name.to_string(),
                    FiringState {
                        firing_since: now,
                        last_notified: now,
                        notified: false,
                    },
                );
                changed = true;
                continue;
            }
        };
        let held_secs = (now - firing_since).num_seconds().max(0);
        let since_notify = (now - last_notified).num_seconds().max(0);
        let hold = match finding.name {
            "SignetDirectorySyncStale" => SYNC_STALE_HOLD_SECS,
            "SignetDirectorySyncConflictsOpen" => CONFLICTS_HOLD_SECS,
            _ => OUTBOX_HOLD_SECS,
        };
        // First notification once the hold has elapsed (the `for:` clause of
        // the matching rule); after that, only the slow re-notify cadence
        // speaks again.
        let speak = if notified {
            since_notify >= RENOTIFY_AFTER_SECS
        } else {
            held_secs >= hold
        };
        if speak {
            notifications.push(alert_entry(finding, firing_since, "firing", None));
            let entry = firing.get_mut(finding.name).expect("checked above");
            entry.last_notified = now;
            entry.notified = true;
            changed = true;
        }
    }

    // Conditions that were firing and no longer are: one resolved push each.
    let names: Vec<String> = found.iter().map(|f| f.name.to_string()).collect();
    for (name, state_entry) in firing.clone() {
        if !names.contains(&name) {
            notifications.push(json!({
                "status": "resolved",
                "labels": {
                    "alertname": name,
                    "severity": "warning",
                    "source": "signet",
                },
                "annotations": {
                    "description": "The condition has cleared.",
                },
                "startsAt": state_entry.firing_since.to_rfc3339(),
                "endsAt": now.to_rfc3339(),
            }));
            firing.remove(&name);
            changed = true;
        }
    }

    if notifications.is_empty() && !changed {
        return Ok(());
    }

    // Persist the state before enqueueing: a failed enqueue loses this push
    // but leaves a consistent history (a still-firing condition re-notifies
    // on the slow cadence, a cleared one sends its resolved push next tick —
    // except it was just removed from the state, so a flapping condition is
    // treated as a new firing with a fresh hold, which is the honest read of
    // "we could not deliver the resolved notice").
    if changed {
        sqlx::query(
            "INSERT INTO app_settings (key, value, updated_at) VALUES ($1, $2, NOW()) \
             ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = NOW()",
        )
        .bind(STATE_KEY)
        .bind(serde_json::to_value(&firing)?)
        .execute(&state.pool)
        .await?;
    }

    if !notifications.is_empty() {
        let any_firing = notifications.iter().any(|n| n["status"] == json!("firing"));
        let payload = json!({
            "version": "4",
            "groupKey": format!("signet-health:{}", Utc::now().timestamp()),
            "status": if any_firing { "firing" } else { "resolved" },
            "receiver": "signet-health",
            "alerts": notifications,
        });
        if let Err(e) = crate::outbox::enqueue_health_alert(state, &payload).await {
            tracing::warn!(error = %e, "failed to enqueue health alert deliveries");
        }
    }
    Ok(())
}

/// One alert in the Alertmanager webhook payload (version 4 shape).
fn alert_entry(
    finding: &Finding,
    firing_since: DateTime<Utc>,
    status: &str,
    ends_at: Option<DateTime<Utc>>,
) -> Value {
    let mut entry = json!({
        "status": status,
        "labels": {
            "alertname": finding.name,
            "severity": "warning",
            "source": "signet",
        },
        "annotations": {
            "summary": finding.summary,
            "description": finding.description,
        },
        "startsAt": firing_since.to_rfc3339(),
    });
    if let Some(at) = ends_at {
        entry["endsAt"] = json!(at.to_rfc3339());
    }
    entry
}
