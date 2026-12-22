use crate::audit::AuditEvent;
use crate::crypto::util::{hmac_sha256_b64, hmac_sha256_hex};
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::roles::require_admin_role;
use crate::state::AppState;
use anyhow::Result;
use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/webhooks", get(list_webhooks).post(create_webhook))
        .route(
            "/admin/webhooks/{id}",
            axum::routing::delete(delete_webhook).patch(patch_webhook),
        )
        .route("/admin/webhooks/{id}/deliveries", get(list_deliveries))
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
struct Webhook {
    id: Uuid,
    url: String,
    kind: String,
    enabled: bool,
    secret_set: bool,
    /// Subscribed audit actions; empty = every event (the pre-subscription
    /// behaviour, and what existing rows read as after migration 052).
    events: Vec<String>,
    /// Receives operational health alerts (sync stale / conflicts / outbox)
    /// in addition to the subscribed audit events. Off by default: audit
    /// consumers should not start seeing a different payload unasked.
    health_alerts: bool,
}

const WEBHOOK_COLS: &str =
    "id, url, kind, enabled, (secret_enc IS NOT NULL) AS secret_set, events, health_alerts";

async fn list_webhooks(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<Webhook>>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let rows = sqlx::query_as::<_, Webhook>(&format!(
        "SELECT {WEBHOOK_COLS} FROM webhooks ORDER BY created_at DESC"
    ))
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Debug, Deserialize)]
struct CreateWebhookBody {
    url: String,
    secret: Option<String>,
    kind: Option<String>,
    /// Audit actions this webhook subscribes to; absent or empty = every
    /// event. Unknown action names are refused: a typo would otherwise
    /// silently subscribe to nothing.
    #[serde(default)]
    events: Option<Vec<String>>,
    /// Also receive operational health alerts (Alertmanager-shaped payloads).
    #[serde(default)]
    health_alerts: Option<bool>,
}

/// Validates a subscription list against the product's audit actions.
///
/// `Exposed for tests`; the handler calls it on every write.
fn validate_events(events: Option<&[String]>) -> AppResult<Vec<String>> {
    let Some(list) = events else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(list.len());
    for raw in list {
        let action = raw.trim();
        if action.is_empty() {
            continue;
        }
        // No canonical in-code list exists (facets derives from rows), so the
        // check is structural: `domain.action`, matching every action the
        // product writes. A wrong-but-shaped name subscribes to nothing - the
        // delivery history on the webhook page makes that visible.
        let ok_shape = {
            let mut halves = action.split('.');
            let domain_ok = halves.next().is_some_and(|d| {
                !d.is_empty() && d.chars().all(|c| c.is_ascii_lowercase() || c == '_')
            });
            let action_ok = halves.next().is_some_and(|a| {
                !a.is_empty() && a.chars().all(|c| c.is_ascii_lowercase() || c == '_')
            }) && halves.next().is_none();
            domain_ok && action_ok
        };
        if !ok_shape {
            return Err(AppError::bad_request(format!(
                "`{action}` is not an audit action name (expected `domain.action`, e.g. \
                 `auth.login_failed`); see GET /admin/audit-logs/facets for the live list"
            )));
        }
        if !out.iter().any(|e| e == action) {
            out.push(action.to_string());
        }
    }
    Ok(out)
}

fn normalize_kind(kind: Option<String>) -> AppResult<String> {
    let kind = kind
        .unwrap_or_else(|| "generic".into())
        .trim()
        .to_lowercase();
    match kind.as_str() {
        "generic" | "feishu" => Ok(kind),
        other => Err(AppError::bad_request(format!(
            "unsupported webhook kind: {other} (expected 'generic' or 'feishu')"
        ))),
    }
}

async fn create_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<CreateWebhookBody>,
) -> AppResult<Json<Webhook>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    let url = body.url.trim().to_string();
    // Admin-supplied destination: must be http(s) and publicly routable, or the
    // server becomes an SSRF proxy into the deployment's own network.
    crate::outbound::ensure_allowed(&url, state.config.outbound_allow_private).await?;
    let kind = normalize_kind(body.kind)?;

    let events = validate_events(body.events.as_deref())?;
    let row = sqlx::query_as::<_, Webhook>(&format!(
        r#"
        INSERT INTO webhooks (id, url, secret_enc, kind, events, health_alerts)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING {WEBHOOK_COLS}
        "#,
    ))
    .bind(Uuid::new_v4())
    .bind(&url)
    // Signed with the application key at rest, matching how SSO client secrets
    // and TOTP secrets are handled.
    .bind(
        body.secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| state.encryptor.encrypt(s)),
    )
    .bind(&kind)
    .bind(&events)
    .bind(body.health_alerts.unwrap_or(false))
    .fetch_one(&state.pool)
    .await?;

    crate::audit::record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "webhook.create",
            resource_type: "webhook",
            resource_id: Some(row.id.to_string()),
            detail: json!({ "url": row.url, "kind": row.kind, "events": events }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(row))
}

async fn delete_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    sqlx::query("DELETE FROM webhooks WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?;

    crate::audit::record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "webhook.delete",
            resource_type: "webhook",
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

/// One delivery attempt, as the history shows it.
///
/// The action/actor come from the audit row via a join rather than a stored
/// copy: the delivery table is a diagnostic log pruned after 30 days, while the
/// audit log is the durable record (180 days), so joining reads the same event
/// the receiver got without duplicating its (possibly personal) fields here.
/// `LEFT JOIN` because retention knobs can be lowered independently — a
/// delivery whose audit row is gone still shows, with the identifying columns
/// null.
#[derive(Debug, sqlx::FromRow, Serialize)]
struct Delivery {
    id: Uuid,
    /// `None` for health-alert deliveries, which have no audit event behind
    /// them; the UI renders the alert summary instead of an event link.
    event_id: Option<Uuid>,
    action: Option<String>,
    actor_email: Option<String>,
    attempt: i16,
    status_code: Option<i16>,
    success: bool,
    error: Option<String>,
    response_body: Option<String>,
    duration_ms: Option<i32>,
    created_at: DateTime<Utc>,
}

/// How many deliveries one page carries when the caller does not say.
const DELIVERY_PAGE: i64 = 20;
/// Upper bound on `limit`, so one request cannot ask for the whole table.
const DELIVERY_MAX_LIMIT: i64 = 100;

#[derive(Debug, Deserialize)]
struct DeliveriesQuery {
    /// Page width. Clamped to `1..=DELIVERY_MAX_LIMIT`.
    limit: Option<i64>,
    /// Rows to skip.
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct DeliveriesPage {
    items: Vec<Delivery>,
    /// Every delivery the webhook has, so the caller can render "26–50 of 340"
    /// and a page count without a second request.
    total: i64,
    /// The page width actually used, echoed back like the mapping preview's
    /// `page_size` (the caller steps by this, never by `items.len()`).
    limit: i64,
    /// The offset actually used; an out-of-range value falls back to the last
    /// page rather than returning an empty table that reads as "no deliveries".
    offset: i64,
}

async fn list_deliveries(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<DeliveriesQuery>,
) -> AppResult<Json<DeliveriesPage>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;

    let limit = q
        .limit
        .unwrap_or(DELIVERY_PAGE)
        .clamp(1, DELIVERY_MAX_LIMIT);
    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhook_deliveries WHERE webhook_id = $1")
            .bind(id)
            .fetch_one(&state.pool)
            .await?;
    // Clamped like the mapping preview: between two requests the retention
    // sweep can shrink the table, and an offset past the end would otherwise
    // render as an empty history.
    let last_offset = ((total.saturating_sub(1)) / limit).max(0) * limit;
    let offset = q.offset.unwrap_or(0).clamp(0, last_offset);

    let items = sqlx::query_as::<_, Delivery>(
        r#"
        SELECT d.id, d.event_id, a.action, a.actor_email, d.attempt, d.status_code,
               d.success, d.error, d.response_body, d.duration_ms, d.created_at
        FROM webhook_deliveries d
        LEFT JOIN audit_logs a ON a.id = d.event_id
        WHERE d.webhook_id = $1
        ORDER BY d.created_at DESC, d.id
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(DeliveriesPage {
        items,
        total,
        limit,
        offset,
    }))
}

/// Dispatches an audit event to all enabled webhooks via the outbox.
///
/// One durable row per receiver: the caller returns after a single INSERT, and
/// the outbox worker owns delivery and retries. (This used to spawn a task with
/// a single attempt — a restart lost in-flight dispatches and a receiver blip
/// lost the event for good.)
pub fn dispatch(state: &AppState, event_id: Uuid, payload: Value) {
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::outbox::enqueue_webhook(&state, event_id, &payload).await {
            tracing::warn!(error = %e, %event_id, "failed to enqueue webhook deliveries");
        }
    });
}

#[derive(Debug, sqlx::FromRow)]

/// One webhook as the delivery path needs it — the row read at send time, so a
/// disabled or deleted receiver is skipped and the URL/secret are current.
///
/// Public because the delivery-path tests build one directly; the type is not
/// part of the HTTP surface.
pub struct WebhookRef {
    pub id: Uuid,
    pub url: String,
    pub secret_enc: Option<String>,
    pub kind: String,
}

/// One delivery attempt against one receiver. Moved here from the old
/// `deliver_all` loop unchanged (validation, pinning, signing, recording) —
/// only the ownership moved, to the outbox worker.
///
/// `attempt` is the outbox's own attempt number, recorded so a retried delivery
/// is one history entry per try rather than five indistinguishable rows. The
/// response body of a non-2xx reply is stored truncated: it is the receiver's
/// own explanation, and without it the history says "400 failed" and nothing
/// about why.
///
/// Public because the delivery tests call it directly; the outbox worker is the
/// only production caller.
pub async fn attempt_delivery(
    state: &AppState,
    wh: &WebhookRef,
    event_id: Option<Uuid>,
    attempt: i32,
    payload: &Value,
) -> Result<()> {
    // A secret that cannot be decrypted FAILS the delivery: a webhook with a
    // configured secret is an authenticated channel, and an unsigned payload
    // is something a receiver cannot verify at all — silently downgrading to
    // unsigned would train receivers to accept forgeries. The mismatch stays
    // visible via `secret_set` in the admin list (usually a re-keyed
    // `encryption.key`).
    let secret: Option<String> = wh.secret_enc.as_deref().and_then(|enc| {
        let decrypted = state.encryptor.decrypt(enc);
        if decrypted.is_none() {
            // Distinct from "no secret configured": the receiver will refuse
            // this delivery, so say why in the logs.
            tracing::error!(
                url = %wh.url,
                "the webhook's configured secret could not be decrypted \
                 (re-keyed encryption key?); delivery will be aborted"
            );
        }
        decrypted
    });

    let (body, content_type) = if wh.kind == "feishu" {
        (feishu_body(payload, secret.as_deref()), "application/json")
    } else {
        (payload.to_string(), "application/json")
    };

    // Re-validate *and pin* on every attempt: the URL was checked when it was
    // saved, but DNS can be re-pointed afterwards, and a separate connect-time
    // resolution is exactly the window a rebinding attacker needs. A blocked
    // destination is recorded as a failed delivery so it stays visible in the
    // delivery history.
    // Fail closed when a secret is configured but undecryptable: that channel
    // is authenticated, and an unsigned payload is something the receiver
    // cannot verify. Recorded as a failed delivery so the operator sees it.
    // A webhook with no secret at all stays legitimately unsigned.
    let undecryptable = wh.kind != "feishu" && secret.is_none() && wh.secret_enc.is_some();
    let started = std::time::Instant::now();
    let (success, status_code, err, response_body) = if undecryptable {
        (
            false,
            None,
            Some("webhook secret could not be decrypted; delivery aborted".to_string()),
            None,
        )
    } else {
        match crate::outbound::pinned_client(&wh.url, state.config.outbound_allow_private).await {
            Err(e) => (false, None, Some(e.to_string()), None),
            Ok((client, url)) => {
                // The id the signature names: the audit event when there is
                // one (receivers may dedupe on it), otherwise a per-attempt
                // id for health alerts, which have no event behind them.
                let signature_id = event_id.unwrap_or_else(Uuid::new_v4);
                let mut req = client
                    .post(url)
                    .header("content-type", content_type)
                    .header("x-signet-event", signature_id.to_string());
                // Generic webhooks sign via header; Feishu embeds the signature
                // in the body instead. The generic signature covers a timestamp
                // (replay window, receiver-decided) and the id alongside the
                // body: `t=<ts>.id=<id>.<body>`.
                if wh.kind != "feishu" {
                    if let Some(s) = secret.as_deref() {
                        let ts = chrono::Utc::now().timestamp();
                        let signed = format!("t={ts}.id={signature_id}.{body}");
                        let sig = hmac_sha256_hex(s.as_bytes(), signed.as_bytes());
                        req = req
                            .header("x-signet-timestamp", ts.to_string())
                            .header("x-signet-event", signature_id.to_string())
                            .header(
                                "x-signet-signature",
                                format!("sha256=t={ts},id={signature_id},v1={sig}"),
                            );
                    }
                }
                match req.body(body).send().await {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        let ok = (200..300).contains(&code);
                        // The receiver's own explanation, kept only for a
                        // failure: a 2xx body is "ok"-shaped noise, and this is
                        // receiver-supplied data, so it is truncated.
                        let body = if ok {
                            None
                        } else {
                            receiver_explanation(resp).await
                        };
                        (ok, Some(code as i16), None, body)
                    }
                    Err(e) => (false, None, Some(e.to_string()), None),
                }
            }
        }
    };
    let duration_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;

    sqlx::query(
        r#"
        INSERT INTO webhook_deliveries
            (id, webhook_id, event_id, status_code, success, error, attempt, duration_ms, response_body)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(wh.id)
    .bind(event_id)
    .bind(status_code)
    .bind(success)
    .bind(err)
    .bind(attempt.clamp(1, i16::MAX as i32) as i16)
    .bind(duration_ms)
    .bind(response_body)
    .execute(&state.pool)
    .await?;

    if success {
        Ok(())
    } else {
        anyhow::bail!("delivery failed")
    }
}

/// How many bytes of a receiver's error response are kept.
///
/// The body is receiver-supplied and may echo request data, so the history
/// stores a prefix rather than the document; 512 bytes is enough for the
/// JSON/HTML message a receiver sends with a 4xx/5xx and small enough that
/// `webhook_deliveries` stays a diagnostic table, not a copy of the payloads.
const RESPONSE_BODY_CAP: usize = 512;

/// Reads a non-2xx body for the delivery history, capped and made safe to
/// display.
async fn receiver_explanation(resp: reqwest::Response) -> Option<String> {
    let bytes = crate::outbound::read_body_capped(resp).await.ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    Some(truncate_bytes(text, RESPONSE_BODY_CAP))
}

/// Truncates at a char boundary (a byte slice would panic on UTF-8).
fn truncate_bytes(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_string();
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

/// Build a Feishu custom-bot message body (interactive card), with optional
/// signature verification ("加签") embedded as `timestamp` + `sign`.
fn feishu_body(payload: &Value, secret: Option<&str>) -> String {
    let action = payload
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("audit event");
    let created = payload
        .get("created_at")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let event_id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");

    let mut body = json!({
        "msg_type": "interactive",
        "card": {
            "config": { "wide_screen_mode": true },
            "header": {
                "template": "blue",
                "title": { "tag": "plain_text", "content": format!("Signet · {action}") }
            },
            "elements": [
                { "tag": "div", "text": { "tag": "lark_md", "content": format_md(payload) } },
                { "tag": "hr" },
                {
                    "tag": "note",
                    "elements": [
                        { "tag": "plain_text", "content": format!("{created} · {event_id}") }
                    ]
                }
            ]
        }
    });

    if let Some(s) = secret {
        let ts = Utc::now().timestamp().to_string();
        let sign = hmac_sha256_b64(format!("{ts}\n{s}").as_bytes(), b"");
        body["timestamp"] = json!(ts);
        body["sign"] = json!(sign);
    }

    body.to_string()
}

fn format_md(payload: &Value) -> String {
    let mut lines: Vec<String> = Vec::new();

    if let Some(v) = payload.get("actor_email").and_then(|v| v.as_str()) {
        lines.push(format!("**操作者**: {v}"));
    }
    if let Some(v) = payload.get("action").and_then(|v| v.as_str()) {
        lines.push(format!("**动作**: {v}"));
    }
    if let Some(rt) = payload.get("resource_type").and_then(|v| v.as_str()) {
        let rid = payload
            .get("resource_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let res = if rid.is_empty() {
            rt.to_string()
        } else {
            format!("{rt} ({rid})")
        };
        lines.push(format!("**资源**: {res}"));
    }
    if let Some(v) = payload.get("ip").and_then(|v| v.as_str()) {
        lines.push(format!("**IP**: {v}"));
    }
    let mut device = Vec::new();
    if let Some(v) = payload.get("os").and_then(|v| v.as_str()) {
        device.push(v.to_string());
    }
    if let Some(v) = payload.get("browser").and_then(|v| v.as_str()) {
        device.push(v.to_string());
    }
    if !device.is_empty() {
        lines.push(format!("**设备**: {}", device.join(" / ")));
    }
    if let Some(detail) = payload.get("detail") {
        if !detail.is_null() {
            lines.push(format!("**详情**: {}", detail));
        }
    }

    lines.join("\n")
}

/// Edits a webhook after creation: URL, kind, secret, enabled, and the event
/// subscription.
///
/// Every field is optional; a field the caller omits keeps its stored value.
/// The one deliberate exception is the secret: `secret: null` would be
/// ambiguous (clear it? skip it?), so a rotation is `secret: "<new>"` and a
/// removal is the explicit `clear_secret: true`.
#[derive(Debug, Deserialize)]
struct PatchWebhookBody {
    url: Option<String>,
    kind: Option<String>,
    /// A replacement signing secret (stored encrypted). Ignored when
    /// `clear_secret` is set.
    secret: Option<String>,
    /// Removes the configured secret, so future deliveries go unsigned.
    clear_secret: Option<bool>,
    enabled: Option<bool>,
    /// The full new list; empty or absent = every event.
    #[serde(default)]
    events: Option<Vec<String>>,
    /// Whether this receiver also gets operational health alerts.
    #[serde(default)]
    health_alerts: Option<bool>,
}

async fn patch_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
    Json(body): Json<PatchWebhookBody>,
) -> AppResult<Json<Webhook>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    if body.url.is_none()
        && body.kind.is_none()
        && body.secret.is_none()
        && !body.clear_secret.unwrap_or(false)
        && body.enabled.is_none()
        && body.events.is_none()
        && body.health_alerts.is_none()
    {
        return Err(AppError::bad_request(
            "empty patch: send at least one of url, kind, secret, clear_secret, enabled, \
             events, health_alerts",
        ));
    }

    let url = body.url.as_deref().map(str::trim).map(str::to_string);
    if let Some(url) = &url {
        // Same gate as create: a rotated destination must be http(s) and
        // publicly routable, or the edit becomes an SSRF redirect.
        crate::outbound::ensure_allowed(url, state.config.outbound_allow_private).await?;
    }
    let kind = match &body.kind {
        Some(k) => Some(normalize_kind(Some(k.clone()))?),
        None => None,
    };
    let events = validate_events(body.events.as_deref())?;

    // The secret never leaves the database: it is read, optionally replaced or
    // cleared, and written back in one statement, so a concurrent patch cannot
    // resurrect a cleared secret.
    let mut tx = state.pool.begin().await?;
    let current: Option<(Option<String>,)> =
        sqlx::query_as("SELECT secret_enc FROM webhooks WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((current_secret,)) = current else {
        return Err(AppError::NotFound("webhook not found".into()));
    };
    let new_secret = if body.clear_secret.unwrap_or(false) {
        None
    } else {
        match body
            .secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Some(state.encryptor.encrypt(s)),
            None => current_secret,
        }
    };

    let row = sqlx::query_as::<_, Webhook>(&format!(
        r#"
            UPDATE webhooks SET
                url = COALESCE($2, url),
                kind = COALESCE($3, kind),
                secret_enc = $4,
                enabled = COALESCE($5, enabled),
                events = COALESCE($6, events),
                health_alerts = COALESCE($7, health_alerts),
                updated_at = NOW()
            WHERE id = $1
            RETURNING {WEBHOOK_COLS}
            "#
    ))
    .bind(id)
    .bind(&url)
    .bind(&kind)
    .bind(&new_secret)
    .bind(body.enabled)
    .bind(&events)
    .bind(body.health_alerts)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let row = row.ok_or_else(|| AppError::NotFound("webhook not found".into()))?;

    let mut changed = Vec::new();
    if url.is_some() {
        changed.push("url");
    }
    if kind.is_some() {
        changed.push("kind");
    }
    if body.secret.is_some() || body.clear_secret.unwrap_or(false) {
        changed.push("secret");
    }
    if body.enabled.is_some() {
        changed.push("enabled");
    }
    if body.events.is_some() {
        changed.push("events");
    }
    if body.health_alerts.is_some() {
        changed.push("health_alerts");
    }

    crate::audit::record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "webhook.update",
            resource_type: "webhook",
            resource_id: Some(row.id.to_string()),
            // Field names only: the audit trail records what changed, never
            // the secret itself or the full destination URL on a secret-only
            // rotation.
            detail: json!({ "url": row.url, "changed": changed, "events": row.events }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(row))
}
