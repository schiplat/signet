use crate::audit::AuditEvent;
use crate::crypto::util::{hmac_sha256_b64, hmac_sha256_hex};
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::roles::require_admin_role;
use crate::state::AppState;
use anyhow::Result;
use axum::extract::{Extension, Path, State};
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
}

const WEBHOOK_COLS: &str = "id, url, kind, enabled, (secret_enc IS NOT NULL) AS secret_set, events";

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
        INSERT INTO webhooks (id, url, secret_enc, kind, events) VALUES ($1, $2, $3, $4, $5)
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

#[derive(Debug, sqlx::FromRow, Serialize)]
struct Delivery {
    id: Uuid,
    event_id: Uuid,
    status_code: Option<i16>,
    success: bool,
    error: Option<String>,
    created_at: DateTime<Utc>,
}

async fn list_deliveries(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Vec<Delivery>>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let rows = sqlx::query_as::<_, Delivery>(
        r#"
        SELECT id, event_id, status_code, success, error, created_at
        FROM webhook_deliveries
        WHERE webhook_id = $1
        ORDER BY created_at DESC
        LIMIT 50
        "#,
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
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

pub(crate) struct WebhookRef {
    pub id: Uuid,
    pub url: String,
    pub secret_enc: Option<String>,
    pub kind: String,
}

/// One delivery attempt against one receiver. Moved here from the old
/// `deliver_all` loop unchanged (validation, pinning, signing, recording) —
/// only the ownership moved, to the outbox worker.
pub(crate) async fn attempt_delivery(
    state: &AppState,
    wh: &WebhookRef,
    event_id: Uuid,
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
                "the webhook's configured secret could not be decrypted \\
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
    let (success, status_code, err) = if undecryptable {
        (
            false,
            None,
            Some("webhook secret could not be decrypted; delivery aborted".to_string()),
        )
    } else {
        match crate::outbound::pinned_client(&wh.url, state.config.outbound_allow_private).await {
            Err(e) => (false, None, Some(e.to_string())),
            Ok((client, url)) => {
                let mut req = client
                    .post(url)
                    .header("content-type", content_type)
                    .header("x-signet-event", event_id.to_string());
                // Generic webhooks sign via header; Feishu embeds the signature
                // in the body instead. The generic signature covers a timestamp
                // (replay window, receiver-decided) and the event id alongside
                // the body: `t=<ts>.id=<event_id>.<body>`.
                if wh.kind != "feishu" {
                    if let Some(s) = secret.as_deref() {
                        let ts = chrono::Utc::now().timestamp();
                        let signed = format!("t={ts}.id={event_id}.{body}");
                        let sig = hmac_sha256_hex(s.as_bytes(), signed.as_bytes());
                        req = req
                            .header("x-signet-timestamp", ts.to_string())
                            .header("x-signet-event", event_id.to_string())
                            .header(
                                "x-signet-signature",
                                format!("sha256=t={ts},id={event_id},v1={sig}"),
                            );
                    }
                }
                match req.body(body).send().await {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        let ok = (200..300).contains(&code);
                        (ok, Some(code as i16), None)
                    }
                    Err(e) => (false, None, Some(e.to_string())),
                }
            }
        }
    };

    sqlx::query(
        r#"
        INSERT INTO webhook_deliveries (id, webhook_id, event_id, status_code, success, error)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(wh.id)
    .bind(event_id)
    .bind(status_code)
    .bind(success)
    .bind(err)
    .execute(&state.pool)
    .await?;

    if success {
        Ok(())
    } else {
        anyhow::bail!("delivery failed")
    }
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

/// Narrows (or widens) a webhook's event subscription after creation.
#[derive(Debug, Deserialize)]
struct PatchWebhookBody {
    /// The full new list; empty or absent = every event.
    #[serde(default)]
    events: Option<Vec<String>>,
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
    let events = validate_events(body.events.as_deref())?;

    let row = sqlx::query_as::<_, Webhook>(
        "UPDATE webhooks SET events = $2, updated_at = NOW() WHERE id = $1 RETURNING {WEBHOOK_COLS}",
    )
    .bind(id)
    .bind(&events)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("webhook not found".into()))?;

    crate::audit::record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "webhook.update",
            resource_type: "webhook",
            resource_id: Some(row.id.to_string()),
            detail: json!({ "url": row.url, "events": events }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(row))
}
