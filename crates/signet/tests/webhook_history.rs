//! The webhook delivery history: what each attempt was, and how it pages.
//!
//! The history used to record only the outcome (status code, success, transport
//! error). That answers "did it fail" and nothing else: the action behind an
//! `event_id` was a join away but not shown, five retries were indistinguishable
//! rows, a hung receiver looked like a slow one, and a receiver's own 4xx
//! explanation was discarded. These tests pin the additions:
//!
//! 1. `attempt` numbers the retries of one event, so a recovery reads as
//!    1/5 failed → 2/5 ok;
//! 2. a non-2xx response's body is kept (truncated), a 2xx body is not;
//! 3. `duration_ms` is recorded;
//! 4. the list joins the audit row for `action` / `actor_email`, and still
//!    answers when that row is gone;
//! 5. paging reports `total` / `limit` / `offset` and clamps a stale offset to
//!    the last page.
//!
//! The delivery halves are exercised by calling `attempt_delivery` directly
//! against a loopback receiver: driving the outbox worker would need its poll
//! interval, and what is under test is what a delivery *records*, not when the
//! worker runs. Paging is tested through the router, because that is the shape
//! the dashboard consumes.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use signet::state::AppState;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

static HISTORY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Lock(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);

/// Serialise: every test here counts rows in a shared table.
async fn lock() -> Lock {
    Lock(HISTORY_LOCK.lock().await)
}

async fn clear_webhooks(pool: &sqlx::PgPool) {
    sqlx::query("DELETE FROM webhooks")
        .execute(pool)
        .await
        .expect("clear webhooks");
}

/// Creates a webhook row pointing at `url` and returns `(id, WebhookRef)`.
async fn webhook(state: &AppState, url: &str, kind: &str) -> (Uuid, signet::webhooks::WebhookRef) {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO webhooks (id, url, kind, enabled) VALUES ($1, $2, $3, TRUE)")
        .bind(id)
        .bind(url)
        .bind(kind)
        .execute(&state.pool)
        .await
        .expect("insert webhook");
    (
        id,
        signet::webhooks::WebhookRef {
            id,
            url: url.to_string(),
            secret_enc: None,
            kind: kind.to_string(),
        },
    )
}

/// One recorded delivery, read straight from the table.
#[derive(sqlx::FromRow)]
struct Recorded {
    attempt: i16,
    status_code: Option<i16>,
    success: bool,
    response_body: Option<String>,
    duration_ms: Option<i32>,
}

async fn recorded(pool: &sqlx::PgPool, webhook_id: Uuid) -> Vec<Recorded> {
    sqlx::query_as(
        r#"
        SELECT attempt, status_code, success, response_body, duration_ms
        FROM webhook_deliveries WHERE webhook_id = $1 ORDER BY attempt
        "#,
    )
    .bind(webhook_id)
    .fetch_all(pool)
    .await
    .expect("read deliveries")
}

/// A receiver that answers with `status` and `body` for one request.
struct Receiver {
    addr: SocketAddr,
}

impl Receiver {
    async fn start(status: u16, body: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let mut read = 0usize;
                loop {
                    let Ok(n) = socket.read(&mut buf[read..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    read += n;
                    if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let response = format!(
                    "HTTP/1.1 {status} Error\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        Self { addr }
    }

    fn url(&self) -> String {
        format!("http://{}/hook", self.addr)
    }
}

// ─── What one attempt records ─────────────────────────────────────────────

/// A retried delivery is one row per attempt, numbered, with the receiver's
/// explanation kept on the failure only.
#[tokio::test]
async fn attempts_are_numbered_and_a_failure_keeps_the_receivers_explanation() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_webhooks(&state.pool).await;

    let failing = Receiver::start(400, "signature verification failed").await;
    let (id, wh) = webhook(&state, &failing.url(), "generic").await;
    let event_id = Uuid::new_v4();
    let payload = json!({ "id": event_id, "action": "auth.login" });

    // Attempt 1: the receiver refuses.
    signet::webhooks::attempt_delivery(&state, &wh, Some(event_id), 1, &payload)
        .await
        .expect_err("a 400 must fail the delivery");

    let rows = recorded(&state.pool, id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].attempt, 1);
    assert_eq!(rows[0].status_code, Some(400));
    assert!(!rows[0].success);
    assert_eq!(
        rows[0].response_body.as_deref(),
        Some("signature verification failed"),
        "the receiver's own explanation is what makes the failure actionable"
    );
    assert!(rows[0].duration_ms.is_some(), "a duration is recorded");

    // Attempt 2 against a healthy receiver: the history shows the recovery
    // rather than a second, unrelated delivery.
    let healthy = Receiver::start(200, "ok").await;
    let healthy_wh = signet::webhooks::WebhookRef {
        url: healthy.url(),
        ..wh
    };
    signet::webhooks::attempt_delivery(&state, &healthy_wh, Some(event_id), 2, &payload)
        .await
        .expect("a 200 must succeed");

    let rows = recorded(&state.pool, id).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].attempt, 1);
    assert_eq!(rows[1].attempt, 2);
    assert!(rows[1].success);
    assert_eq!(rows[1].status_code, Some(200));
    assert_eq!(
        rows[1].response_body, None,
        "a 2xx body is not kept: it says nothing a status code does not"
    );
}

/// The stored body is a prefix, not the document: the receiver supplies it and
/// it may echo request data.
#[tokio::test]
async fn a_long_response_body_is_truncated_at_a_char_boundary() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_webhooks(&state.pool).await;

    // Leaks as a static &'static str with multi-byte chars, so a byte-slice
    // truncation would panic rather than produce a broken string.
    let long: &'static str = Box::leak("签名校验失败·".repeat(200).into_boxed_str());
    let receiver = Receiver::start(403, long).await;
    let (id, wh) = webhook(&state, &receiver.url(), "generic").await;
    let payload = json!({ "id": Uuid::new_v4(), "action": "user.update" });

    signet::webhooks::attempt_delivery(&state, &wh, Some(Uuid::new_v4()), 1, &payload)
        .await
        .expect_err("a 403 must fail the delivery");

    let rows = recorded(&state.pool, id).await;
    let body = rows[0].response_body.as_deref().expect("a body is kept");
    assert!(
        body.ends_with('…'),
        "truncation is visible: {} bytes",
        body.len()
    );
    assert!(
        body.len() <= 512 + '…'.len_utf8(),
        "kept within the cap plus the ellipsis: {} bytes",
        body.len()
    );
    // The prefix is a valid string, not a byte slice in the middle of a char.
    assert!(std::str::from_utf8(body.as_bytes()).is_ok());
}

// ─── The history list ─────────────────────────────────────────────────────

async fn list(state: &AppState, cookie: &str, webhook_id: Uuid, query: &str) -> serde_json::Value {
    let request = Request::builder()
        .method("GET")
        .uri(format!("/admin/webhooks/{webhook_id}/deliveries?{query}"))
        .header("cookie", cookie)
        .body(Body::empty())
        .expect("build request");
    let response = signet::webhooks::router()
        .with_state(state.clone())
        .oneshot(request)
        .await
        .expect("router answers");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    assert_eq!(
        status,
        StatusCode::OK,
        "list failed: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).expect("the history answers JSON")
}

/// Plants `count` delivery rows for `webhook_id`, with known ids.
async fn plant(pool: &sqlx::PgPool, webhook_id: Uuid, count: usize) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for _ in 0..count {
        let id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO webhook_deliveries
                (id, webhook_id, event_id, status_code, success, attempt,
                 duration_ms, response_body, created_at)
            VALUES ($1, $2, $3, 200, TRUE, 1, 12, NULL, NOW() - ($4 || ' seconds')::interval)
            "#,
        )
        .bind(id)
        .bind(webhook_id)
        .bind(Uuid::new_v4())
        .bind((count - ids.len()).to_string())
        .execute(pool)
        .await
        .expect("plant a delivery");
        ids.push(id);
    }
    ids
}

/// The page reports the totals the dashboard needs, and each item carries the
/// audit row's action — the history is readable without a second lookup.
#[tokio::test]
async fn the_history_pages_and_carries_the_actions_name() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_webhooks(&state.pool).await;

    let (webhook_id, _) = webhook(&state, "https://example.com/x", "generic").await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    // One real audit event, so the join has something to find.
    let event_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO audit_logs (id, actor_email, action, resource_type, detail)
        VALUES ($1, 'probe@example.invalid', 'auth.login', 'user', '{}'::jsonb)
        "#,
    )
    .bind(event_id)
    .execute(&state.pool)
    .await
    .expect("plant an audit row");
    sqlx::query(
        r#"
        INSERT INTO webhook_deliveries
            (id, webhook_id, event_id, status_code, success, attempt, duration_ms)
        VALUES ($1, $2, $3, 200, TRUE, 1, 40)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(webhook_id)
    .bind(event_id)
    .execute(&state.pool)
    .await
    .expect("plant a delivery");

    // 24 more with no matching audit row: the LEFT JOIN must keep them.
    plant(&state.pool, webhook_id, 24).await;

    let page = list(&state, &cookie, webhook_id, "limit=10&offset=0").await;
    assert_eq!(page["total"], json!(25));
    assert_eq!(page["limit"], json!(10));
    assert_eq!(page["offset"], json!(0));
    let items = page["items"].as_array().expect("items is an array");
    assert_eq!(items.len(), 10, "the page is bounded, not the whole table");

    // The joined event, wherever it landed in the DESC order, names its action.
    let all = list(&state, &cookie, webhook_id, "limit=100&offset=0").await;
    let joined = items
        .iter()
        .chain(all["items"].as_array().expect("items").iter())
        .find(|item| item["event_id"] == json!(event_id))
        .expect("the planted event is in the history");
    assert_eq!(joined["action"], json!("auth.login"));
    assert_eq!(joined["actor_email"], json!("probe@example.invalid"));
    assert_eq!(joined["attempt"], json!(1));
    assert_eq!(joined["duration_ms"], json!(40));

    // A delivery whose audit row does not exist still shows; only the joined
    // columns are null. (Retention can prune the audit log independently.)
    let orphan = list(&state, &cookie, webhook_id, "limit=100&offset=0").await;
    let without_audit = orphan["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["action"].is_null())
        .expect("an unattributed delivery is still listed");
    assert_eq!(without_audit["success"], json!(true));

    sqlx::query("DELETE FROM audit_logs WHERE id = $1")
        .bind(event_id)
        .execute(&state.pool)
        .await
        .expect("remove the planted audit row");
}

/// A stale offset (the sweep pruned rows between two requests) lands on the
/// last page instead of rendering an empty history, and `limit` is clamped.
#[tokio::test]
async fn a_stale_offset_falls_back_to_the_last_page() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_webhooks(&state.pool).await;

    let (webhook_id, _) = webhook(&state, "https://example.com/x", "generic").await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;
    plant(&state.pool, webhook_id, 25).await;

    let page = list(&state, &cookie, webhook_id, "limit=10&offset=9999").await;
    assert_eq!(page["total"], json!(25));
    assert_eq!(
        page["offset"],
        json!(20),
        "the last page, not an empty table"
    );
    assert_eq!(page["items"].as_array().expect("items").len(), 5);

    // A limit past the cap is clamped, so one request cannot ask for the table.
    let page = list(&state, &cookie, webhook_id, "limit=100000").await;
    assert_eq!(page["limit"], json!(100));
}
