//! The webhook edit surface: `PATCH /admin/webhooks/{id}` rotates the URL,
//! kind, secret, enabled switch and subscription in place, refuses a patch
//! that changes nothing, and refuses destinations the outbound guard blocks.
//!
//! Secret values are never echoed back — the API answers `secret_set` — so the
//! assertions read the row through the API, not the ciphertext.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use signet::state::AppState;
use tower::ServiceExt;

async fn call(
    state: &AppState,
    cookie: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let body = match body {
        Some(v) => Body::from(v.to_string()),
        None => Body::empty(),
    };
    let response = signet::webhooks::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("cookie", cookie)
                .header("content-type", "application/json")
                .body(body)
                .expect("build request"),
        )
        .await
        .expect("router answers");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn create(state: &AppState, cookie: &str, body: Value) -> (StatusCode, Value) {
    call(state, cookie, "POST", "/admin/webhooks", Some(body)).await
}

struct Lock(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);

static WEBHOOK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Serialise the tests: they count rows in the shared `webhooks` table, so
/// concurrent cases would read each other's rows.
async fn lock() -> Lock {
    Lock(WEBHOOK_LOCK.lock().await)
}

/// Deletes every webhook row, so the assertions below can treat "the one row"
/// as a stable fact. Deliveries cascade.
async fn clear_webhooks(pool: &sqlx::PgPool) {
    sqlx::query("DELETE FROM webhooks")
        .execute(pool)
        .await
        .expect("clear webhooks");
}

#[tokio::test]
async fn patch_rotates_url_kind_and_subscription_in_place() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_webhooks(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (status, created) = create(
        &state,
        &cookie,
        json!({
            "url": "https://hooks.example.com/audit",
            "kind": "generic",
            "secret": "rotate-me",
            "events": ["auth.login", "auth.logout"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["id"].as_str().expect("id").to_string();

    let (status, patched) = call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{id}"),
        Some(json!({
            "url": "https://hooks.example.com/audit-v2",
            "kind": "feishu",
            "events": ["user.disable"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["url"], json!("https://hooks.example.com/audit-v2"));
    assert_eq!(patched["kind"], json!("feishu"));
    assert_eq!(patched["events"], json!(["user.disable"]));
    // A patch that does not mention the secret keeps it.
    assert_eq!(patched["secret_set"], json!(true));

    // The row was updated in place, not replaced.
    let (_, listed) = call(&state, &cookie, "GET", "/admin/webhooks", None).await;
    let rows = listed.as_array().expect("list");
    assert_eq!(rows.len(), 1, "the patch must not create a second row");
}

#[tokio::test]
async fn patch_toggles_enabled_and_clears_the_secret() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_webhooks(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (_, created) = create(
        &state,
        &cookie,
        json!({ "url": "https://hooks.example.com/audit", "secret": "s3cret" }),
    )
    .await;
    let id = created["id"].as_str().expect("id").to_string();
    assert_eq!(created["secret_set"], json!(true));

    let (_, disabled) = call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{id}"),
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(disabled["enabled"], json!(false));
    assert_eq!(
        disabled["secret_set"],
        json!(true),
        "disable keeps the secret"
    );

    let (_, cleared) = call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{id}"),
        Some(json!({ "clear_secret": true })),
    )
    .await;
    assert_eq!(cleared["secret_set"], json!(false), "the secret is gone");
    assert_eq!(
        cleared["enabled"],
        json!(false),
        "clear_secret leaves enabled alone"
    );
}

#[tokio::test]
async fn patch_replaces_the_secret_without_touching_anything_else() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_webhooks(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (_, created) = create(
        &state,
        &cookie,
        json!({ "url": "https://hooks.example.com/audit", "secret": "old" }),
    )
    .await;
    let id = created["id"].as_str().expect("id").to_string();

    let (_, rotated) = call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{id}"),
        Some(json!({ "secret": "new" })),
    )
    .await;
    assert_eq!(rotated["secret_set"], json!(true));
    assert_eq!(rotated["url"], json!("https://hooks.example.com/audit"));

    // The stored secret actually changed: the new one decrypts to "new".
    let stored: (Option<String>,) = sqlx::query_as("SELECT secret_enc FROM webhooks WHERE id = $1")
        .bind(id.parse::<uuid::Uuid>().expect("uuid"))
        .fetch_one(&state.pool)
        .await
        .expect("read the row");
    let decrypted = state
        .encryptor
        .decrypt(stored.0.as_deref().expect("secret was kept"));
    assert_eq!(decrypted.as_deref(), Some("new"));
}

#[tokio::test]
async fn empty_patch_is_refused_and_unknown_id_is_404() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_webhooks(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (status, body) = call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{}", uuid::Uuid::new_v4()),
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let (_, created) = create(
        &state,
        &cookie,
        json!({ "url": "https://hooks.example.com/audit" }),
    )
    .await;
    let id = created["id"].as_str().expect("id").to_string();

    let (status, body) = call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{id}"),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.to_string().contains("empty patch"),
        "the error should name the problem: {body}"
    );

    // A patch of `clear_secret: false` changes nothing either.
    let (status, body) = call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{id}"),
        Some(json!({ "clear_secret": false })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn rotated_url_runs_the_outbound_guard() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = false).await else {
        return;
    };
    clear_webhooks(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (_, created) = create(
        &state,
        &cookie,
        // A literal public address: create passes without depending on DNS.
        json!({ "url": "https://1.2.3.4/audit" }),
    )
    .await;
    assert_eq!(created["url"], json!("https://1.2.3.4/audit"), "{created}");
    let id = created["id"].as_str().expect("id").to_string();

    // A private-network destination is refused on edit exactly as on create —
    // and a literal address never touches DNS, so the refusal is deterministic.
    let (status, body) = call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{id}"),
        Some(json!({ "url": "http://192.168.1.10/hook" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // The stored URL is unchanged after the refused edit.
    let stored: (String,) = sqlx::query_as("SELECT url FROM webhooks WHERE id = $1")
        .bind(id.parse::<uuid::Uuid>().expect("uuid"))
        .fetch_one(&state.pool)
        .await
        .expect("read the row");
    assert_eq!(stored.0, "https://1.2.3.4/audit");
}

#[tokio::test]
async fn bad_kind_and_bad_action_names_are_refused() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_webhooks(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (_, created) = create(
        &state,
        &cookie,
        json!({ "url": "https://hooks.example.com/audit" }),
    )
    .await;
    let id = created["id"].as_str().expect("id").to_string();

    let (status, body) = call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{id}"),
        Some(json!({ "kind": "slack" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, body) = call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{id}"),
        Some(json!({ "events": ["not-an-action"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn patch_records_what_changed_but_never_the_secret() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_webhooks(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (_, created) = create(
        &state,
        &cookie,
        json!({ "url": "https://hooks.example.com/audit", "secret": "before" }),
    )
    .await;
    let id = created["id"].as_str().expect("id").to_string();

    call(
        &state,
        &cookie,
        "PATCH",
        &format!("/admin/webhooks/{id}"),
        Some(json!({ "secret": "after", "enabled": false })),
    )
    .await;

    let event: (Value,) = sqlx::query_as(
        "SELECT detail FROM audit_logs WHERE action = 'webhook.update' \
         ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&state.pool)
    .await
    .expect("the audit event was written");
    let detail = event.0;
    assert_eq!(
        detail["changed"],
        json!(["secret", "enabled"]),
        "the event names the fields that changed: {detail}"
    );
    let detail_text = detail.to_string();
    assert!(
        !detail_text.contains("after") && !detail_text.contains("before"),
        "the audit detail must not carry the secret: {detail}"
    );
}
