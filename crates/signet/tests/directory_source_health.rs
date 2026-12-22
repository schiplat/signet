//! The source list's inline health and the pre-save connection test.
//!
//! Two gaps this closes, both borrowed from how Casdoor's syncer surface
//! answers the operator's first question — "is this one working right now?" —
//! without leaving the list:
//!
//! 1. The source list carries each source's newest run (`last_status`,
//!    `last_finished_at`, `last_error`). A failing source used to look exactly
//!    like a healthy one until the run history was opened. The view *reads* the
//!    runs; it does not copy them.
//! 2. `POST sources/test` checks a config **before it is saved**. The probe
//!    needs a stored credential, so the add/edit form had no way to try an LDAP
//!    typo without save → probe → fail → save-again. Same contract as the
//!    providers' discovery check: failures are `{"ok": false, "error": …}` with
//!    a 200, never a 4xx the dialog would have to translate.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use signet::state::AppState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Guard(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);

/// Serialise: the tests plant runs on shared tables and count list results.
async fn lock() -> Guard {
    Guard(LOCK.lock().await)
}

/// Plants one finished run. `seconds_ago` orders it; runs are newest-wins.
async fn plant_run(
    pool: &sqlx::PgPool,
    source_id: Uuid,
    status: &str,
    error: Option<&str>,
    seconds_ago: i64,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO directory_sync_runs
            (id, source_id, trigger, status, started_at, finished_at, error)
        VALUES ($1, $2, 'manual', $3,
                NOW() - ($4 || ' seconds')::interval,
                NOW() - ($4 || ' seconds')::interval + INTERVAL '1 second',
                $5)
        "#,
    )
    .bind(id)
    .bind(source_id)
    .bind(status)
    .bind(seconds_ago.to_string())
    .bind(error)
    .execute(pool)
    .await
    .expect("plant a run");
    id
}

// ─── A: the list carries the newest run ───────────────────────────────────

#[tokio::test]
async fn the_source_list_reports_its_newest_run_and_null_for_a_fresh_source() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let synced =
        common::create_http_json_source(&state.pool, "https://dir.example.invalid/a").await;
    let never = common::create_http_json_source(&state.pool, "https://dir.example.invalid/b").await;

    // An older success, then a newer failure: newest wins, with its error.
    plant_run(&state.pool, synced.id, "succeeded", None, 600).await;
    plant_run(
        &state.pool,
        synced.id,
        "failed",
        Some("ldap connection timed out"),
        60,
    )
    .await;

    let sources = signet::directory::source::list(&state.pool)
        .await
        .expect("list sources");
    let find = |code: &str| {
        sources
            .iter()
            .find(|s| s.code == code)
            .unwrap_or_else(|| panic!("source {code} is in the list"))
    };

    let failed = find(&synced.code);
    assert_eq!(
        failed.last_status.as_deref(),
        Some("failed"),
        "the newest run wins, not the last success"
    );
    assert_eq!(
        failed.last_error.as_deref(),
        Some("ldap connection timed out"),
        "the error travels with the status"
    );
    assert!(failed.last_finished_at.is_some());

    let fresh = find(&never.code);
    assert!(
        fresh.last_status.is_none(),
        "a never-run source has no health line"
    );
    assert!(fresh.last_error.is_none());

    // The runs themselves are untouched: the view reads, it does not copy.
    let runs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM directory_sync_runs WHERE source_id = $1")
            .bind(synced.id)
            .fetch_one(&state.pool)
            .await
            .expect("count runs");
    assert_eq!(runs, 2);

    // Delete both sources; their runs cascade, so nothing is left behind.
    sqlx::query("DELETE FROM directory_sources WHERE id = ANY($1)")
        .bind(vec![synced.id, never.id])
        .execute(&state.pool)
        .await
        .expect("clean the planted sources");
}

// ─── B: the pre-save connection test ──────────────────────────────────────

async fn test_conn(state: &AppState, cookie: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/admin/directory/sources/test")
        .header("cookie", cookie)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("build request");
    let response = signet::directory::api::router()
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn http_config(url: &str) -> Value {
    json!({
        "url": url,
        "users_path": "data.users",
        "external_id_path": "id",
        "email_path": "email",
    })
}

/// A failing route still answers 200 with the reason inline — the dialog shows
/// it next to the fields, and a 4xx would hide it behind a status handler.
#[tokio::test]
async fn the_connection_test_answers_failures_inline_with_200() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = false).await else {
        return;
    };
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    // A dead loopback port: connection refused, not a policy refusal.
    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind")
        .local_addr()
        .expect("addr");
    // Dropping the socket closes the port, so the address answers nothing.
    let (status, body) = test_conn(
        &state,
        &cookie,
        json!({ "kind": "http_json", "config": http_config(&format!("http://{addr}/x")) }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "failures are inline, not 4xx: {body}"
    );
    assert_eq!(body["ok"], json!(false));
    assert!(
        body["error"].as_str().is_some_and(|e| !e.is_empty()),
        "the reason travels: {body}"
    );
}

/// A config the save would refuse is refused by the test too — the form cannot
/// get a false green for a URL the engine would reject.
#[tokio::test]
async fn the_connection_test_runs_the_outbound_guard() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = false).await else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (status, body) = test_conn(
        &state,
        &cookie,
        json!({ "kind": "http_json", "config": http_config(&format!("http://{}/x", listener.local_addr().unwrap())) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], json!(false));
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("publicly routable")),
        "the refusal names the policy: {body}"
    );
}

/// A live endpoint answers `matched`, including the "connects but finds no
/// one" case, which is its own misconfiguration.
#[tokio::test]
async fn the_connection_test_reports_whether_the_filter_matched() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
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
        let payload = json!({ "data": { "users": [] } }).to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;
    });

    let (status, body) = test_conn(
        &state,
        &cookie,
        json!({ "kind": "http_json", "config": http_config(&format!("http://{addr}/x")) }),
    )
    .await;
    server.abort();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(true));
    assert_eq!(
        body["matched"],
        json!(false),
        "an empty listing connects but matches nothing — said, not hidden"
    );
}

/// The credential requirement is checked before any connection: an LDAP config
/// without a service-account secret answers inline, naming the rule.
#[tokio::test]
async fn the_connection_test_refuses_an_uncredentialed_ldap_config_inline() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (status, body) = test_conn(
        &state,
        &cookie,
        json!({
            "kind": "ldap",
            "config": {
                "url": "ldaps://ldap.corp.example:636",
                "bind_dn": "cn=svc,dc=corp,dc=example",
                "base_dn": "ou=people,dc=corp,dc=example",
                "user_filter": "(objectClass=person)",
                "username_attribute": "uid",
                "email_attribute": "mail",
                "external_id_attribute": "entryUUID",
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(false));
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("credential is required")),
        "the refusal names the missing credential: {body}"
    );
}
