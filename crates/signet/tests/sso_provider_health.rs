//! The Providers list's row-level reachability check
//! (`POST /admin/sso/providers/{code}/test`).
//!
//! A provider row used to record configuration only: `enabled` says the admin
//! wants it used, and the binding count says people did — neither says the
//! upstream answers today. The Test endpoint runs a real request (discovery
//! for generic OIDC, the authorize endpoint for fixed types) and stores the
//! answer on the row, so the table shows the last real result and its age.
//!
//! These tests pin the two halves that matter:
//!
//! 1. a reachable OIDC issuer answers `{ok: true}` and the row keeps the
//!    verdict (`check_ok = true`, error cleared) — the list then reports it;
//! 2. an unreachable one answers inline `{ok: false, error}` with a 200 (the
//!    same contract as the dialog's discovery check) and the failure is what
//!    gets stored;
//! 3. an unknown code is a plain 404 — a typo'd code must not look like a
//!    failed check, because a stored failure would then be a lie about a real
//!    provider.
//!
//! Fixed-endpoint types (GitHub/Google/…) are deliberately not exercised over
//! the network: their endpoints are hardcoded upstream hosts, and a CI run
//! must not depend on the internet.
//!
//! Test code never lives in `src/` — see `.cursor/rules/test-directory.mdc`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

/// The route lives on the federation admin router; the app merges it with the
/// core admin router, and so does the test.
fn router(state: &signet::state::AppState) -> axum::Router {
    signet::admin::router()
        .merge(signet::federation::admin::router())
        .with_state(state.clone())
}

async fn post_test(
    state: &signet::state::AppState,
    cookie: &str,
    code: &str,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(format!("/admin/sso/providers/{code}/test"))
        .header("cookie", cookie)
        .body(Body::empty())
        .expect("build request");
    let response = router(state)
        .clone()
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

async fn seed_provider(
    state: &signet::state::AppState,
    code: &str,
    provider_type: &str,
    issuer: Option<&str>,
) {
    sqlx::query(
        "INSERT INTO upstream_providers (code, provider_type, display_name, client_id, \
         client_secret_enc, issuer_url) VALUES ($1, $2, $2, 'client', $3, $4)",
    )
    .bind(code)
    .bind(provider_type)
    .bind(state.encryptor.encrypt("dummy-secret"))
    .bind(issuer)
    .execute(&state.pool)
    .await
    .expect("seed a provider");
}

async fn clear_providers(pool: &sqlx::PgPool) {
    sqlx::query("DELETE FROM upstream_providers")
        .execute(pool)
        .await
        .expect("clear providers");
}

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Guard(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);

/// Serialise: the tests share one `code` and clear the shared table.
async fn lock() -> Guard {
    Guard(LOCK.lock().await)
}

async fn row(state: &signet::state::AppState, code: &str) -> (Option<bool>, Option<String>) {
    sqlx::query_as("SELECT check_ok, check_error FROM upstream_providers WHERE code = $1")
        .bind(code)
        .fetch_one(&state.pool)
        .await
        .expect("read the checked row")
}

/// A minimal single-purpose responder for the discovery document — the same
/// shape the discovery-check test uses, for the same reason (status + body is
/// all this test needs).
async fn serve_discovery(payload: String) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let base = format!("http://127.0.0.1:{}", addr.port());
    let payload = payload.replace("ISSUER-PLACEHOLDER", &base);
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        // Drain the request head before answering: an early RST would reach the
        // client before the response and read as a transport failure.
        let mut buf = vec![0u8; 4096];
        let mut read = 0usize;
        loop {
            let n = socket.read(&mut buf[read..]).await.expect("read request");
            read += n;
            if n == 0 || read == buf.len() || buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;
    });
    base
}

#[tokio::test]
async fn a_reachable_oidc_issuer_stores_its_verdict_on_the_row() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let doc = json!({
        "issuer": "ISSUER-PLACEHOLDER",
        "authorization_endpoint": "ISSUER-PLACEHOLDER/oauth2/authorize",
        "token_endpoint": "ISSUER-PLACEHOLDER/oauth2/token",
        "userinfo_endpoint": "ISSUER-PLACEHOLDER/oauth2/userinfo",
    });
    let base = serve_discovery(doc.to_string()).await;
    seed_provider(&state, "corp-oidc", "oidc", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "corp-oidc").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(true));
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("discovery answered")),
        "the detail says what was checked: {body}"
    );

    let (ok, error) = row(&state, "corp-oidc").await;
    assert_eq!(ok, Some(true));
    assert_eq!(error, None, "a pass clears any stale failure");

    // The list — the surface the button lives on — carries the stored verdict.
    let request = Request::builder()
        .uri("/admin/sso/providers")
        .header("cookie", cookie)
        .body(Body::empty())
        .expect("build request");
    let response = router(&state)
        .clone()
        .oneshot(request)
        .await
        .expect("router answers");
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    let list: Value = serde_json::from_slice(&bytes).expect("list is json");
    let entry = list["providers"]
        .as_array()
        .expect("providers array")
        .iter()
        .find(|p| p["code"] == json!("corp-oidc"))
        .expect("the provider is listed");
    assert_eq!(entry["check_ok"], json!(true));
    assert!(
        entry["checked_at"].is_string(),
        "the age comes from the row"
    );
    clear_providers(&state.pool).await;
}

/// An unreachable issuer answers inline — and the failure, not an exception,
/// is what gets stored for the table to show.
#[tokio::test]
async fn an_unreachable_issuer_stores_the_failure_inline() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    // A bound-then-dropped port: connection refused, deterministically.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    seed_provider(&state, "corp-oidc", "oidc", Some(&format!("http://{addr}"))).await;

    let (status, body) = post_test(&state, &cookie, "corp-oidc").await;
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

    let (ok, error) = row(&state, "corp-oidc").await;
    assert_eq!(ok, Some(false));
    assert!(error.as_deref().is_some_and(|e| !e.is_empty()));
    clear_providers(&state.pool).await;
}

/// An unknown code is a 404 — never a stored failure pretending a real
/// provider is down.
#[tokio::test]
async fn an_unknown_code_is_a_plain_404() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;
    let (status, body) = post_test(&state, &cookie, "no-such-provider").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], json!("provider not found"));
}

/// The check is an admin surface like the rest of the router.
#[tokio::test]
async fn the_check_requires_an_admin() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let (_id, member_cookie) = {
        let hash = signet::auth::password::hash_password_offloaded("pw")
            .await
            .expect("hash");
        let id = common::create_user(&state.pool, &hash).await;
        let c = common::member_cookie(&state, id).await;
        (id, c)
    };
    let (status, _) = post_test(&state, &member_cookie, "whatever").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
