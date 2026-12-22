//! The Providers list's row-level credential check
//! (`POST /admin/sso/providers/{code}/test`).
//!
//! A provider row used to record configuration only: `enabled` says the admin
//! wants it used, and the binding count says people did — neither says the
//! credentials would survive the first leg of a real sign-in. The Test
//! endpoint therefore runs that exact leg through the same adapter the live
//! flow uses — the org/app/corp token fetch for the org platforms, the
//! token-endpoint probe for GitHub, the refresh-grant
//! discriminator for Google, the probe-code read for WeChat — and stores the
//! answer on the row, so the table shows the last real result and its age.
//! Generic OIDC keeps the discovery fetch (its endpoints live on the issuer).
//!
//! These tests pin the halves that matter:
//!
//! 1. an accepting upstream answers `{ok: true}` and the row keeps the
//!    verdict (`check_ok = true`, error cleared) — the list then reports it;
//! 2. a rejecting upstream answers inline `{ok: false, error}` with a 200
//!    (the same contract as the dialog's discovery check) and the upstream's
//!    own message is what gets stored;
//! 3. an unknown code is a plain 404 — a typo'd code must not look like a
//!    failed check, because a stored failure would then be a lie about a real
//!    provider.
//!
//! The fixed-endpoint adapters run against a loopback stub through the same
//! seam the sign-in tests use: the row's `issuer_url` re-points the adapter's
//! fixed endpoints at `http://127.0.0.1:{port}`. A CI run never touches the
//! internet.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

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

/// Answers exactly one HTTP request with the scripted status line and body,
/// after reading the full request (head + content-length body) — an early RST
/// would reach the client before the response and read as a transport
/// failure. The captured head and body come back through the channel so the
/// tests can assert the row's credentials actually travelled.
async fn serve_once(
    status_line: &'static str,
    body: String,
) -> (String, tokio::sync::oneshot::Receiver<(String, String)>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let base = format!("http://127.0.0.1:{}", addr.port());
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 16 * 1024];
        let mut read = 0usize;
        let mut head_end = 0usize;
        loop {
            if read == buf.len() {
                break;
            }
            let n = socket.read(&mut buf[read..]).await.expect("read request");
            if n == 0 {
                break;
            }
            read += n;
            if let Some(pos) = buf[..read].windows(4).position(|w| w == b"\r\n\r\n") {
                head_end = pos + 4;
                let head = String::from_utf8_lossy(&buf[..head_end]).to_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                if read >= head_end + len {
                    break;
                }
            }
        }
        let captured = (
            String::from_utf8_lossy(&buf[..head_end]).to_string(),
            String::from_utf8_lossy(&buf[head_end..read]).to_string(),
        );
        let response = format!(
            "HTTP/1.1 {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            status_line,
            body.len(),
            body
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;
        // Hold the socket a beat: a client that reads slowly must not hit an
        // RST before the response lands.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let _ = tx.send(captured);
    });
    (base, rx)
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

// ---------------------------------------------------------------------------
// The real chain: every fixed type runs its live credential leg against a
// loopback stub via the issuer seam.
// ---------------------------------------------------------------------------

/// DingTalk: the org-token fetch is the flow's own first leg — the stub sees
/// the row's app key and secret, and an issued token reads as a pass.
#[tokio::test]
async fn dingtalk_check_issues_the_org_token_with_the_row_credentials() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (base, captured) = serve_once(
        "200 OK",
        r#"{"accessToken":"org-tok","expireIn":7200}"#.into(),
    )
    .await;
    seed_provider(&state, "ding-1", "dingtalk", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "ding-1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(true));
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("org access token issued")),
        "{body}"
    );
    let (head, req_body) = captured.await.expect("stub answers");
    assert!(
        head.starts_with("POST"),
        "the org-token fetch is a POST: {head}"
    );
    assert!(
        req_body.contains(r#""appKey":"client""#)
            && req_body.contains(r#""appSecret":"dummy-secret""#),
        "the row's credentials travel: {req_body}"
    );
    let (ok, error) = row(&state, "ding-1").await;
    assert_eq!(ok, Some(true));
    assert_eq!(error, None);
    clear_providers(&state.pool).await;
}

/// DingTalk: an upstream rejection travels verbatim — errcode and errmsg are
/// what the admin sees, on the response and on the row.
#[tokio::test]
async fn dingtalk_check_surfaces_the_upstream_rejection() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (base, _) = serve_once(
        "200 OK",
        r#"{"errcode":40035,"errmsg":"bad appKey"}"#.into(),
    )
    .await;
    seed_provider(&state, "ding-2", "dingtalk", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "ding-2").await;
    assert_eq!(status, StatusCode::OK, "failures are inline: {body}");
    assert_eq!(body["ok"], json!(false));
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("rejected the credentials") && e.contains("bad appKey")),
        "{body}"
    );
    // The stored failure names the call it made, so the admin knows which leg
    // failed without re-deriving the flow.
    let (_, error) = row(&state, "ding-2").await;
    assert!(
        error
            .as_deref()
            .is_some_and(|e| e.contains("/v1.0/oauth2/accessToken")),
        "the endpoint path travels: {error:?}"
    );
    let (ok, error) = row(&state, "ding-2").await;
    assert_eq!(ok, Some(false));
    assert!(error.as_deref().is_some_and(|e| e.contains("bad appKey")));
    clear_providers(&state.pool).await;
}

/// WeCom: the corp token rides the query string exactly like the live flow.
#[tokio::test]
async fn wecom_check_issues_the_corp_token() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (base, captured) = serve_once(
        "200 OK",
        r#"{"errcode":0,"errmsg":"ok","access_token":"corp-tok"}"#.into(),
    )
    .await;
    seed_provider(&state, "wecom-1", "wecom", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "wecom-1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(true));
    let (head, _) = captured.await.expect("stub answers");
    assert!(
        head.contains("corpid=client") && head.contains("corpsecret=dummy-secret"),
        "the query carries the row's corp pair: {head}"
    );
    let (ok, _) = row(&state, "wecom-1").await;
    assert_eq!(ok, Some(true));
    clear_providers(&state.pool).await;
}

/// Feishu: the internal-app token endpoint is the flow's first leg.
#[tokio::test]
async fn feishu_check_issues_the_app_token() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (base, _) = serve_once(
        "200 OK",
        r#"{"code":0,"msg":"ok","app_access_token":"app-tok","expire":7200}"#.into(),
    )
    .await;
    seed_provider(&state, "feishu-1", "feishu", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "feishu-1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(true));
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("app access token issued")),
        "{body}"
    );
    let (ok, _) = row(&state, "feishu-1").await;
    assert_eq!(ok, Some(true));
    clear_providers(&state.pool).await;
}

/// WeChat has no app-only probe: the check sends a deliberately invalid code,
/// and 40029 ("invalid code") means the endpoint got past appid/secret.
#[tokio::test]
async fn wechat_check_reads_the_probe_code_rejection_as_accepted() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (base, captured) = serve_once(
        "200 OK",
        r#"{"errcode":40029,"errmsg":"invalid code"}"#.into(),
    )
    .await;
    seed_provider(&state, "wechat-1", "wechat", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "wechat-1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(true));
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("probe code")),
        "{body}"
    );
    let (head, _) = captured.await.expect("stub answers");
    assert!(
        head.contains("appid=client") && head.contains("secret=dummy-secret"),
        "the query carries the row's appid pair: {head}"
    );
    let (ok, _) = row(&state, "wechat-1").await;
    assert_eq!(ok, Some(true));
    clear_providers(&state.pool).await;
}

/// WeChat: anything other than the probe-code rejection is a real failure and
/// is shown as such — an invalid appid must not read as "reachable".
#[tokio::test]
async fn wechat_check_reports_a_real_rejection() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (base, _) = serve_once(
        "200 OK",
        r#"{"errcode":40013,"errmsg":"invalid appid"}"#.into(),
    )
    .await;
    seed_provider(&state, "wechat-2", "wechat", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "wechat-2").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(false));
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("invalid appid") && e.contains("/sns/oauth2/access_token")),
        "the rejection names the endpoint it hit: {body}"
    );
    let (ok, error) = row(&state, "wechat-2").await;
    assert_eq!(ok, Some(false));
    assert!(error.as_deref().is_some_and(|e| e.contains("40013")));
    clear_providers(&state.pool).await;
}

/// GitHub answers its token endpoint with HTTP 200 either way — the JSON
/// `error` field is the verdict. A probe code rejected as
/// `bad_verification_code` proves the pair got past validation; the stub
/// sees the row's id and secret in the form.
#[tokio::test]
async fn github_check_validates_the_oauth_app_pair() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (base, captured) = serve_once(
        "200 OK",
        r#"{"error":"bad_verification_code","error_description":"The code passed is incorrect or expired."}"#.into(),
    )
    .await;
    seed_provider(&state, "gh-1", "github", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "gh-1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(true));
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("probe code")),
        "{body}"
    );
    let (head, form) = captured.await.expect("stub answers");
    assert!(head.starts_with("POST"), "the probe is a form POST: {head}");
    assert!(
        form.contains("client_id=client")
            && form.contains("client_secret=dummy-secret")
            && form.contains("code=signet-credential-probe"),
        "the form carries the row's pair and the probe code: {form}"
    );
    let (ok, _) = row(&state, "gh-1").await;
    assert_eq!(ok, Some(true));
    clear_providers(&state.pool).await;
}

/// GitHub: `incorrect_client_credentials` names the pair as wrong — and the
/// message points at the endpoint the verdict came from.
#[tokio::test]
async fn github_check_names_a_rejected_secret() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (base, _) = serve_once(
        "200 OK",
        r#"{"error":"incorrect_client_credentials","error_description":"The client_id and/or client_secret passed are incorrect."}"#.into(),
    )
    .await;
    seed_provider(&state, "gh-2", "github", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "gh-2").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(false));
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("rejected the client id or secret")
                && e.contains("/login/oauth/access_token")),
        "the rejection names the endpoint it hit: {body}"
    );
    let (ok, error) = row(&state, "gh-2").await;
    assert_eq!(ok, Some(false));
    assert!(
        error
            .as_deref()
            .is_some_and(|e| e.contains("incorrect_client_credentials")),
        "the upstream verdict is what gets stored: {error:?}"
    );
    clear_providers(&state.pool).await;
}

/// Google: the refresh grant involves no redirect validation, so the probe
/// token splits cleanly — `invalid_grant` proves the client pair was accepted.
#[tokio::test]
async fn google_check_reads_invalid_grant_as_accepted() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (base, captured) = serve_once(
        "400 Bad Request",
        r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#
            .into(),
    )
    .await;
    seed_provider(&state, "g-1", "google", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "g-1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(true));
    assert!(
        body["detail"].as_str().is_some_and(|d| d.contains("probe")),
        "{body}"
    );
    let (head, req_body) = captured.await.expect("stub answers");
    assert!(
        req_body.contains("grant_type=refresh_token")
            && req_body.contains("client_id=client")
            && req_body.contains("client_secret=dummy-secret"),
        "the probe rides the refresh grant: {head} {req_body}"
    );
    let (ok, _) = row(&state, "g-1").await;
    assert_eq!(ok, Some(true));
    clear_providers(&state.pool).await;
}

/// Google: `invalid_client` names the credentials as rejected.
#[tokio::test]
async fn google_check_names_rejected_client_credentials() {
    let _guard = lock().await;
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    let (base, _) = serve_once(
        "401 Unauthorized",
        r#"{"error":"invalid_client","error_description":"Unauthorized"}"#.into(),
    )
    .await;
    seed_provider(&state, "g-2", "google", Some(&base)).await;

    let (status, body) = post_test(&state, &cookie, "g-2").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(false));
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("rejected the client id or secret")),
        "{body}"
    );
    let (ok, error) = row(&state, "g-2").await;
    assert_eq!(ok, Some(false));
    assert!(error
        .as_deref()
        .is_some_and(|e| e.contains("invalid_client")));
    clear_providers(&state.pool).await;
}

// ---------------------------------------------------------------------------
// Provider update: both secret branches bind a different column set, and
// migration 058's agent_id landed between them — one branch bound it without
// naming it in the SET list, the other named it without binding it. Neither
// had a test, so both were 500s in production until this pass. A 200 from
// each branch — plus the row actually changing — locks the bind lists to the
// SQL.
// ---------------------------------------------------------------------------

async fn put_provider(
    state: &signet::state::AppState,
    cookie: &str,
    code: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/admin/sso/providers/{code}"))
        .header("cookie", cookie)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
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

#[tokio::test]
async fn provider_update_executes_on_both_secret_branches() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_providers(&state.pool).await;
    let (_admin_id, cookie) = common::admin_cookie(&state).await;

    async fn put(
        state: &signet::state::AppState,
        cookie: &str,
        code: &str,
        body: Value,
    ) -> StatusCode {
        put_provider(state, cookie, code, body).await.0
    }

    // The rotate branch: a non-empty secret re-encrypts and binds agent_id.
    let base = json!({
        "code": "upd-e2e",
        "provider_type": "wecom",
        "display_name": "Update test",
        "client_id": "corp",
        "client_secret": "first-secret",
        "agent_id": "1000002",
    });
    let request = Request::builder()
        .method("POST")
        .uri("/admin/sso/providers")
        .header("cookie", &cookie)
        .header("content-type", "application/json")
        .body(Body::from(base.to_string()))
        .expect("build request");
    let response = router(&state)
        .clone()
        .oneshot(request)
        .await
        .expect("router answers");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "seed provider: {:?}",
        response.status()
    );

    assert_eq!(
        put(&state, &cookie, "upd-e2e", base.clone()).await,
        StatusCode::OK,
        "rotate branch (non-empty secret) binds agent_id"
    );
    // The keep branch: an empty secret keeps the stored one and must not
    // carry the agent_id bind its SET list does not name.
    let mut keep = base.clone();
    keep["client_secret"] = json!("");
    assert_eq!(
        put(&state, &cookie, "upd-e2e", keep).await,
        StatusCode::OK,
        "keep branch (empty secret) must not bind agent_id"
    );

    // The row really changed: the agent_id survives the keep-branch update.
    let row: Option<(String,)> =
        sqlx::query_as("SELECT agent_id FROM upstream_providers WHERE code = 'upd-e2e'")
            .fetch_optional(&state.pool)
            .await
            .expect("read row");
    assert_eq!(row.map(|(a,)| a), Some("1000002".into()));
    clear_providers(&state.pool).await;
}
