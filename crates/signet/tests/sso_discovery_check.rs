//! The Providers dialog's discovery check (`POST /admin/sso/discovery-check`).
//!
//! A typo'd generic-OIDC issuer otherwise surfaces at first third-party
//! sign-in, on the login page, far from the field that caused it. The check
//! endpoint runs the same fetch a real sign-in will — through the same
//! pinned-client outbound policy, uncached — and answers with a structured
//! result the dialog can render next to the field. Every failure mode is
//! `{"ok": false, "error": …}` with a 200 status: the dialog shows the reason
//! inline instead of unwrapping an HTTP error.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

/// POSTs a JSON body to the admin router with `cookie` ("" = unauthenticated).
async fn post(router: &axum::Router, cookie: &str, body: &Value) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/admin/sso/discovery-check")
        .header("content-type", "application/json");
    if !cookie.is_empty() {
        builder = builder.header("cookie", cookie);
    }
    let request = builder
        .body(Body::from(body.to_string()))
        .expect("build the request");
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("the admin router must answer");
    let status = response.status();
    let text = response
        .into_body()
        .collect()
        .await
        .expect("read the response body")
        .to_bytes();
    (status, serde_json::from_slice(&text).unwrap_or(Value::Null))
}

/// The route lives on the federation admin router; the app merges it with the
/// core admin router, and so does the test.
fn router(state: &signet::state::AppState) -> axum::Router {
    signet::admin::router()
        .merge(signet::federation::admin::router())
        .with_state(state.clone())
}

/// A minimal single-purpose responder for the discovery document: one body,
/// served once, then the socket closes. Hand-rolled like the connector's
/// test server — what this test needs is a status and a body, nothing more.
/// Every `ISSUER-PLACEHOLDER` in `payload` is rewritten to the bound address,
/// so the document can carry its own issuer and endpoints.
async fn serve_discovery(status_line: &'static str, payload: String) -> String {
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
        // Drain the request head before answering. Closing a socket that
        // still has unread request bytes pending makes the kernel answer
        // RST instead of FIN, and the RST can reach the client before it
        // has read the response — the fetch then reports "error sending
        // request" even though the document was served. The connector's
        // test server reads first for exactly this reason.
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
            "{status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;
    });
    base
}

/// Not an admin: the check is an admin surface like the rest of the router.
#[tokio::test]
async fn the_check_requires_an_admin() {
    let Some(state) = common::state().await else {
        return;
    };
    let router = router(&state);
    let (status, _) = post(&router, "", &json!({ "issuer": "https://sso.example.com" })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Shape and policy failures are structured misses, not HTTP errors: the
/// dialog reads `ok` / `error` and shows them next to the field.
#[tokio::test]
async fn shape_and_policy_failures_come_back_structured() {
    // The policy is pinned off explicitly: a developer .env seeds
    // SIGNET_OUTBOUND_ALLOW_PRIVATE=true into the environment, and the test
    // must not depend on that.
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = false).await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let router = router(&state);

    let (status, body) = post(&router, &cookie, &json!({ "issuer": "" })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], false);
    assert!(body["error"].as_str().unwrap_or_default().contains("empty"));

    let (status, body) = post(&router, &cookie, &json!({ "issuer": "not a url" })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], false);

    // A loopback issuer with the private-address policy off is refused the
    // same way the real sign-in would refuse it.
    let (status, body) = post(&router, &cookie, &json!({ "issuer": "http://127.0.0.1:1" })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], false);
    let error = body["error"].as_str().unwrap_or_default().to_lowercase();
    assert!(
        error.contains("public") || error.contains("private"),
        "the refusal names the policy: {error}"
    );
}

/// The happy path runs a real discovery fetch against a local server and
/// reports the endpoints the document names.
#[tokio::test]
async fn a_reachable_issuer_reports_its_endpoints() {
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let router = router(&state);

    // The document names its own address; the placeholder is rewritten to
    // the bound port, so issuer and endpoints are all consistent.
    let doc = json!({
        "issuer": "ISSUER-PLACEHOLDER",
        "authorization_endpoint": "ISSUER-PLACEHOLDER/oauth2/authorize",
        "token_endpoint": "ISSUER-PLACEHOLDER/oauth2/token",
        "userinfo_endpoint": "ISSUER-PLACEHOLDER/oauth2/userinfo",
        "scopes_supported": ["openid", "email", "profile"],
    });
    let base = serve_discovery("HTTP/1.1 200 OK", doc.to_string()).await;

    let (status, body) = post(&router, &cookie, &json!({ "issuer": base })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(
        body["authorization_endpoint"],
        format!("{base}/oauth2/authorize")
    );
    assert_eq!(body["token_endpoint"], format!("{base}/oauth2/token"));
    assert_eq!(body["issuer_reported"], base);
    assert_eq!(
        body["scopes_supported"],
        json!(["openid", "email", "profile"])
    );
    assert_eq!(
        body["warnings"],
        json!([]),
        "public-shaped loopback with the opt-in is clean"
    );
}

/// An upstream that answers with an error page is reported as the fetch it
/// was, not silently mapped onto a success.
#[tokio::test]
async fn an_erroring_issuer_is_reported() {
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let router = router(&state);

    let base = serve_discovery(
        "HTTP/1.1 500 Internal Server Error",
        "<html>boom</html>".into(),
    )
    .await;
    let (status, body) = post(&router, &cookie, &json!({ "issuer": base })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], false);
    assert!(
        body["error"].as_str().unwrap_or_default().contains("500"),
        "the error names the status: {body}"
    );
}
