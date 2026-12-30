//! The directory and federation admin surfaces ride the same principal
//! resolution as the rest of `/api/v1`: a session cookie for browsers, an
//! `Authorization: Bearer` API token for automation. Each of them used to
//! carry its own copy of the admin guard that read only the cookie channel,
//! so a token that worked on every other admin route silently failed here —
//! these pin the shared path (`admin::require_admin_user`) end to end.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

/// Mints an admin PAT over the session channel, exactly like the dashboard
/// does, and returns the plaintext (shown once, hashed in storage).
async fn mint_token(state: &signet::state::AppState, cookie: &str) -> String {
    let response = signet::admin::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/tokens")
                .header("cookie", cookie)
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::from(
                    json!({ "name": "directory-automation", "expires_in_days": 1 }).to_string(),
                ))
                .expect("build request"),
        )
        .await
        .expect("router answers");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    let body: Value = serde_json::from_slice(&bytes).expect("json body");
    body["token"]
        .as_str()
        .expect("plaintext returned once")
        .to_string()
}

/// Calls a route with `Authorization: Bearer <token>` — what a cron job or
/// pipeline sends instead of a browser cookie.
async fn call_with_bearer(
    router: axum::Router<signet::state::AppState>,
    state: &signet::state::AppState,
    bearer: &str,
    uri: &str,
) -> (StatusCode, Value) {
    let response = router
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("authorization", format!("Bearer {bearer}"))
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::empty())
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

#[tokio::test]
async fn an_api_token_drives_the_directory_admin_surface() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let token = mint_token(&state, &cookie).await;

    // The list is admin-only and answers the token like any other /api/v1
    // admin route.
    let (status, body) = call_with_bearer(
        signet::directory::api::router(),
        &state,
        &token,
        "/admin/directory/sources",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.is_array(), "the sources list, got {body}");

    // Federation providers, same story.
    let (status, body) = call_with_bearer(
        signet::federation::admin::router(),
        &state,
        &token,
        "/admin/sso/providers",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The header was the point, not an open door: a bogus token stays
    // unauthorized on both surfaces.
    let (status, _) = call_with_bearer(
        signet::directory::api::router(),
        &state,
        "sgn_pat_bogus",
        "/admin/directory/sources",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call_with_bearer(
        signet::federation::admin::router(),
        &state,
        "sgn_pat_bogus",
        "/admin/sso/providers",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
