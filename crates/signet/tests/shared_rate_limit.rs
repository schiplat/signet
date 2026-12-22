//! The opt-in shared rate-limit window (`SIGNET_RATE_LIMIT_SHARED=1`).
//!
//! With the shared store the admission decision lives in one
//! `rate_limit_buckets` row per client IP, so N replicas behind one bucket
//! enforce one budget instead of N. These tests pin the contract the
//! replicas rely on: the window refuses beyond the budget **without
//! writing** (a denial must not consume budget), a different peer IP is a
//! different bucket, and the env switch is an explicit opt-in that defaults
//! to the in-process limiter.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use signet::http::ratelimit::RateLimitStore;
use tower::ServiceExt;

async fn call(app: &axum::Router, peer: &str) -> StatusCode {
    let req = Request::builder()
        .method("GET")
        .uri("/ping")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            peer.parse::<std::net::IpAddr>().expect("peer ip"),
            44444,
        ))))
        .body(Body::empty())
        .expect("build request");
    let response = app.clone().oneshot(req).await.expect("router answers");
    response.status()
}

#[tokio::test]
async fn the_shared_window_refuses_beyond_the_budget_without_writing() {
    let Some(state) = common::state_with(|cfg| {
        cfg.rate_limit_store = RateLimitStore::Database;
    })
    .await
    else {
        return;
    };
    state.rate_limiter.set_limit(2);

    let app = axum::Router::new()
        .route("/ping", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            signet::http::ratelimit::track,
        ))
        .with_state(state.clone());

    let key = "198.51.100.23";
    let other = "198.51.100.24";
    // A previous run's bucket must not pre-consume this run's budget: the
    // row is a cache the test owns for these two keys.
    sqlx::query("DELETE FROM rate_limit_buckets WHERE key = ANY($1)")
        .bind(vec![key.to_string(), other.to_string()])
        .execute(&state.pool)
        .await
        .expect("clear stale buckets");

    assert_eq!(call(&app, key).await, StatusCode::OK);
    assert_eq!(call(&app, key).await, StatusCode::OK);
    assert_eq!(call(&app, key).await, StatusCode::TOO_MANY_REQUESTS);

    // The refusal wrote nothing: the bucket still holds exactly two stamps,
    // so a replica reading the same row enforces the same budget.
    // (`cardinality()` answers INT4, hence the i32.)
    let hits: i32 =
        sqlx::query_scalar("SELECT cardinality(hits) FROM rate_limit_buckets WHERE key = $1")
            .bind(key)
            .fetch_one(&state.pool)
            .await
            .expect("bucket row");
    assert_eq!(hits, 2, "a denied request must not consume budget");

    // A different peer IP is a different bucket and still has budget.
    assert_eq!(call(&app, other).await, StatusCode::OK);

    sqlx::query("DELETE FROM rate_limit_buckets WHERE key = ANY($1)")
        .bind(vec![key.to_string(), other.to_string()])
        .execute(&state.pool)
        .await
        .expect("clean the bucket rows");
}

#[test]
fn the_env_switch_is_an_explicit_opt_in() {
    assert_eq!(
        RateLimitStore::from_env_value("1"),
        RateLimitStore::Database
    );
    assert_eq!(
        RateLimitStore::from_env_value(" true "),
        RateLimitStore::Database
    );
    assert_eq!(
        RateLimitStore::from_env_value("YES"),
        RateLimitStore::Database
    );
    assert_eq!(
        RateLimitStore::from_env_value("on"),
        RateLimitStore::Database
    );
    // Anything that is not a yes-word stays on the default in-process
    // limiter — including an unset-looking empty value and "0".
    assert_eq!(RateLimitStore::from_env_value(""), RateLimitStore::Memory);
    assert_eq!(RateLimitStore::from_env_value("0"), RateLimitStore::Memory);
    assert_eq!(
        RateLimitStore::from_env_value("false"),
        RateLimitStore::Memory
    );
    assert_eq!(
        RateLimitStore::from_env_value("whatever"),
        RateLimitStore::Memory
    );
}
