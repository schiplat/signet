//! The password max-age policy.
//!
//! `password_max_age_days` turns an aged password into the ordinary forced
//! change: the sign-in that discovers the age sets `must_change_password` and
//! the shared pipeline takes over, so there is no second gate to reason about.
//! What must hold is the boundary set: 0 is off, a fresh password is untouched,
//! an account whose password the directory owns is skipped (bind-through owns
//! the credential, and no local change could clear the flag), and a row that
//! never recorded `password_changed_at` cannot be aged.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use signet::state::AppState;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// The overrides live in one global `app_settings` table, so the tests that
/// write them serialize here (same reason as `runtime_settings.rs`).
static LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

async fn login(router: &axum::Router, email: &str, password: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/login")
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            4242,
        ))))
        .body(Body::from(
            json!({ "email": email, "password": password }).to_string(),
        ))
        .expect("build the request");
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("the login route must answer");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read the body")
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn auth_router(state: &AppState) -> axum::Router {
    signet::auth::router().with_state(state.clone())
}

/// Sets `runtime.password_max_age_days` and publishes it live.
async fn set_max_age(state: &AppState, days: i64) {
    sqlx::query(
        "INSERT INTO app_settings (key, value, updated_at) VALUES ($1, $2, NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = NOW()",
    )
    .bind("runtime.password_max_age_days")
    .bind(json!(days))
    .execute(&state.pool)
    .await
    .expect("write the override");
    // Re-derive the snapshot the way the refresher/PATCH path does, so the
    // running state (and its range validation) sees the new value.
    let (next, _) = signet::settings::load(&state.pool, &state.config).await;
    state.publish_settings(next);
}

async fn clear_max_age(state: &AppState) {
    sqlx::query("DELETE FROM app_settings WHERE key = 'runtime.password_max_age_days'")
        .execute(&state.pool)
        .await
        .expect("clear the override");
    let (next, _) = signet::settings::load(&state.pool, &state.config).await;
    state.publish_settings(next);
}

/// A local member with a known password, stamped `days` ago.
async fn aged_user(pool: &PgPool, days_ago: i32) -> (Uuid, String) {
    let id = common::create_user(pool, "").await;
    let tag = Uuid::new_v4().simple().to_string();
    let email = format!("maxage-{tag}@login.test");
    sqlx::query("UPDATE users SET email = $2, username = $2 WHERE id = $1")
        .bind(id)
        .bind(&email)
        .execute(pool)
        .await
        .expect("rename the test user");
    signet::auth::password::set_user_password(pool, id, "CorrectHorse1", 8, 0)
        .await
        .expect("set the password");
    if days_ago != 0 {
        sqlx::query("UPDATE users SET password_changed_at = NOW() - make_interval(days => $2) WHERE id = $1")
            .bind(id)
            .bind(days_ago)
            .execute(pool)
            .await
            .expect("age the password");
    }
    (id, email)
}

async fn must_change(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT must_change_password FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read the flag")
}

async fn remove(pool: &PgPool, id: Uuid) {
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("clean up the test user");
}

#[tokio::test]
async fn an_expired_password_is_met_with_the_change_challenge() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let (id, email) = aged_user(&state.pool, 91).await;
    set_max_age(&state, 90).await;

    let (status, body) = login(&auth_router(&state), &email, "CorrectHorse1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["status"], "password_change_required",
        "the aged password takes the forced-change challenge: {body}"
    );
    assert!(
        must_change(&state.pool, id).await,
        "the flag is persisted, so every other session is gated too"
    );

    clear_max_age(&state).await;
    remove(&state.pool, id).await;
}

#[tokio::test]
async fn a_password_inside_the_window_signs_in_normally() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let (id, email) = aged_user(&state.pool, 89).await;
    set_max_age(&state, 90).await;

    let (status, body) = login(&auth_router(&state), &email, "CorrectHorse1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ok", "{body}");
    assert!(!must_change(&state.pool, id).await);

    clear_max_age(&state).await;
    remove(&state.pool, id).await;
}

#[tokio::test]
async fn zero_disables_the_policy() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let (id, email) = aged_user(&state.pool, 3_650).await;
    set_max_age(&state, 0).await;

    let (status, body) = login(&auth_router(&state), &email, "CorrectHorse1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ok", "0 means never expires: {body}");
    assert!(!must_change(&state.pool, id).await);

    remove(&state.pool, id).await;
}

#[tokio::test]
async fn an_account_the_directory_owns_is_skipped() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let source = common::create_source(&state.pool).await;
    let (id, email) = aged_user(&state.pool, 91).await;
    common::link_entry(&state.pool, source.id, &format!("ext-{id}"), id, None).await;
    set_max_age(&state, 90).await;

    // The link has no stored DN yet, so the login path treats the account as
    // unmanaged (§8.3) and the local password verifies. What the test pins is
    // the *flag*: a linked account is refused by `set_user_password` (its
    // password is held by the source), so flagging it would strand it on a
    // gate no local change can clear. The aged password must NOT be flagged.
    let (status, body) = login(&auth_router(&state), &email, "CorrectHorse1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ok", "{body}");
    assert!(
        !must_change(&state.pool, id).await,
        "a directory-linked account is never flagged: it cannot clear the gate"
    );

    clear_max_age(&state).await;
    remove(&state.pool, id).await;
    common::cleanup(&state.pool, &source).await;
}
