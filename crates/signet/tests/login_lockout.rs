//! The login lockout bounds how many passwords get verified.
//!
//! The failure counter used to be incremented *after* a password was rejected,
//! and the lock was consulted only on the success path, from a value read
//! before the check. Every request of a burst therefore saw "not locked",
//! queued at the hashing gate and had its guess verified: the per-IP limit
//! decided how many passwords an attacker tried against one account, not the
//! handful the policy promises. The attempt is now claimed before the check,
//! with one conditional UPDATE.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use signet::state::AppState;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";

/// What one sign-in attempt answered, plus whether it was issued a session.
#[derive(Debug)]
struct Outcome {
    status: StatusCode,
    body: String,
    session: bool,
}

async fn attempt(state: &AppState, email: &str, password: &str) -> Outcome {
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
    let response = signet::auth::router()
        .with_state(state.clone())
        .oneshot(request)
        .await
        .expect("the login route must answer");
    let status = response.status();
    let session = response.headers().get_all("set-cookie").iter().any(|v| {
        v.to_str()
            .is_ok_and(|c| c.starts_with(signet::auth::session::SESSION_COOKIE))
    });
    let body = response
        .into_body()
        .collect()
        .await
        .expect("read the response body")
        .to_bytes();
    Outcome {
        status,
        body: String::from_utf8_lossy(&body).into_owned(),
        session,
    }
}

/// A local user with a known password; returns its id and address.
async fn user_with_password(state: &AppState) -> (Uuid, String) {
    let hash = signet::auth::password::hash_password_offloaded(PASSWORD)
        .await
        .expect("hash the password");
    let id = common::create_user(&state.pool, &hash).await;
    let email = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await
        .expect("read the address");
    (id, email)
}

async fn lock_state(pool: &PgPool, id: Uuid) -> (i32, bool) {
    let (attempts, locked): (i32, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as("SELECT failed_login_attempts, locked_until FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read the lock state");
    let locked = locked.is_some_and(|t| t > chrono::Utc::now());
    (attempts, locked)
}

async fn expire_lock(pool: &PgPool, id: Uuid) {
    sqlx::query("UPDATE users SET locked_until = NOW() - INTERVAL '1 minute' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("age the lock past its end");
}

#[tokio::test]
async fn sequential_failures_lock_at_the_threshold() {
    let Some(state) = common::state().await else {
        return;
    };
    let (id, email) = user_with_password(&state).await;
    let max = state.rt().max_login_attempts;

    let refused = json!({ "error": "invalid email or password" }).to_string();

    for _ in 0..max - 1 {
        let outcome = attempt(&state, &email, "wrong password").await;
        assert_eq!(outcome.status, StatusCode::UNAUTHORIZED, "{}", outcome.body);
        assert_eq!(outcome.body, refused);
    }
    assert_eq!(lock_state(&state.pool, id).await, ((max - 1) as i32, false));

    // The attempt that fills the budget locks the account and restarts the
    // counter — and gets the ORDINARY failure: "account locked" is spoken
    // only to someone who already knows the address exists, so answering the
    // existence probe with it would confirm the account.
    let outcome = attempt(&state, &email, "wrong password").await;
    assert_eq!(outcome.status, StatusCode::UNAUTHORIZED);
    assert_eq!(outcome.body, refused);
    assert_eq!(lock_state(&state.pool, id).await, (0, true));

    common::delete_user(&state.pool, id).await;
}

/// The hole itself: a burst of guesses must not buy more verified passwords
/// than the budget allows. Each verified failure is audited, so the audit count
/// is the number of passwords the server actually checked.
#[tokio::test]
async fn a_burst_of_guesses_verifies_only_the_budget() {
    let Some(state) = common::state().await else {
        return;
    };
    let (id, email) = user_with_password(&state).await;
    let max = state.rt().max_login_attempts;

    let burst = 40;
    let mut attempts = Vec::with_capacity(burst as usize);
    for i in 0..burst {
        let state = state.clone();
        let email = email.clone();
        attempts.push(tokio::spawn(async move {
            attempt(&state, &email, &format!("guess-{i}")).await.status
        }));
    }
    // Spawned first, awaited after: the requests are in flight together.
    for handle in attempts {
        let status = handle.await.expect("the task must not panic");
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    let verified: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs \
         WHERE action = 'auth.login_failed' AND resource_id = $1",
    )
    .bind(id.to_string())
    .fetch_one(&state.pool)
    .await
    .expect("count the verified failures");
    assert_eq!(
        verified, max,
        "exactly the budget's worth of passwords may be checked, whatever the concurrency"
    );
    assert_eq!(lock_state(&state.pool, id).await, (0, true));

    common::delete_user(&state.pool, id).await;
}

#[tokio::test]
async fn the_right_password_is_refused_while_locked() {
    let Some(state) = common::state().await else {
        return;
    };
    let (id, email) = user_with_password(&state).await;
    let max = state.rt().max_login_attempts;

    for _ in 0..max {
        attempt(&state, &email, "wrong password").await;
    }
    // Nothing is checked while the lock holds: the right password is turned
    // away with the wait, and without the answer it used to give an attacker
    // who had just guessed correctly.
    let outcome = attempt(&state, &email, PASSWORD).await;
    assert_eq!(outcome.status, StatusCode::UNAUTHORIZED);
    assert!(outcome.body.contains("account locked"), "{}", outcome.body);
    assert!(!outcome.session, "a locked account gets no session");

    // A failed attempt during the lock does not extend it.
    let until_before: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT locked_until FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&state.pool)
            .await
            .expect("read the lock");
    attempt(&state, &email, "wrong password").await;
    let until_after: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT locked_until FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&state.pool)
            .await
            .expect("read the lock");
    assert_eq!(until_before, until_after);

    // Once it has passed, the same password is admitted again.
    expire_lock(&state.pool, id).await;
    let outcome = attempt(&state, &email, PASSWORD).await;
    assert_eq!(outcome.status, StatusCode::OK, "{}", outcome.body);
    assert!(outcome.session, "the user is signed in: {}", outcome.body);

    common::delete_user(&state.pool, id).await;
}

/// A count left above the threshold — a threshold lowered at runtime while a
/// count was in progress — must lock, not strand: nothing else would ever
/// reset it.
#[tokio::test]
async fn a_count_above_the_threshold_locks_instead_of_stranding() {
    let Some(state) = common::state().await else {
        return;
    };
    let (id, email) = user_with_password(&state).await;
    sqlx::query("UPDATE users SET failed_login_attempts = $2 WHERE id = $1")
        .bind(id)
        .bind(state.rt().max_login_attempts as i32 + 3)
        .execute(&state.pool)
        .await
        .expect("plant the stale count");

    let outcome = attempt(&state, &email, PASSWORD).await;
    assert_eq!(outcome.status, StatusCode::UNAUTHORIZED);
    assert!(outcome.body.contains("account locked"), "{}", outcome.body);
    assert_eq!(lock_state(&state.pool, id).await, (0, true));

    expire_lock(&state.pool, id).await;
    let outcome = attempt(&state, &email, PASSWORD).await;
    assert_eq!(outcome.status, StatusCode::OK, "{}", outcome.body);
    assert!(
        outcome.session,
        "the account is not stranded: {}",
        outcome.body
    );

    common::delete_user(&state.pool, id).await;
}

/// A wrong password on a disabled account takes the ordinary failure branch:
/// the status only speaks after the password has been proved.
#[tokio::test]
async fn a_disabled_account_still_takes_the_ordinary_failure() {
    let Some(state) = common::state().await else {
        return;
    };
    let (id, email) = user_with_password(&state).await;
    sqlx::query("UPDATE users SET status = 'disabled', local_disabled = TRUE WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .expect("disable the account");

    let outcome = attempt(&state, &email, "wrong password").await;
    assert_eq!(outcome.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        outcome.body,
        json!({ "error": "invalid email or password" }).to_string()
    );

    let outcome = attempt(&state, &email, PASSWORD).await;
    assert_eq!(outcome.status, StatusCode::UNAUTHORIZED);
    assert!(
        outcome.body.contains("account disabled"),
        "{}",
        outcome.body
    );

    common::delete_user(&state.pool, id).await;
}
