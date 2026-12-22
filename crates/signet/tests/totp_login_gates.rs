//! The login-time TOTP gates that sit *behind* a correct password.
//!
//! A stolen password is exactly the threat MFA exists for, so the interesting
//! invariants are not "a good code works" (that is `totp_verify.rs`) but what
//! happens on the second and the eleventh try:
//!
//! 1. **Replay** — one accepted code must never accept again, even in a fresh
//!    challenge. The watermark (`totp_last_step`) is claimed with a conditional
//!    UPDATE; the test drives the real login → verify → login → verify chain.
//! 2. **Account lockout** — ten wrong codes must lock TOTP verification for the
//!    account, so a fresh challenge (a fresh login) is not a fresh budget, and
//!    a *correct* code during the lock is refused too.
//! 3. **Recovery single-use** — one recovery code must pass exactly once; the
//!    conditional `used_at` claim makes a reuse read as a wrong code.
//!
//! Everything runs through the real routers (`/login` then `/mfa/verify`) with
//! the `signet_mfa` challenge cookie the login issued, because the cookie hand
//! off is part of what is under test.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use signet::state::AppState;
use tower::ServiceExt;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";

/// A user whose second factor is on: password known, TOTP secret known.
struct MfaUser {
    id: Uuid,
    email: String,
    secret: String,
}

/// Creates the user row directly (the enrollment endpoints are not under test).
async fn user_with_totp(state: &AppState) -> MfaUser {
    let hash = signet::auth::password::hash_password_offloaded(PASSWORD)
        .await
        .expect("hash the password");
    let id = common::create_user(&state.pool, &hash).await;
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await
        .expect("read the address");
    let secret = signet::mfa::new_totp_secret_for_tests();
    let encrypted = state.encryptor.encrypt(&secret);
    sqlx::query("UPDATE users SET totp_enabled = TRUE, totp_secret = $2 WHERE id = $1")
        .bind(id)
        .bind(&encrypted)
        .execute(&state.pool)
        .await
        .expect("enable totp");
    MfaUser { id, email, secret }
}

/// The code an authenticator would display right now.
fn live_code(secret: &str) -> String {
    let step = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
        / 30;
    signet::mfa::code_for_step(secret, step).expect("generate the live code")
}

/// A code that cannot match: ten steps away, outside the ±1 window.
fn far_code(secret: &str) -> String {
    let step = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
        / 30
        + 10;
    signet::mfa::code_for_step(secret, step).expect("generate a wrong code")
}

/// Signs in up to the MFA gate: returns the challenge cookie's value.
///
/// The user's password is correct by construction, so the answer is
/// `mfa_required` and the only cookie issued is the short-lived `signet_mfa`
/// challenge — no session.
async fn login_to_mfa_gate(state: &AppState, email: &str) -> String {
    let request = Request::builder()
        .method("POST")
        .uri("/login")
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            4242,
        ))))
        .body(Body::from(
            json!({ "email": email, "password": PASSWORD }).to_string(),
        ))
        .expect("build the login request");
    let response = signet::auth::router()
        .with_state(state.clone())
        .oneshot(request)
        .await
        .expect("the login route must answer");
    let status = response.status();
    let challenge = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .find_map(|v| {
            v.to_str()
                .ok()
                .and_then(|c| c.strip_prefix("signet_mfa="))
                .map(|rest| {
                    rest.split(';')
                        .next()
                        .expect("cookie has a value")
                        .to_string()
                })
        })
        .expect("a correct password with TOTP on must answer mfa_required");
    assert!(
        challenge.len() > 8,
        "the challenge cookie must carry the token: {challenge:?}"
    );
    let _ = status;
    challenge
}

/// What `/mfa/verify` answered.
struct Verify {
    status: StatusCode,
    body: String,
    /// A real session cookie was issued — the sign-in completed.
    session: bool,
}

async fn verify(state: &AppState, challenge: &str, code: &str, method: &str) -> Verify {
    let request = Request::builder()
        .method("POST")
        .uri("/mfa/verify")
        .header("content-type", "application/json")
        .header("cookie", format!("signet_mfa={challenge}"))
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            4242,
        ))))
        .body(Body::from(
            json!({ "code": code, "method": method, "return_to": None::<String> }).to_string(),
        ))
        .expect("build the verify request");
    let response = signet::mfa::router()
        .with_state(state.clone())
        .oneshot(request)
        .await
        .expect("the verify route must answer");
    let status = response.status();
    let session = response.headers().get_all("set-cookie").iter().any(|v| {
        v.to_str()
            .is_ok_and(|c| c.starts_with(signet::auth::session::SESSION_COOKIE))
    });
    let body = response
        .into_body()
        .collect()
        .await
        .expect("read the verify body")
        .to_bytes();
    Verify {
        status,
        body: String::from_utf8_lossy(&body).into_owned(),
        session,
    }
}

/// 1. Replay: the accepted code is dead for every later challenge.
#[tokio::test]
async fn an_accepted_code_is_dead_for_the_next_challenge() {
    let Some(state) = common::state().await else {
        return;
    };
    let user = user_with_totp(&state).await;
    let code = live_code(&user.secret);

    // First sign-in: the live code passes and issues a session.
    let challenge = login_to_mfa_gate(&state, &user.email).await;
    let first = verify(&state, &challenge, &code, "totp").await;
    assert_eq!(first.status, StatusCode::OK, "first use: {}", first.body);
    assert!(first.session, "the sign-in completed");

    // Second sign-in, same code: the password gate opens again, the code does
    // not. The matched step is the recorded watermark, and the conditional
    // advance refuses it as a replay.
    let challenge = login_to_mfa_gate(&state, &user.email).await;
    let replay = verify(&state, &challenge, &code, "totp").await;
    assert_eq!(
        replay.status,
        StatusCode::UNAUTHORIZED,
        "a replay must be refused, not silently accepted: {}",
        replay.body
    );
    assert!(!replay.session, "a replay must not issue a session");

    // The next code in sequence still works — replay protection must not turn
    // into lockout. The step is taken from the watermark rather than "now":
    // within the same 30s window `now` produces the very code that was just
    // replayed, and refusing it again would be correct, not a failure. The
    // watermark's successor is inside the ±1 window either way.
    let watermark: i64 = sqlx::query_scalar("SELECT totp_last_step FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&state.pool)
        .await
        .expect("read the watermark");
    let challenge = login_to_mfa_gate(&state, &user.email).await;
    let next = verify(
        &state,
        &challenge,
        &signet::mfa::code_for_step(&user.secret, watermark as u64 + 1).expect("next-step code"),
        "totp",
    )
    .await;
    assert_eq!(
        next.status,
        StatusCode::OK,
        "a fresh code passes: {}",
        next.body
    );

    common::delete_user(&state.pool, user.id).await;
}

/// 2. Ten wrong codes lock the account; the lock holds against a *correct*
/// code, and expires back into normal operation.
#[tokio::test]
async fn ten_wrong_codes_lock_the_account_against_even_correct_ones() {
    let Some(state) = common::state().await else {
        return;
    };
    let user = user_with_totp(&state).await;
    let wrong = far_code(&user.secret);

    // Ten wrong codes. The per-challenge budget is five, so past that each
    // attempt needs a fresh challenge (a fresh login) — which is exactly the
    // "new challenge = new budget" shortcut the account counter exists to close.
    for round in 1..=10 {
        let challenge = login_to_mfa_gate(&state, &user.email).await;
        let out = verify(&state, &challenge, &wrong, "totp").await;
        assert_eq!(
            out.status,
            StatusCode::UNAUTHORIZED,
            "round {round}: {}",
            out.body
        );
    }

    let (fails, locked): (i32, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as("SELECT totp_fail_count, totp_fail_until FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&state.pool)
            .await
            .expect("read the lock state");
    assert_eq!(fails, 0, "the counter spent itself into the lock");
    assert!(
        locked.is_some_and(|t| t > chrono::Utc::now()),
        "the lock is set"
    );

    // The lock outranks the code: even a live code is refused while it holds.
    let challenge = login_to_mfa_gate(&state, &user.email).await;
    let out = verify(&state, &challenge, &live_code(&user.secret), "totp").await;
    assert_eq!(out.status, StatusCode::UNAUTHORIZED);
    assert!(
        out.body.contains("locked"),
        "the refusal must name the lock, not pretend a bad code: {}",
        out.body
    );
    assert!(!out.session);

    // Age the lock past its end (the wall-clock wait is 15 minutes): the next
    // live code works, and a success resets the budget.
    sqlx::query("UPDATE users SET totp_fail_until = NOW() - INTERVAL '1 minute' WHERE id = $1")
        .bind(user.id)
        .execute(&state.pool)
        .await
        .expect("age the lock");
    let challenge = login_to_mfa_gate(&state, &user.email).await;
    let out = verify(&state, &challenge, &live_code(&user.secret), "totp").await;
    assert_eq!(out.status, StatusCode::OK, "after the lock: {}", out.body);
    let (fails, locked): (i32, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as("SELECT totp_fail_count, totp_fail_until FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&state.pool)
            .await
            .expect("read the reset state");
    assert_eq!(fails, 0, "success resets the budget");
    assert!(locked.is_none(), "no lock survives a success");

    common::delete_user(&state.pool, user.id).await;
}

/// 2b. Within one challenge, five wrong codes consume the challenge itself:
/// the sixth verify answers "sign in again" instead of charging another guess.
#[tokio::test]
async fn five_wrong_codes_consume_the_challenge() {
    let Some(state) = common::state().await else {
        return;
    };
    let user = user_with_totp(&state).await;
    let wrong = far_code(&user.secret);

    let challenge = login_to_mfa_gate(&state, &user.email).await;
    for round in 1..=5 {
        let out = verify(&state, &challenge, &wrong, "totp").await;
        assert_eq!(out.status, StatusCode::UNAUTHORIZED, "round {round}");
    }
    // The challenge spent: the sixth attempt is refused at the cookie, with no
    // session either way.
    let out = verify(&state, &challenge, &wrong, "totp").await;
    assert_ne!(
        out.status,
        StatusCode::OK,
        "a spent challenge must not pass"
    );
    assert!(!out.session);

    common::delete_user(&state.pool, user.id).await;
}

/// 3. A recovery code passes exactly once; the reuse reads as a wrong code.
#[tokio::test]
async fn a_recovery_code_passes_exactly_once() {
    let Some(state) = common::state().await else {
        return;
    };
    let user = user_with_totp(&state).await;
    let code = "TEST-CODE";
    let hashes = signet::mfa::hash_recovery_codes(&[code.to_string()])
        .await
        .expect("hash the recovery code");
    sqlx::query("INSERT INTO totp_recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)")
        .bind(Uuid::new_v4())
        .bind(user.id)
        .bind(&hashes[0])
        .execute(&state.pool)
        .await
        .expect("seed the recovery code");

    // First use: accepted, session issued, the row marked used.
    let challenge = login_to_mfa_gate(&state, &user.email).await;
    let first = verify(&state, &challenge, code, "recovery").await;
    assert_eq!(first.status, StatusCode::OK, "first use: {}", first.body);
    assert!(first.session);
    let used: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM totp_recovery_codes WHERE user_id = $1 AND used_at IS NOT NULL",
    )
    .bind(user.id)
    .fetch_one(&state.pool)
    .await
    .expect("read the used flag");
    assert_eq!(used, 1, "the code is marked used");

    // Second use: refused — and crucially without a *totp* budget charge, since
    // this is the recovery branch.
    let challenge = login_to_mfa_gate(&state, &user.email).await;
    let reuse = verify(&state, &challenge, code, "recovery").await;
    assert_eq!(reuse.status, StatusCode::UNAUTHORIZED, "{}", reuse.body);
    assert!(!reuse.session, "the reuse must not sign in");

    common::delete_user(&state.pool, user.id).await;
}
