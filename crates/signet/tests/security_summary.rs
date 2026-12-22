//! The security summary endpoint behind the Overview posture card.
//!
//! One read-only response assembling live counters (failed sign-ins, locked
//! accounts, pending forced changes, MFA coverage, sessions) and the policy
//! switches that explain them. The assertions are delta-based where the shared
//! `audit_logs` table is involved, and scoped to rows this test created
//! everywhere else.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use signet::state::AppState;
use tower::ServiceExt;
use uuid::Uuid;

/// The summary and its drill-down both read the shared `audit_logs` table, and
/// the parallel tests in this binary (and in others) write it too. The tests
/// that assert on its contents serialize here; the assertions themselves stay
/// tolerant of other binaries' writes (`>=` on a delta, not `==`).
static LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

async fn fetch(state: &AppState, cookie: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("GET")
        .uri("/admin/stats/security")
        .header("cookie", cookie)
        .body(Body::empty())
        .expect("build the request");
    let response = common::admin_router(state)
        .oneshot(request)
        .await
        .expect("the router must answer");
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

#[tokio::test]
async fn the_summary_reflects_live_counters_and_policy_switches() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let (status, body) = fetch(&state, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Shape: every counter is present and non-negative; the policy switches
    // are booleans/numbers.
    for key in [
        "failed_logins_7d",
        "locked_accounts",
        "must_change_password",
        "mfa_enabled_users",
        "users_active",
        "active_sessions",
        "audit_chain_rows",
    ] {
        let v = body[key].as_i64().expect("{key} is a number");
        assert!(v >= 0, "{key} is a count: {v}");
    }
    assert!(body["mfa_required_global"].is_boolean());
    assert!(body["captcha_enabled"].is_boolean());
    assert!(body["password_max_age_days"].is_i64());
    // The password max-age policy defaults to off (0).
    assert_eq!(body["password_max_age_days"], json!(0));
}

#[tokio::test]
async fn a_locked_account_with_a_pending_change_is_counted() {
    let Some(state) = common::state().await else {
        return;
    };
    let id = common::create_user(&state.pool, "").await;
    sqlx::query(
        "UPDATE users SET locked_until = NOW() + INTERVAL '10 minutes', \
         must_change_password = TRUE, totp_enabled = TRUE WHERE id = $1",
    )
    .bind(id)
    .execute(&state.pool)
    .await
    .expect("lock the test account");

    let (_, cookie) = common::admin_cookie(&state).await;
    let (_, body) = fetch(&state, &cookie).await;
    assert!(
        body["locked_accounts"].as_i64().expect("locked count") >= 1,
        "the locked account is counted: {body}"
    );
    assert!(
        body["must_change_password"]
            .as_i64()
            .expect("pending count")
            >= 1,
        "the pending forced change is counted: {body}"
    );
    assert!(
        body["mfa_enabled_users"].as_i64().expect("mfa count") >= 1,
        "the TOTP-enabled account is counted: {body}"
    );

    common::delete_user(&state.pool, id).await;
}

#[tokio::test]
async fn failed_logins_follow_the_shared_audit_table_as_a_delta() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let id = common::create_user(&state.pool, "").await;
    let (_, cookie) = common::admin_cookie(&state).await;
    let (_, before) = fetch(&state, &cookie).await;
    let before = before["failed_logins_7d"].as_i64().expect("count");

    sqlx::query(
        "INSERT INTO audit_logs (id, actor_user_id, actor_email, actor_role, \
         action, resource_type, resource_id, detail) \
         VALUES ($1, $2, 'delta@login.test', 'member', 'auth.login_failed', 'user', $2, '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .bind(id)
    .execute(&state.pool)
    .await
    .expect("write the failure row");

    let (_, after) = fetch(&state, &cookie).await;
    // `>=`, not `==`: other test binaries write `auth.login_failed` rows in
    // parallel, so the exact total is not this test's to pin down — the delta
    // direction is.
    assert!(
        after["failed_logins_7d"].as_i64().expect("count") > before,
        "the summary counts the failure just written"
    );

    common::delete_user(&state.pool, id).await;
}

async fn fetch_detail(state: &AppState, cookie: &str, kind: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("GET")
        .uri(format!("/admin/stats/security/detail?kind={kind}"))
        .header("cookie", cookie)
        .body(Body::empty())
        .expect("build the request");
    let response = common::admin_router(state)
        .oneshot(request)
        .await
        .expect("the router must answer");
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

#[tokio::test]
async fn the_drill_down_lists_the_rows_behind_a_tile() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let id = common::create_user(&state.pool, "").await;
    let (_, cookie) = common::admin_cookie(&state).await;

    // A locked account appears under `locked` as its own row.
    sqlx::query("UPDATE users SET locked_until = NOW() + INTERVAL '10 minutes' WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .expect("lock the test account");
    let (status, body) = fetch_detail(&state, &cookie, "locked").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["kind"], "locked");
    // The total is the true count, not the (capped) length of `rows`: a panel
    // that hides the difference misleads the operator about the real scope.
    assert!(
        body["total"].as_i64().expect("total is a number") >= 1,
        "the locked account is in the total: {body}"
    );
    let rows = body["rows"].as_array().expect("rows is a list");
    let mine = rows
        .iter()
        .find(|r| r["user_id"] == json!(id.to_string()))
        .unwrap_or_else(|| panic!("the locked account is listed: {body}"));
    assert!(mine["locked_until"].is_string());
    assert!(mine["email"].is_string());

    // Failure rows land under `failed`, grouped per account. Six rows, not
    // one: the drill-down orders by attempts and caps at 200, and a scratch
    // database can carry a historic backlog of five-attempt accounts that
    // would otherwise push a single attempt out of the list.
    for _ in 0..6 {
        sqlx::query(
            "INSERT INTO audit_logs (id, actor_user_id, actor_email, actor_role, \
             action, resource_type, resource_id, detail) \
             VALUES ($1, $2, 'detail@login.test', 'member', 'auth.login_failed', 'user', $2, '{}'::jsonb)",
        )
        .bind(Uuid::new_v4())
        .bind(id)
        .execute(&state.pool)
        .await
        .expect("write the failure row");
    }
    let (status, body) = fetch_detail(&state, &cookie, "failed").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["total"].as_i64().expect("total") >= 1,
        "the failure is in the total: {body}"
    );
    assert!(
        body["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .any(|r| r["user_id"] == json!(id.to_string()) && r["attempts"].as_i64() == Some(6)),
        "the account is listed with its attempt count: {body}"
    );

    // The other two kinds answer with their shapes.
    let (status, body) = fetch_detail(&state, &cookie, "mfa").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["kind"], "mfa");
    let (status, body) = fetch_detail(&state, &cookie, "sessions").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["kind"], "sessions");

    // An unknown kind is refused, not guessed.
    let (status, _) = fetch_detail(&state, &cookie, "nonsense").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    common::delete_user(&state.pool, id).await;
}

#[tokio::test]
async fn members_cannot_read_the_summary() {
    let Some(state) = common::state().await else {
        return;
    };
    let id = common::create_user(&state.pool, "").await;
    let cookie = common::member_cookie(&state, id).await;
    let (status, body) = fetch(&state, &cookie).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    common::delete_user(&state.pool, id).await;
}
