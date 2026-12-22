//! Admin visibility into a user's live sessions, and single-session sign-out.
//!
//! The Directory row's Sessions badge opens the per-user session panel: the
//! list answers "which devices is this account signed in from" (platform comes
//! from the user agent, plus sign-in / last-seen times and the client IP), and
//! an administrator can sign out one device — the self-service semantics, no
//! back-channel logout: kicking a single device is not an account-wide
//! sign-out, so the RP notification stays reserved for the revoke-all funnel.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// Calls an admin route and returns status plus parsed JSON.
async fn call(router: &axum::Router, cookie: &str, method: &str, uri: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", cookie)
        .body(Body::empty())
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

/// One live session for `user`; returns the row id. Distinct IPs keep the
/// rows distinguishable in the list.
async fn seed_session(pool: &PgPool, user: Uuid, ip: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, ip, user_agent, expires_at) \
         VALUES ($1, $2, $3, $4, 'Mozilla/5.0 (Macintosh) Test/1.0', NOW() + INTERVAL '7 days')",
    )
    .bind(id)
    .bind(user)
    .bind(format!("sess-hash-{}", Uuid::new_v4().simple()))
    .bind(ip)
    .execute(pool)
    .await
    .expect("insert the session");
    id
}

/// The list answers with only the target's sessions and shapes each row with
/// the fields the panel renders; an unknown user 404s.
#[tokio::test]
async fn the_list_reports_only_the_targets_live_sessions() {
    let Some(state) = common::state().await else {
        return;
    };
    let (admin, cookie) = common::admin_cookie(&state).await;
    let router = common::admin_router(&state);

    let target = common::create_user(&state.pool, "hash").await;
    let first = seed_session(&state.pool, target, "203.0.113.10").await;
    let _second = seed_session(&state.pool, target, "203.0.113.11").await;
    // The admin's own session must not leak into the target's list.
    let _admin_session = seed_session(&state.pool, admin, "203.0.113.12").await;

    let (status, body) = call(
        &router,
        &cookie,
        "GET",
        &format!("/admin/users/{target}/sessions"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sessions = body["sessions"].as_array().expect("a sessions array");
    assert_eq!(sessions.len(), 2, "only the target's sessions");
    assert!(
        sessions.iter().all(|s| s["ip"]
            .as_str()
            .unwrap_or_default()
            .starts_with("203.0.113.1")),
        "every row belongs to the target"
    );
    assert!(
        sessions[0]["last_seen_at"].is_string()
            && sessions[0]["created_at"].is_string()
            && sessions[0]["user_agent"].is_string(),
        "rows carry the times and the user agent"
    );

    let (status, _) = call(
        &router,
        &cookie,
        "GET",
        &format!("/admin/users/{}/sessions", Uuid::new_v4()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "an unknown user 404s");

    let _ = sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(first)
        .execute(&state.pool)
        .await;
    common::delete_user(&state.pool, target).await;
    let _ = sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(admin)
        .execute(&state.pool)
        .await;
}

/// Signing out one device leaves the others alive; a repeated revoke and a
/// revoke aimed at another user's session both 404.
#[tokio::test]
async fn revoking_one_session_leaves_the_others_alive() {
    let Some(state) = common::state().await else {
        return;
    };
    let (admin, cookie) = common::admin_cookie(&state).await;
    let router = common::admin_router(&state);

    let target = common::create_user(&state.pool, "hash").await;
    let first = seed_session(&state.pool, target, "203.0.113.20").await;
    let second = seed_session(&state.pool, target, "203.0.113.21").await;
    let admin_session = seed_session(&state.pool, admin, "203.0.113.22").await;

    let (status, body) = call(
        &router,
        &cookie,
        "DELETE",
        &format!("/admin/users/{target}/sessions/{first}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);

    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
        .bind(target)
        .fetch_one(&state.pool)
        .await
        .expect("count the remaining sessions");
    assert_eq!(remaining, 1, "only the revoked session is gone");

    // The revoke is scoped to the target: the admin cannot sign their own
    // session out through the target's path, and a repeat is a 404.
    let (status, _) = call(
        &router,
        &cookie,
        "DELETE",
        &format!("/admin/users/{target}/sessions/{first}"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a repeated revoke 404s");

    let (status, _) = call(
        &router,
        &cookie,
        "DELETE",
        &format!("/admin/users/{target}/sessions/{admin_session}"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "another user's session id is invisible through this path"
    );
    let alive: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE id = $1")
        .bind(admin_session)
        .fetch_one(&state.pool)
        .await
        .expect("count the admin session");
    assert_eq!(alive, 1, "the admin's session survives");

    let _ = sqlx::query("DELETE FROM sessions WHERE id = ANY($1)")
        .bind(vec![second, admin_session])
        .execute(&state.pool)
        .await;
    common::delete_user(&state.pool, target).await;
}

/// A manager cannot sign an administrator's sessions out: the same
/// `can_mutate_user` boundary the freeze path applies.
#[tokio::test]
async fn a_manager_cannot_revoke_an_administrators_sessions() {
    let Some(state) = common::state().await else {
        return;
    };
    let (manager, cookie) = common::admin_cookie(&state).await;
    sqlx::query("UPDATE users SET role = 'manager' WHERE id = $1")
        .bind(manager)
        .execute(&state.pool)
        .await
        .expect("demote to manager");
    let router = common::admin_router(&state);

    let admin = common::create_user(&state.pool, "hash").await;
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(admin)
        .execute(&state.pool)
        .await
        .expect("promote the target");
    let session = seed_session(&state.pool, admin, "203.0.113.30").await;

    let (status, _) = call(
        &router,
        &cookie,
        "DELETE",
        &format!("/admin/users/{admin}/sessions/{session}"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the manager boundary holds for a single-session revoke"
    );
    let alive: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE id = $1")
        .bind(session)
        .fetch_one(&state.pool)
        .await
        .expect("count the session");
    assert_eq!(alive, 1, "nothing was revoked");

    let _ = sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(session)
        .execute(&state.pool)
        .await;
    common::delete_user(&state.pool, admin).await;
    common::delete_user(&state.pool, manager).await;
}
