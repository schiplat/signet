//! Admin visibility into a user's third-party identities, and the
//! administrator's force-unlink.
//!
//! The Directory SSO column carries the brief badges; the identities panel
//! reads the full list (`GET /admin/users/{id}/identities`) and an
//! administrator can force-unlink one (`DELETE .../{provider_code}`). The
//! unlink reuses the self-service guard - the account must keep a usable
//! password or another identity - and the owner hears about it through the
//! mandatory unlink alert.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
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

/// One OIDC provider with a unique code; returns the code.
async fn seed_provider(pool: &sqlx::PgPool) -> String {
    let code = format!("prov-{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO upstream_providers \
             (code, provider_type, display_name, client_id, client_secret_enc, allowed_email_domains) \
         VALUES ($1, 'oidc', $2, 'cid', 'enc', '{}')",
    )
    .bind(&code)
    .bind(format!("Provider {code}"))
    .execute(pool)
    .await
    .expect("seed the provider");
    code
}

/// Links `code` to `user` with a subject unique to this call.
async fn link_identity(pool: &sqlx::PgPool, user: Uuid, code: &str) {
    sqlx::query(
        "INSERT INTO user_identities (id, user_id, provider_code, subject) VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(user)
    .bind(code)
    .bind(Uuid::new_v4().to_string())
    .execute(pool)
    .await
    .expect("link an identity");
}

/// The list reports exactly the identities linked to the user, joined with
/// the provider's display name; an unknown user 404s.
#[tokio::test]
async fn the_list_reports_the_linked_identities() {
    let Some(state) = common::state().await else {
        return;
    };
    let (admin, cookie) = common::admin_cookie(&state).await;
    let router = common::admin_router(&state);

    let code = seed_provider(&state.pool).await;
    let user = common::create_user(&state.pool, "hash").await;
    link_identity(&state.pool, user, &code).await;

    let (status, body) = call(
        &router,
        &cookie,
        "GET",
        &format!("/admin/users/{user}/identities"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the list answers for a real user");
    let items = body["identities"].as_array().expect("an identities array");
    assert_eq!(items.len(), 1, "only this user's links");
    assert_eq!(items[0]["provider_code"], code.as_str());
    assert_eq!(
        items[0]["provider_name"],
        format!("Provider {code}"),
        "the display name comes from the provider join"
    );

    // A second link arrives in the list; unlinking clears both the row and
    // the list entry.
    let second = seed_provider(&state.pool).await;
    link_identity(&state.pool, user, &second).await;
    let (status, body) = call(
        &router,
        &cookie,
        "GET",
        &format!("/admin/users/{user}/identities"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["identities"].as_array().expect("array").len(), 2);

    let (status, _) = call(
        &router,
        &cookie,
        "GET",
        &format!("/admin/users/{}/identities", Uuid::new_v4()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "an unknown user 404s");

    // The list endpoint must be registered at /identities: a request to the
    // bare path falling through to the SPA was exactly the regression this
    // guards against.
    let (status, body) = call(
        &router,
        &cookie,
        "GET",
        &format!("/admin/users/{admin}/identities"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "GET /identities (no provider code) is the list route"
    );
    assert!(
        body["identities"].is_array(),
        "the response is JSON, not the SPA fallback"
    );

    let _ = sqlx::query("DELETE FROM upstream_providers WHERE code = ANY($1)")
        .bind(vec![code, second])
        .execute(&state.pool)
        .await;
    common::delete_user(&state.pool, user).await;
    let _ = admin;
}

/// Force-unlink removes the link, refuses a code that is not linked, and
/// keeps the last-login-method guard: a passwordless account with a single
/// identity cannot be cut off.
#[tokio::test]
async fn force_unlink_removes_the_link_and_keeps_the_guard() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let router = common::admin_router(&state);

    let code = seed_provider(&state.pool).await;
    let second = seed_provider(&state.pool).await;

    // A passwordless account holds two identities: the first unlink is
    // allowed, the second would remove the last login method and 400s.
    let user = common::create_user(&state.pool, "").await;
    link_identity(&state.pool, user, &code).await;
    link_identity(&state.pool, user, &second).await;

    let (status, body) = call(
        &router,
        &cookie,
        "DELETE",
        &format!("/admin/users/{user}/identities/{code}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the first unlink succeeds");
    assert_eq!(body["ok"], true);

    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM user_identities WHERE user_id = $1")
            .bind(user)
            .fetch_one(&state.pool)
            .await
            .expect("count the remaining links");
    assert_eq!(remaining, 1, "the unlinked row is gone");

    // The lockout guard fires before the existence check: with one identity
    // left on a passwordless account, even unlinking an already-removed code
    // answers with the guard rather than 404.
    let (status, _) = call(
        &router,
        &cookie,
        "DELETE",
        &format!("/admin/users/{user}/identities/{code}"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the last login method cannot be removed"
    );

    let (status, body) = call(
        &router,
        &cookie,
        "DELETE",
        &format!("/admin/users/{user}/identities/{second}"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the last login method cannot be removed"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("last login method"),
        "the refusal names the guard"
    );

    // A passworded account can be cut back to nothing; the guard does not
    // apply, so a repeated unlink surfaces its 404.
    let user2 = common::create_user(&state.pool, "hash").await;
    link_identity(&state.pool, user2, &code).await;
    let (status, _) = call(
        &router,
        &cookie,
        "DELETE",
        &format!("/admin/users/{user2}/identities/{code}"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a passworded account survives losing every identity"
    );
    let (status, _) = call(
        &router,
        &cookie,
        "DELETE",
        &format!("/admin/users/{user2}/identities/{code}"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a repeated unlink 404s");

    let _ = sqlx::query("DELETE FROM upstream_providers WHERE code = ANY($1)")
        .bind(vec![code, second])
        .execute(&state.pool)
        .await;
    common::delete_user(&state.pool, user).await;
    common::delete_user(&state.pool, user2).await;
}
