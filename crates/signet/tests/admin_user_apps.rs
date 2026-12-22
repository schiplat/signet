//! Admin visibility into the platforms a user can sign into.
//!
//! "Which sub-platforms is this account connected to?" is answered by the
//! consents table: one grant per (user, client), joined with the client so a
//! disabled platform stays visible as granted-but-refused. The Directory row
//! carries the decorated list; a dialog can read the same grants with scopes
//! and grant dates, and an administrator can withdraw one - deleting the
//! consent and revoking the platform's outstanding refresh tokens for that
//! user, exactly what the user's own revoke does.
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

/// One platform: `enabled` decides the `enabled` flag, the name decides the
/// list order. Returns the client_id.
async fn create_platform(pool: &PgPool, name: &str, enabled: bool, tag: &str) -> String {
    let client_id = format!("apptest-{}", Uuid::new_v4().simple());
    sqlx::query(
        r#"
        INSERT INTO client_apps
            (id, client_id, client_name, client_secret_hash, redirect_uris,
             enabled, ip_allowlist_enabled)
        VALUES ($1, $2, $3, 'test', ARRAY['http://localhost/cb'], $4, FALSE)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(&client_id)
    .bind(name)
    .bind(enabled)
    .bind(tag)
    .execute(pool)
    .await
    .expect("insert the test platform");
    client_id
}

/// Grants `client_id` to `user`.
async fn grant(pool: &PgPool, user: Uuid, client_id: &str) {
    sqlx::query(
        "INSERT INTO oauth_consents (id, user_id, client_id, scopes) \
         VALUES ($1, $2, $3, 'openid profile')",
    )
    .bind(Uuid::new_v4())
    .bind(user)
    .bind(client_id)
    .execute(pool)
    .await
    .expect("grant the platform");
}

/// One outstanding refresh token for (user, client), the thing a revoke must
/// retire together with the consent.
async fn grant_refresh_token(pool: &PgPool, user: Uuid, client_id: &str) {
    sqlx::query(
        "INSERT INTO refresh_tokens (id, token_hash, client_id, user_id, scope, expires_at) \
         VALUES ($1, $2, $3, $4, 'openid', NOW() + INTERVAL '30 days')",
    )
    .bind(Uuid::new_v4())
    .bind(format!("hash-{}", Uuid::new_v4().simple()))
    .bind(client_id)
    .bind(user)
    .execute(pool)
    .await
    .expect("insert the refresh token");
}

/// Deletes exactly the platforms a test created. Prefix-based cleanup is a
/// cross-test race: the tests here run in parallel and share the fixture
/// shape, so one test's sweep would delete a sibling's platforms mid-run and
/// empty its `apps` decoration. Deleting by id touches only the caller's own
/// fixtures.
async fn cleanup_platforms(pool: &PgPool, client_ids: &[String]) {
    sqlx::query("DELETE FROM client_apps WHERE client_id = ANY($1)")
        .bind(client_ids)
        .execute(pool)
        .await
        .expect("clean up test platforms");
}

/// The list decorates each row with its own grants only: both platforms on the
/// granted user (the disabled one still listed), nothing on the plain user.
#[tokio::test]
async fn the_list_decorates_each_user_with_its_own_platforms() {
    let Some(state) = common::state().await else {
        return;
    };
    let (admin, cookie) = common::admin_cookie(&state).await;
    let granted = common::create_user(&state.pool, "").await;
    let plain = common::create_user(&state.pool, "").await;

    let on = create_platform(&state.pool, "App On", true, "list").await;
    let off = create_platform(&state.pool, "App Off", false, "list").await;
    grant(&state.pool, granted, &on).await;
    grant(&state.pool, granted, &off).await;

    common::with_users(
        state.clone(),
        vec![granted, plain],
        move |state, users| async move {
            let router = common::admin_router(&state);
            let (status, body) = call(&router, &cookie, "GET", "/admin/users?limit=100").await;
            assert_eq!(status, StatusCode::OK);

            let find = |id: &str| {
                body["users"]
                    .as_array()
                    .expect("a users array")
                    .iter()
                    .find(|u| u["id"].as_str() == Some(id))
                    .expect("the user is on the page")
                    .clone()
            };

            let row = find(&users[0].to_string());
            let apps = row["apps"].as_array().expect("an apps array");
            assert_eq!(apps.len(), 2, "both grants decorate the row: {row}");
            // Name order: the disabled platform happens to sort first, which is
            // also the point of its assertion - granted-but-refused still lists.
            assert_eq!(apps[0]["client_name"], "App Off");
            assert_eq!(apps[0]["enabled"], false);
            assert_eq!(apps[1]["client_name"], "App On");
            assert_eq!(apps[1]["enabled"], true);

            let row = find(&users[1].to_string());
            assert!(
                row["apps"].as_array().expect("an apps array").is_empty(),
                "a user without grants lists none: {row}"
            );
        },
    )
    .await;

    common::delete_user(&state.pool, admin).await;
    cleanup_platforms(&state.pool, &[on, off]).await;
}

/// The dialog endpoint returns grant details, and the admin revoke withdraws
/// the consent together with the platform's refresh tokens, audited.
#[tokio::test]
async fn the_dialog_lists_details_and_revoke_withdraws_grant_and_tokens() {
    let Some(state) = common::state().await else {
        return;
    };
    let (admin, cookie) = common::admin_cookie(&state).await;
    let user = common::create_user(&state.pool, "").await;
    let client = create_platform(&state.pool, "App On", true, "revoke").await;
    grant(&state.pool, user, &client).await;
    grant_refresh_token(&state.pool, user, &client).await;
    // The body's `move` closure takes the id; cleanup needs its own copy.
    let client_for_cleanup = client.clone();

    common::with_user(state.clone(), user, move |state, user| async move {
        let router = common::admin_router(&state);

        // The dialog payload: details beyond the row decoration.
        let (status, body) = call(
            &router,
            &cookie,
            "GET",
            &format!("/admin/users/{user}/apps"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let apps = body["apps"].as_array().expect("an apps array");
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0]["client_id"], client);
        assert_eq!(apps[0]["scopes"][0], "openid");
        assert!(apps[0]["granted_at"].as_str().is_some());

        let (status, body) = call(
            &router,
            &cookie,
            "DELETE",
            &format!("/admin/users/{user}/apps/{client}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body["apps"].as_array().expect("an apps array").is_empty(),
            "the response carries the refreshed list"
        );

        // The consent is gone...
        let left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oauth_consents WHERE user_id = $1 AND client_id = $2",
        )
        .bind(user)
        .bind(&client)
        .fetch_one(&state.pool)
        .await
        .expect("count consents");
        assert_eq!(left, 0, "the grant is withdrawn");

        // ...and the platform's refresh token for this user is revoked, so a
        // withdrawn app cannot keep acting for them.
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM refresh_tokens \
             WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL",
        )
        .bind(user)
        .bind(&client)
        .fetch_one(&state.pool)
        .await
        .expect("count live refresh tokens");
        assert_eq!(live, 0, "the platform's refresh tokens are revoked");

        // The withdrawal is on the audit trail, named to the user.
        let audited: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs \
             WHERE action = 'oauth.consent_revoke' \
               AND resource_type = 'user' AND resource_id = $1",
        )
        .bind(user.to_string())
        .fetch_one(&state.pool)
        .await
        .expect("count audit events");
        assert!(audited >= 1, "the revoke is audited");

        // A second revoke finds nothing to withdraw.
        let (status, _) = call(
            &router,
            &cookie,
            "DELETE",
            &format!("/admin/users/{user}/apps/{client}"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // An unknown user is a 404, not a template for a write.
        let (status, _) = call(
            &router,
            &cookie,
            "GET",
            &format!("/admin/users/{}/apps", Uuid::new_v4()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    })
    .await;

    common::delete_user(&state.pool, admin).await;
    cleanup_platforms(&state.pool, &[client_for_cleanup]).await;
}

/// Reading the list is staff work; withdrawing a grant is an admin decision -
/// a manager must not be able to cut a user's platform access.
#[tokio::test]
async fn reading_is_staff_but_revoking_requires_an_admin() {
    let Some(state) = common::state().await else {
        return;
    };
    let (admin, admin_cookie) = common::admin_cookie(&state).await;
    let manager = {
        let id = common::create_user(&state.pool, "").await;
        sqlx::query("UPDATE users SET role = 'manager' WHERE id = $1")
            .bind(id)
            .execute(&state.pool)
            .await
            .expect("make the manager");
        let cookie = format!(
            "{}={}",
            signet::auth::session::SESSION_COOKIE,
            signet::auth::session::create_session(&state.pool, id, 1, None, None)
                .await
                .expect("create the manager session")
        );
        (id, cookie)
    };
    let user = common::create_user(&state.pool, "").await;
    let client = create_platform(&state.pool, "App On", true, "roles").await;
    grant(&state.pool, user, &client).await;
    let client_for_cleanup = client.clone();

    common::with_users(
        state.clone(),
        vec![manager.0, user],
        move |state, users| async move {
            let router = common::admin_router(&state);
            let target = users[1];

            let (status, body) = call(
                &router,
                &manager.1,
                "GET",
                &format!("/admin/users/{target}/apps"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");

            let (status, body) = call(
                &router,
                &manager.1,
                "DELETE",
                &format!("/admin/users/{target}/apps/{client}"),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "a manager must not withdraw a grant: {body}"
            );
            let left: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM oauth_consents WHERE user_id = $1")
                    .bind(target)
                    .fetch_one(&state.pool)
                    .await
                    .expect("count consents");
            assert_eq!(left, 1, "the grant survives the refused revoke");

            let (status, body) = call(
                &router,
                &admin_cookie,
                "DELETE",
                &format!("/admin/users/{target}/apps/{client}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        },
    )
    .await;

    common::delete_user(&state.pool, admin).await;
    common::delete_user(&state.pool, manager.0).await;
    cleanup_platforms(&state.pool, &[client_for_cleanup]).await;
}
