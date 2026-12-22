//! The first-password rule.
//!
//! A password an administrator supplies for someone else is a temporary
//! credential: the account must change it at first login, and that is not an
//! option the request can turn off. The default creation path takes the other
//! route of the rule — no password, a one-time link the member sets their own
//! password through, nothing forced afterwards. SCIM passwords are the
//! upstream's credential by delegation (the `scim_managed` authority), so they
//! are exempt.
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

async fn call(
    router: &axum::Router,
    cookie: Option<&str>,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        // The import route reads the peer address; a real connection has one.
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            4242,
        ))));
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    let request = builder
        .body(match body {
            Some(json) => Body::from(json.to_string()),
            None => Body::empty(),
        })
        .expect("build the request");
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("the router must answer");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read the response body")
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn admin_cookie(state: &AppState) -> String {
    let (_, cookie) = common::admin_cookie(state).await;
    cookie
}

/// `(email, must_change_password, password_hash)` as stored.
async fn account(state: &AppState, email: &str) -> (bool, String) {
    sqlx::query_as("SELECT must_change_password, password_hash FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(&state.pool)
        .await
        .expect("read the account")
}

fn fresh_email(prefix: &str) -> String {
    format!("{}-{}@login.test", prefix, Uuid::new_v4().simple())
}

#[tokio::test]
async fn creating_without_a_password_sends_a_link_and_forces_nothing() {
    let Some(state) = common::state().await else {
        return;
    };
    let cookie = admin_cookie(&state).await;
    let email = fresh_email("link");
    let (status, body) = call(
        &common::admin_router(&state),
        Some(&cookie),
        "POST",
        "/admin/users",
        Some(json!({ "email": email })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // No SMTP in tests: the link comes back for the acting administrator.
    let link = body["password_setup_link"]
        .as_str()
        .expect("the one-time setup link is in the response");
    assert!(link.contains("/reset-password?token="), "{link}");
    assert_eq!(body["setup_link_notified"], json!(false));

    let (must_change, hash) = account(&state, &email).await;
    assert!(
        !must_change,
        "an owner-set password is never forced: nothing is set yet"
    );
    assert_eq!(hash, "", "the account starts passwordless");

    // The link is real: it sets the first password, and the owner-set rule
    // holds afterwards too.
    let token = link.rsplit("token=").next().expect("the token");
    let (status, confirm_body) = call(
        &signet::auth::password_reset::router().with_state(state.clone()),
        None,
        "POST",
        "/password-reset/confirm",
        Some(json!({ "token": token, "new_password": "Owner Password 2" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{confirm_body}");
    let (must_change, _) = account(&state, &email).await;
    assert!(!must_change, "owner-set: no forced change afterwards");

    common::delete_user(&state.pool, {
        let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&state.pool)
            .await
            .expect("read the id");
        id
    })
    .await;
}

#[tokio::test]
async fn a_password_the_admin_supplies_is_temporary() {
    let Some(state) = common::state().await else {
        return;
    };
    let cookie = admin_cookie(&state).await;
    let email = fresh_email("temp");
    let (status, body) = call(
        &common::admin_router(&state),
        Some(&cookie),
        "POST",
        "/admin/users",
        Some(json!({ "email": email, "password": "Admin Chosen 9" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["password_setup_link"].is_null(),
        "a password was supplied; no link exists"
    );

    let (must_change, _) = account(&state, &email).await;
    assert!(must_change, "someone else's password is temporary");

    common::delete_user(&state.pool, {
        let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&state.pool)
            .await
            .expect("read the id");
        id
    })
    .await;
}

#[tokio::test]
async fn a_password_an_admin_writes_on_update_is_temporary_too() {
    let Some(state) = common::state().await else {
        return;
    };
    let cookie = admin_cookie(&state).await;
    let member = common::create_user(&state.pool, "").await;
    let router = common::admin_router(&state);

    // The member had no password; the admin writes one via the update path.
    let (status, body) = call(
        &router,
        Some(&cookie),
        "PUT",
        &format!("/admin/users/{member}"),
        Some(json!({ "password": "Admin Rewrite 4", "must_change_password": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["must_change_password"],
        json!(true),
        "the rule overrides the body's opt-out"
    );
    let (must_change,) =
        sqlx::query_as::<_, (bool,)>("SELECT must_change_password FROM users WHERE id = $1")
            .bind(member)
            .fetch_one(&state.pool)
            .await
            .expect("read the account");
    assert!(must_change, "stored, not just echoed");

    common::delete_user(&state.pool, member).await;
}

#[tokio::test]
async fn imported_passwords_are_temporary_and_passwordless_rows_start_clean() {
    let Some(state) = common::state().await else {
        return;
    };
    let cookie = admin_cookie(&state).await;
    let with_pw = fresh_email("impw");
    let without = fresh_email("imno");

    let (status, body) = call(
        &common::admin_router(&state),
        Some(&cookie),
        "POST",
        "/admin/users/import",
        Some(json!({
            "users": [
                { "email": with_pw, "password": "Import Pw 8" },
                { "email": without }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["errors"].as_array().unwrap().is_empty(), "{body}");

    let (must_change, _) = account(&state, &with_pw).await;
    assert!(
        must_change,
        "the file's author chose the password, not the member"
    );
    let (must_change, hash) = account(&state, &without).await;
    assert!(!must_change);
    assert_eq!(hash, "", "a passwordless row starts passwordless");

    for email in [with_pw, without] {
        common::delete_user(&state.pool, {
            let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
                .bind(&email)
                .fetch_one(&state.pool)
                .await
                .expect("read the id");
            id
        })
        .await;
    }
}

#[tokio::test]
async fn scim_created_passwords_belong_to_the_upstream() {
    let Some(state) = common::state().await else {
        return;
    };
    let name = format!("scim-pw-{}", Uuid::new_v4().simple());
    let email = format!("{name}@login.test");

    common::with_scim_token(state.clone(), move |state, token| async move {
        let router = common::scim_router(&state);
        let created = json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": name,
            "displayName": "SCIM Member",
            "password": "Upstream Pw 6",
            "emails": [{ "value": email, "primary": true }],
        });
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/scim/v2/Users")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(created.to_string()))
                    .expect("build the request"),
            )
            .await
            .expect("the SCIM router must answer");
        assert!(response.status().is_success());

        // The upstream owns this credential: no forced change, or the account
        // would diverge from what the IdP believes it provisioned.
        let (must_change, hash): (bool, String) = sqlx::query_as(
            "SELECT must_change_password, password_hash FROM users WHERE email = $1",
        )
        .bind(&email)
        .fetch_one(&state.pool)
        .await
        .expect("read the account");
        assert!(
            !must_change,
            "SCIM passwords are the upstream's, not temporary"
        );
        assert!(!hash.is_empty(), "the upstream's password was stored");

        let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&state.pool)
            .await
            .expect("read the id");
        common::delete_user(&state.pool, id).await;
    })
    .await;
}
