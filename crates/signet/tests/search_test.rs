//! Global search (`GET /api/v1/search`): the type set is the caller's list
//! authorization — staff six, admin nine, member refused — hits carry only
//! names/IDs/emails, and a manager's audit hits stay inside the action set
//! their audit view already restricts them to.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

async fn call_search(
    state: &signet::state::AppState,
    cookie: &str,
    uri: &str,
) -> (StatusCode, Value) {
    let builder = Request::builder()
        .method("GET")
        .uri(uri)
        .header("cookie", cookie)
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            12345,
        ))));
    let response = signet::search::router()
        .with_state(state.clone())
        .oneshot(builder.body(Body::empty()).expect("build request"))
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

/// A signed-in session for a promoted account; returns the cookie only.
async fn role_cookie(state: &signet::state::AppState, id: Uuid, role: &str) -> String {
    sqlx::query("UPDATE users SET role = $1 WHERE id = $2")
        .bind(role)
        .bind(id)
        .execute(&state.pool)
        .await
        .expect("promote the test user");
    let token = signet::auth::session::create_session(&state.pool, id, 1, None, None)
        .await
        .expect("create a session");
    format!("{}={token}", signet::auth::session::SESSION_COOKIE)
}

/// Seeds one user + one client with a shared distinctive needle, hands them
/// to the body, and cleans the user up afterwards (the client's id carries a
/// random tag, so even a leak on failure cannot collide with a later run).
async fn with_seeded_rows<F, Fut>(state: signet::state::AppState, needle: &str, body: F)
where
    F: FnOnce(signet::state::AppState, String, String) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let id = Uuid::new_v4();
    let email = format!("{needle}-{}@search.test", Uuid::new_v4().simple());
    sqlx::query(
        r#"
        INSERT INTO users (id, sub, email, username, display_name, password_hash, status, role)
        VALUES ($1, $2, $3, $4, 'Seeker Row', '', 'active', 'member')
        "#,
    )
    .bind(id)
    .bind(Uuid::new_v4().to_string())
    .bind(&email)
    .bind(format!("search/{}", Uuid::new_v4().simple()))
    .execute(&state.pool)
    .await
    .expect("insert the search-user");

    let client_id = format!("{needle}-{}", Uuid::new_v4().simple());
    sqlx::query(
        r#"
        INSERT INTO client_apps
            (id, client_id, client_name, client_secret_hash, redirect_uris,
             enabled, ip_allowlist_enabled)
        VALUES ($1, $2, 'Seeker Platform', 'test', ARRAY['http://localhost/cb'], TRUE, FALSE)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(&client_id)
    .execute(&state.pool)
    .await
    .expect("insert the search-client");

    let outcome = tokio::spawn(body(state.clone(), email, client_id)).await;
    common::delete_user(&state.pool, id).await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
}

#[tokio::test]
async fn member_is_refused() {
    let Some(state) = common::state().await else {
        return;
    };
    let id = common::create_user(&state.pool, "").await;
    let cookie = common::member_cookie(&state, id).await;
    let (status, body) = call_search(&state, &cookie, "/search?q=ab").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    common::delete_user(&state.pool, id).await;
}

#[tokio::test]
async fn one_character_query_is_refused() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let (status, body) = call_search(&state, &cookie, "/search?q=a").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn type_set_follows_the_callers_role() {
    let Some(state) = common::state().await else {
        return;
    };
    let admin_id = common::create_user(&state.pool, "").await;
    let manager_id = common::create_user(&state.pool, "").await;
    let admin_cookie = role_cookie(&state, admin_id, "admin").await;
    let manager_cookie = role_cookie(&state, manager_id, "manager").await;

    // An admin sees all nine; a manager sees the six staff lists only.
    let (status, body) = call_search(&state, &admin_cookie, "/search?q=zzunmatched").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let searched = body["searched"].as_array().expect("searched");
    let names: Vec<&str> = searched
        .iter()
        .map(|t| t.as_str().expect("string"))
        .collect();
    assert_eq!(
        names,
        vec![
            "user", "group", "client", "device", "consent", "audit", "provider", "webhook",
            "source"
        ],
        "{body}"
    );

    let (status, body) = call_search(&state, &manager_cookie, "/search?q=zzunmatched").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let searched = body["searched"].as_array().expect("searched");
    let names: Vec<&str> = searched
        .iter()
        .map(|t| t.as_str().expect("string"))
        .collect();
    assert_eq!(
        names,
        vec!["user", "group", "client", "device", "consent", "audit"],
        "{body}"
    );

    // The request-side `types=` filter intersects permissions, never extends
    // them: asking a manager for admin types answers an empty scope.
    let (status, body) = call_search(
        &state,
        &manager_cookie,
        "/search?q=zzunmatched&types=provider,webhook",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["searched"].as_array().expect("searched").len(),
        0,
        "{body}"
    );

    let (status, body) = call_search(
        &state,
        &admin_cookie,
        "/search?q=zzunmatched&types=provider,user",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let searched = body["searched"].as_array().expect("searched");
    let names: Vec<&str> = searched
        .iter()
        .map(|t| t.as_str().expect("string"))
        .collect();
    assert_eq!(names, vec!["user", "provider"], "{body}");

    common::delete_user(&state.pool, admin_id).await;
    common::delete_user(&state.pool, manager_id).await;
}

#[tokio::test]
async fn hits_find_seeded_rows_and_wildcards_stay_literal() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    with_seeded_rows(state, "seeker", |state, email, client_id| async move {
        let (status, body) = call_search(&state, &cookie, "/search?q=seeker").await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let results = body["results"].as_array().expect("results");
        let user_hit = results
            .iter()
            .find(|r| r["type"] == json!("user") && r["label"] == json!(email))
            .expect("the seeded user is found");
        assert_eq!(user_hit["sub"], json!("Seeker Row"), "{user_hit}");

        let client_hit = results
            .iter()
            .find(|r| r["type"] == json!("client") && r["label"] == json!("Seeker Platform"))
            .expect("the seeded client is found");
        assert_eq!(client_hit["sub"], json!(client_id), "{client_hit}");

        // A `%` in the needle is escaped, so it matches the literal character
        // (nothing) rather than degrading into a prefix match on every row.
        let (status, body) = call_search(&state, &cookie, "/search?q=seeker%25").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let users = body["results"]
            .as_array()
            .expect("results")
            .iter()
            .filter(|r| r["type"] == json!("user"))
            .count();
        assert_eq!(users, 0, "{body}");

        sqlx::query("DELETE FROM client_apps WHERE client_id = $1")
            .bind(&client_id)
            .execute(&state.pool)
            .await
            .expect("delete the search-client");
    })
    .await;
}

#[tokio::test]
async fn manager_audit_hits_stay_within_allowed_actions() {
    let Some(state) = common::state().await else {
        return;
    };
    let manager_id = common::create_user(&state.pool, "").await;
    let manager_cookie = role_cookie(&state, manager_id, "manager").await;

    // `user.delete` is deliberately outside MANAGER_ACTIONS: an admin must
    // find it, a manager must not — the same rows their audit page hides.
    let email = format!("seeker-{}@search.test", Uuid::new_v4().simple());
    let row_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO audit_logs (id, actor_user_id, actor_email, actor_role, \
         action, resource_type, resource_id, detail) \
         VALUES ($1, $2, $3, 'member', 'user.delete', 'user', $2, '{}'::jsonb)",
    )
    .bind(row_id)
    .bind(manager_id)
    .bind(&email)
    .execute(&state.pool)
    .await
    .expect("write the delete row");

    let (status, body) = call_search(&state, &manager_cookie, "/search?q=seeker&types=audit").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["results"].as_array().expect("results").len(),
        0,
        "a manager must not see the delete row: {body}"
    );

    let (_, admin_cookie) = common::admin_cookie(&state).await;
    let (status, body) = call_search(&state, &admin_cookie, "/search?q=seeker&types=audit").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let results = body["results"].as_array().expect("results");
    assert!(
        results.iter().any(
            |r| r["type"] == json!("audit") && r["sub"].as_str().unwrap_or("").contains(&email)
        ),
        "an admin sees the delete row: {body}"
    );

    sqlx::query("DELETE FROM audit_logs WHERE id = $1")
        .bind(row_id)
        .execute(&state.pool)
        .await
        .expect("delete the audit row");
    common::delete_user(&state.pool, manager_id).await;
}
