//! Membership edits on upstream-owned groups.
//!
//! A `scim` or `directory` node refuses rename and deletion — its source owns
//! those — but the dashboard MAY edit its membership: the edit lands in
//! `users.directory_groups`, the same column the group's own writer uses, so
//! the `groups` claim unions it and the next sync neither undoes it nor erases
//! it. A local group's membership keeps riding `users.groups`, and removing a
//! member from a local group clears both columns (membership may have arrived
//! either way).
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
    state: &AppState,
    method: &str,
    uri: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let body = match body {
        Some(v) => Body::from(v.to_string()),
        None => Body::empty(),
    };
    let response = signet::groups::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("cookie", cookie)
                .header("content-type", "application/json")
                .body(body)
                .expect("build request"),
        )
        .await
        .expect("groups router answers");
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

async fn session_cookie(state: &AppState, user: Uuid, role: &str) -> String {
    sqlx::query("UPDATE users SET role = $2 WHERE id = $1")
        .bind(user)
        .bind(role)
        .execute(&state.pool)
        .await
        .expect("set role");
    let token = signet::auth::session::create_session(&state.pool, user, 1, None, None)
        .await
        .expect("create session");
    format!("{}={token}", signet::auth::session::SESSION_COOKIE)
}

/// Deletes the seeded groups by display-name pattern; user rows are the
/// caller's and cleaned via `common::delete_user`.
async fn cleanup_groups(pool: &sqlx::PgPool, tag: &str) {
    sqlx::query("DELETE FROM scim_groups WHERE display_name LIKE $1")
        .bind(format!("gmem-{tag}-%"))
        .execute(pool)
        .await
        .expect("clean groups");
}

#[tokio::test]
async fn an_administrator_adds_and_removes_a_member_of_a_scim_group() {
    let Some(state) = common::state().await else {
        return;
    };
    let tag = Uuid::new_v4().simple().to_string();
    let admin = common::create_user(&state.pool, "").await;
    let cookie = session_cookie(&state, admin, "admin").await;

    let group_id = Uuid::new_v4();
    let name = format!("gmem-{tag}-scim");
    sqlx::query("INSERT INTO scim_groups (id, display_name, source) VALUES ($1, $2, 'scim')")
        .bind(group_id)
        .bind(&name)
        .execute(&state.pool)
        .await
        .expect("seed the SCIM group");

    // The administrator cannot reach the role boundary here (they are mutating
    // themself), so add the admin account to the group.
    let (status, body) = call(
        &state,
        "POST",
        &format!("/admin/groups/{group_id}/members"),
        &cookie,
        Some(json!({ "user_ids": [admin] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The membership landed in `directory_groups` — the column the SCIM push
    // writes — and NOT in `users.groups`.
    let (local, directory): (Vec<Uuid>, Vec<Uuid>) =
        sqlx::query_as("SELECT groups, directory_groups FROM users WHERE id = $1")
            .bind(admin)
            .fetch_one(&state.pool)
            .await
            .expect("read the user");
    assert!(
        directory.contains(&group_id),
        "directory_groups carries the edit"
    );
    assert!(!local.contains(&group_id), "users.groups is untouched");

    // The claim unions both columns, so the member is visible either way.
    let (_, members) = call(
        &state,
        "GET",
        &format!("/admin/groups/{group_id}/members"),
        &cookie,
        None,
    )
    .await;
    let ids: Vec<&str> = members["members"]
        .as_array()
        .expect("members array")
        .iter()
        .map(|m| m["id"].as_str().expect("member id"))
        .collect();
    assert_eq!(ids.len(), 1, "the member shows in the list: {members}");

    // Removing works on the same column and reports it.
    let (status, body) = call(
        &state,
        "DELETE",
        &format!("/admin/groups/{group_id}/members/{admin}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["removed"], json!(1));

    let (directory,): (Vec<Uuid>,) =
        sqlx::query_as("SELECT directory_groups FROM users WHERE id = $1")
            .bind(admin)
            .fetch_one(&state.pool)
            .await
            .expect("read the user");
    assert!(
        !directory.contains(&group_id),
        "the removal cleared directory_groups"
    );

    cleanup_groups(&state.pool, &tag).await;
    common::delete_user(&state.pool, admin).await;
}

#[tokio::test]
async fn removing_from_a_local_group_clears_both_columns() {
    let Some(state) = common::state().await else {
        return;
    };
    let tag = Uuid::new_v4().simple().to_string();
    let admin = common::create_user(&state.pool, "").await;
    let cookie = session_cookie(&state, admin, "admin").await;

    let group_id = Uuid::new_v4();
    let name = format!("gmem-{tag}-local");
    sqlx::query("INSERT INTO scim_groups (id, display_name, source) VALUES ($1, $2, 'local')")
        .bind(group_id)
        .bind(&name)
        .execute(&state.pool)
        .await
        .expect("seed the local group");

    // A local group that also carries an upstream-written membership: exactly
    // the state the two-column clear exists for.
    sqlx::query(
        "UPDATE users SET groups = ARRAY(SELECT DISTINCT unnest(array_append(groups, $2::uuid))), \
         directory_groups = ARRAY(SELECT DISTINCT unnest(array_append(directory_groups, $2::uuid))) \
         WHERE id = $1",
    )
    .bind(admin)
    .bind(group_id)
    .execute(&state.pool)
    .await
    .expect("seed both columns");

    let (status, body) = call(
        &state,
        "DELETE",
        &format!("/admin/groups/{group_id}/members/{admin}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["removed"], json!(1));

    let (local, directory): (Vec<Uuid>, Vec<Uuid>) =
        sqlx::query_as("SELECT groups, directory_groups FROM users WHERE id = $1")
            .bind(admin)
            .fetch_one(&state.pool)
            .await
            .expect("read the user");
    assert!(!local.contains(&group_id), "users.groups cleared");
    assert!(
        !directory.contains(&group_id),
        "directory_groups cleared too"
    );

    cleanup_groups(&state.pool, &tag).await;
    common::delete_user(&state.pool, admin).await;
}

#[tokio::test]
async fn renames_and_deletion_stay_refused_on_upstream_groups() {
    let Some(state) = common::state().await else {
        return;
    };
    let tag = Uuid::new_v4().simple().to_string();
    let admin = common::create_user(&state.pool, "").await;
    let cookie = session_cookie(&state, admin, "admin").await;

    let group_id = Uuid::new_v4();
    sqlx::query("INSERT INTO scim_groups (id, display_name, source) VALUES ($1, $2, 'scim')")
        .bind(group_id)
        .bind(format!("gmem-{tag}-scim"))
        .execute(&state.pool)
        .await
        .expect("seed the group");

    let (status, _) = call(
        &state,
        "PUT",
        &format!("/admin/groups/{group_id}"),
        &cookie,
        Some(json!({ "name": format!("gmem-{tag}-renamed") })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "the source owns the name");

    let (status, _) = call(
        &state,
        "DELETE",
        &format!("/admin/groups/{group_id}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "the source owns existence");

    cleanup_groups(&state.pool, &tag).await;
    common::delete_user(&state.pool, admin).await;
}
