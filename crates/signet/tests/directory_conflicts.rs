//! DB-backed tests for the sync-conflict decisions (docs/directory-sync.md §6.4).
//!
//! The planner side (what collides, and why) is covered without a database in
//! `directory_plan.rs`. What is left here is the part a pure test cannot
//! reach: that a run turns a collision into one conflict *row*, that a
//! decision survives into the next run's write, and that the refusals the API
//! promises are the ones the handlers enforce.
//!
//! `apply_plan` is the seam for runs (the same function production reaches
//! through `run_source`), and the decisions are driven through the real
//! router, so the guards are exercised the way a browser would meet them.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use signet::directory::engine::apply_plan;
use signet::directory::model::load_local_state;
use signet::directory::plan::{plan, PlanOptions, ScopeFilter, UpstreamUser};
use signet::directory::source::SourceRow;
use signet::state::AppState;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

static LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

fn person(_source: &SourceRow, external_id: &str, email: &str, username: &str) -> UpstreamUser {
    UpstreamUser {
        external_id: external_id.into(),
        external_dn: Some(format!("uid={external_id},ou=people,dc=corp")),
        email: email.into(),
        username: Some(username.into()),
        display_name: Some(external_id.into()),
        department: None,
        groups: vec![],
    }
}

/// Runs the real load → plan → apply pipeline. Reconcile is on, so the run
/// may also resolve conflicts it no longer sees.
async fn sync(
    state: &AppState,
    source: &SourceRow,
    upstream: &[UpstreamUser],
) -> signet::directory::plan::SyncPlan {
    let local = load_local_state(&state.pool, source.id, &source.code)
        .await
        .expect("snapshot local state");
    let planned = plan(
        upstream,
        &local,
        PlanOptions {
            allowed_email_domains: Vec::new(),
            sync_groups: false,
            reconcile: true,
            scope: ScopeFilter::default(),
        },
    );
    apply_plan(state, source, Uuid::new_v4(), &planned, None)
        .await
        .expect("apply the plan");
    planned
}

async fn call(
    router: &axum::Router,
    cookie: &str,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, String) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", cookie)
        .header("content-type", "application/json")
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
    let text = response
        .into_body()
        .collect()
        .await
        .expect("read the response body")
        .to_bytes();
    (status, String::from_utf8_lossy(&text).into_owned())
}

fn conflicts_router(state: &AppState) -> axum::Router {
    signet::directory::conflicts::router().with_state(state.clone())
}

/// A local account that is not managed by anything.
///
/// The caller hands the id to [`common::with_users`], so the row is removed
/// even when an assertion fails.
async fn local_account(pool: &PgPool, email: &str, username: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, sub, email, username, display_name, password_hash, status, role) \
         VALUES ($1, $2, $3, $4, 'Holder', '', 'active', 'member')",
    )
    .bind(id)
    .bind(Uuid::new_v4().to_string())
    .bind(email)
    .bind(username)
    .execute(pool)
    .await
    .expect("insert the local account");
    id
}

async fn email_of(pool: &PgPool, user: Uuid) -> String {
    sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(pool)
        .await
        .expect("read the email")
}

async fn username_of(pool: &PgPool, user: Uuid) -> Option<String> {
    sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(pool)
        .await
        .expect("read the username")
}

async fn conflict_row(
    pool: &PgPool,
    source_id: Uuid,
    external_id: &str,
) -> (Uuid, String, Option<String>) {
    sqlx::query_as(
        "SELECT id, status, action FROM directory_conflicts \
         WHERE source_id = $1 AND external_id = $2",
    )
    .bind(source_id)
    .bind(external_id)
    .fetch_one(pool)
    .await
    .expect("read the conflict row")
}

async fn conflict_count(pool: &PgPool, source_id: Uuid, external_id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM directory_conflicts WHERE source_id = $1 AND external_id = $2",
    )
    .bind(source_id)
    .bind(external_id)
    .fetch_one(pool)
    .await
    .expect("count the conflict rows")
}

async fn audit_count(pool: &PgPool, action: &str, external_id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE action = $1 AND resource_id = $2")
        .bind(action)
        .bind(external_id)
        .fetch_one(pool)
        .await
        .expect("count the audit rows")
}

/// A conflict opens once, survives an unchanged second run, and is resolved —
/// as "gone" — by the run that no longer sees it.
#[tokio::test]
async fn a_conflict_opens_once_and_resolves_when_the_collision_ends() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let source = common::create_source(&state.pool).await;
    let holder = local_account(&state.pool, "holder@corp.test", "taken-name").await;
    common::scoped(
        state.clone(),
        source.clone(),
        move |state, source| async move {
            common::with_users(state.clone(), vec![holder], |state, _| async move {
                let entry = person(&source, "e-1", "holder@corp.test", "fresh-name");

                // Shared audit table: assert deltas, not absolute counts.
                let opened_before =
                    audit_count(&state.pool, "directory.conflict.opened", "e-1").await;
                let first = sync(&state, &source, std::slice::from_ref(&entry)).await;
                assert_eq!(first.counts().conflicts, 1, "{first:?}");
                assert_eq!(conflict_count(&state.pool, source.id, "e-1").await, 1);
                assert_eq!(
                    audit_count(&state.pool, "directory.conflict.opened", "e-1").await,
                    opened_before + 1
                );

                // The same collision on the next run is the same problem, not a new one.
                let _second = sync(&state, &source, std::slice::from_ref(&entry)).await;
                assert_eq!(conflict_count(&state.pool, source.id, "e-1").await, 1);
                assert_eq!(
                    audit_count(&state.pool, "directory.conflict.opened", "e-1").await,
                    opened_before + 1,
                    "the second run must not re-open the conflict"
                );

                // The directory fixes the address: the problem is gone.
                let resolved_before =
                    audit_count(&state.pool, "directory.conflict.resolved", "e-1").await;
                let _third = sync(
                    &state,
                    &source,
                    &[person(&source, "e-1", "moved@corp.test", "fresh-name")],
                )
                .await;
                assert_eq!(conflict_count(&state.pool, source.id, "e-1").await, 0);
                assert_eq!(
                    audit_count(&state.pool, "directory.conflict.resolved", "e-1").await,
                    resolved_before + 1
                );
            })
            .await;
        },
    )
    .await;
}

/// Same person: the link decision writes the link (with the DN) and the next
/// run adopts the entry as an ordinary linked one, resolving the conflict.
#[tokio::test]
async fn a_link_decision_is_confirmed_by_the_next_run() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let source = common::create_source(&state.pool).await;
    let holder = local_account(&state.pool, "same@corp.test", "same-name").await;
    common::scoped(
        state.clone(),
        source.clone(),
        move |state, source| async move {
            common::with_users(state.clone(), vec![holder], |state, holder| async move {
                let holder = holder[0];
                let entry = person(&source, "e-1", "same@corp.test", "same-name");
                let _run = sync(&state, &source, std::slice::from_ref(&entry)).await;

                let (_, cookie) = common::admin_cookie(&state).await;
                // Shared audit table: deltas against this run, not absolutes.
                let linked_before = audit_count(&state.pool, "directory.link", "e-1").await;
                let (id, ..) = conflict_row(&state.pool, source.id, "e-1").await;
                let (status, body) = call(
                    &conflicts_router(&state),
                    &cookie,
                    "POST",
                    &format!("/admin/directory/conflicts/{id}/link"),
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");

                let (status, action) = {
                    let (_id, status, action) = conflict_row(&state.pool, source.id, "e-1").await;
                    (status, action)
                };
                assert_eq!(status, "pending");
                assert_eq!(action.as_deref(), Some("link"));

                // The link row is already there, DN included — bind-through needs it.
                let dn: Option<String> = sqlx::query_scalar(
                    "SELECT external_dn FROM directory_entries \
                 WHERE source_id = $1 AND external_id = 'e-1'",
                )
                .bind(source.id)
                .fetch_one(&state.pool)
                .await
                .expect("read the link");
                assert_eq!(dn.as_deref(), Some("uid=e-1,ou=people,dc=corp"));

                // The next run treats the entry as linked and closes the problem.
                let resolved_before =
                    audit_count(&state.pool, "directory.conflict.resolved", "e-1").await;
                let _run = sync(&state, &source, &[entry]).await;
                assert_eq!(conflict_count(&state.pool, source.id, "e-1").await, 0);
                assert_eq!(
                    audit_count(&state.pool, "directory.conflict.resolved", "e-1").await,
                    resolved_before + 1
                );
                // The account took the directory's email, as any linked entry would.
                assert_eq!(email_of(&state.pool, holder).await, "same@corp.test");
                assert_eq!(
                    audit_count(&state.pool, "directory.link", "e-1").await,
                    linked_before + 1,
                    "the decision itself is audited"
                );
            })
            .await;
        },
    )
    .await;
}

/// The takeover guard also applies to a decided link: staff accounts are never
/// handed to a directory, though ignoring the entry remains possible.
#[tokio::test]
async fn linking_is_refused_for_staff_accounts() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let source = common::create_source(&state.pool).await;
    let admin = local_account(&state.pool, "boss@corp.test", "boss-name").await;
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(admin)
        .execute(&state.pool)
        .await
        .expect("make the holder an admin");
    common::scoped(
        state.clone(),
        source.clone(),
        move |state, source| async move {
            common::with_users(state.clone(), vec![admin], |state, _| async move {
                let entry = person(&source, "e-1", "boss@corp.test", "boss-name");
                let _run = sync(&state, &source, &[entry]).await;

                let (_, cookie) = common::admin_cookie(&state).await;
                let (id, status, _) = conflict_row(&state.pool, source.id, "e-1").await;
                assert_eq!(status, "open");
                let (status, body) = call(
                    &conflicts_router(&state),
                    &cookie,
                    "POST",
                    &format!("/admin/directory/conflicts/{id}/link"),
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
                assert!(body.contains("Administrators"), "{body}");
                let (_, status, _) = conflict_row(&state.pool, source.id, "e-1").await;
                assert_eq!(status, "open", "nothing was decided");

                // Ignoring the entry is still fine. Shared audit table: the
                // count is asserted as a delta against the run, not absolute.
                let ignore_before = audit_count(&state.pool, "directory.ignore", "e-1").await;
                let (status, body) = call(
                    &conflicts_router(&state),
                    &cookie,
                    "POST",
                    &format!("/admin/directory/conflicts/{id}/ignore"),
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(conflict_count(&state.pool, source.id, "e-1").await, 0);
                assert_eq!(
                    audit_count(&state.pool, "directory.ignore", "e-1").await,
                    ignore_before + 1
                );
            })
            .await;
        },
    )
    .await;
}

/// Not the same person, username collision: the separate-account decision has
/// the next run create the account with no username, and the link remembers
/// the exception.
#[tokio::test]
async fn a_separate_account_is_created_without_the_directory_username() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let source = common::create_source(&state.pool).await;
    let holder = local_account(&state.pool, "one@corp.test", "shared-name").await;
    common::scoped(
        state.clone(),
        source.clone(),
        move |state, source| async move {
            common::with_users(state.clone(), vec![holder], |state, _| async move {
                let entry = person(&source, "e-1", "two@corp.test", "shared-name");
                let _run = sync(&state, &source, std::slice::from_ref(&entry)).await;

                let (_, cookie) = common::admin_cookie(&state).await;
                let (id, ..) = conflict_row(&state.pool, source.id, "e-1").await;
                let (status, body) = call(
                    &conflicts_router(&state),
                    &cookie,
                    "POST",
                    &format!("/admin/directory/conflicts/{id}/separate"),
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");

                let _run = sync(&state, &source, &[entry]).await;
                assert_eq!(conflict_count(&state.pool, source.id, "e-1").await, 0);

                // The new account exists with the directory email and NO username.
                let created: (Option<String>, bool) = sqlx::query_as(
                    "SELECT u.username, e.skip_username FROM users u \
                 JOIN directory_entries e ON e.user_id = u.id \
                 WHERE e.source_id = $1 AND e.external_id = 'e-1'",
                )
                .bind(source.id)
                .fetch_one(&state.pool)
                .await
                .expect("the separate account was created");
                assert_eq!(created.0, None, "the username stays unset");
                assert!(created.1, "the link carries the exception");

                // A later run updates the account but still writes no username.
                let renamed = person(&source, "e-1", "two@corp.test", "another-name");
                let planned = sync(&state, &source, &[renamed]).await;
                assert_eq!(planned.counts().created, 0, "now linked, so updates only");
                let username: Option<String> = sqlx::query_scalar(
                    "SELECT u.username FROM users u \
                 JOIN directory_entries e ON e.user_id = u.id \
                 WHERE e.source_id = $1 AND e.external_id = 'e-1'",
                )
                .bind(source.id)
                .fetch_one(&state.pool)
                .await
                .expect("read the username");
                assert_eq!(username, None, "the exception survives later runs");
            })
            .await;
        },
    )
    .await;
}

/// A linked account whose directory username was taken: keep-username pins the
/// exception on the link, and the next run updates everything but the name.
#[tokio::test]
async fn keep_username_updates_the_account_but_not_the_name() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let source = common::create_source(&state.pool).await;
    let linked = local_account(&state.pool, "linked@corp.test", "old-name").await;
    let other = local_account(&state.pool, "other@corp.test", "new-name").await;
    common::scoped(
        state.clone(),
        source.clone(),
        move |state, source| async move {
            common::with_users(
                state.clone(),
                vec![linked, other],
                |state, users| async move {
                    let (linked, _other) = (users[0], users[1]);
                    common::link_entry(
                        &state.pool,
                        source.id,
                        "e-1",
                        linked,
                        Some("uid=e-1,ou=people"),
                    )
                    .await;
                    // First sync stores the fingerprint for the current values.
                    let entry = person(&source, "e-1", "linked@corp.test", "old-name");
                    let _run = sync(&state, &source, &[entry]).await;

                    // The directory renames the person onto a name another account holds.
                    let renamed = person(&source, "e-1", "linked@corp.test", "new-name");
                    let planned = sync(&state, &source, std::slice::from_ref(&renamed)).await;
                    assert_eq!(planned.counts().conflicts, 1, "{planned:?}");
                    let (_, status, action) = conflict_row(&state.pool, source.id, "e-1").await;
                    assert_eq!(status, "open");
                    assert_eq!(action, None);

                    let (_, cookie) = common::admin_cookie(&state).await;
                    let (id, ..) = conflict_row(&state.pool, source.id, "e-1").await;
                    let (status, body) = call(
                        &conflicts_router(&state),
                        &cookie,
                        "POST",
                        &format!("/admin/directory/conflicts/{id}/keep-username"),
                        None,
                    )
                    .await;
                    assert_eq!(status, StatusCode::OK, "{body}");

                    let _run = sync(&state, &source, &[renamed]).await;
                    assert_eq!(conflict_count(&state.pool, source.id, "e-1").await, 0);
                    // Everything but the username followed the directory.
                    assert_eq!(
                        username_of(&state.pool, linked).await.as_deref(),
                        Some("old-name")
                    );
                },
            )
            .await;
        },
    )
    .await;
}

/// Ignoring removes the conflict and stops the entry from being synced or
/// reported; unignoring brings it back.
#[tokio::test]
async fn ignoring_removes_the_conflict_and_skips_the_entry() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let source = common::create_source(&state.pool).await;
    let holder = local_account(&state.pool, "gone@corp.test", "ignored-name").await;
    common::scoped(
        state.clone(),
        source.clone(),
        move |state, source| async move {
            common::with_users(state.clone(), vec![holder], |state, _| async move {
                let entry = person(&source, "e-1", "gone@corp.test", "ignored-name");
                let _run = sync(&state, &source, std::slice::from_ref(&entry)).await;

                let (_, cookie) = common::admin_cookie(&state).await;
                let (id, ..) = conflict_row(&state.pool, source.id, "e-1").await;
                let (status, body) = call(
                    &conflicts_router(&state),
                    &cookie,
                    "POST",
                    &format!("/admin/directory/conflicts/{id}/ignore"),
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(conflict_count(&state.pool, source.id, "e-1").await, 0);

                let ignored: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM directory_ignored_entries WHERE source_id = $1",
                )
                .bind(source.id)
                .fetch_one(&state.pool)
                .await
                .expect("count ignored entries");
                assert_eq!(ignored, 1);

                // The next run skips the entry and creates nothing.
                let planned = sync(&state, &source, &[entry]).await;
                assert_eq!(planned.counts().created, 0);
                assert!(planned
                    .changes
                    .iter()
                    .all(|c| c.outcome != signet::directory::plan::Outcome::Conflict));

                // The listing shows it, and unignoring brings the entry back.
                let (status, body) = call(
                    &conflicts_router(&state),
                    &cookie,
                    "GET",
                    "/admin/directory/conflicts/ignored",
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert!(body.contains("gone@corp.test"), "{body}");
                let ignored_id: Uuid = sqlx::query_scalar(
                    "SELECT id FROM directory_ignored_entries WHERE source_id = $1",
                )
                .bind(source.id)
                .fetch_one(&state.pool)
                .await
                .expect("read the ignored row id");
                let (status, body) = call(
                    &conflicts_router(&state),
                    &cookie,
                    "DELETE",
                    &format!("/admin/directory/conflicts/ignored/{ignored_id}"),
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");
                let left: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM directory_ignored_entries WHERE source_id = $1",
                )
                .bind(source.id)
                .fetch_one(&state.pool)
                .await
                .expect("count ignored entries");
                assert_eq!(left, 0);
            })
            .await;
        },
    )
    .await;
}

/// A decision can be withdrawn until the run that confirms it, and undo with
/// nothing pending is refused.
#[tokio::test]
async fn undo_withdraws_a_pending_link() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let source = common::create_source(&state.pool).await;
    let holder = local_account(&state.pool, "undo@corp.test", "undo-name").await;
    common::scoped(
        state.clone(),
        source.clone(),
        move |state, source| async move {
            common::with_users(state.clone(), vec![holder], |state, _| async move {
                let entry = person(&source, "e-1", "undo@corp.test", "undo-name");
                let _run = sync(&state, &source, &[entry]).await;

                let (_, cookie) = common::admin_cookie(&state).await;
                let (id, ..) = conflict_row(&state.pool, source.id, "e-1").await;
                let (status, body) = call(
                    &conflicts_router(&state),
                    &cookie,
                    "POST",
                    &format!("/admin/directory/conflicts/{id}/link"),
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");

                let (status, body) = call(
                    &conflicts_router(&state),
                    &cookie,
                    "POST",
                    &format!("/admin/directory/conflicts/{id}/undo"),
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");

                let links: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM directory_entries \
                 WHERE source_id = $1 AND external_id = 'e-1'",
                )
                .bind(source.id)
                .fetch_one(&state.pool)
                .await
                .expect("count the links");
                assert_eq!(links, 0, "the withdrawn link is gone");
                let (_, status, action) = conflict_row(&state.pool, source.id, "e-1").await;
                assert_eq!(status, "open");
                assert_eq!(action, None);

                // Undo with nothing pending is refused.
                let (status, body) = call(
                    &conflicts_router(&state),
                    &cookie,
                    "POST",
                    &format!("/admin/directory/conflicts/{id}/undo"),
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
            })
            .await;
        },
    )
    .await;
}

/// The username exception opens the username for local edits through the
/// ordinary admin endpoint — that is what it is for. The authority keeps
/// everything else.
#[tokio::test]
async fn the_username_guard_allows_local_edits_under_the_exception() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let source = common::create_source(&state.pool).await;
    let linked = local_account(&state.pool, "exc@corp.test", "exc-name").await;
    common::scoped(
        state.clone(),
        source.clone(),
        move |state, source| async move {
            common::with_users(
                state.clone(),
                vec![linked],
                move |state, users| async move {
                    let linked = users[0];
                    let source_id = source.id;
                    common::link_entry(
                        &state.pool,
                        source_id,
                        "e-1",
                        linked,
                        Some("uid=e-1,ou=people"),
                    )
                    .await;

                    let (_, cookie) = common::admin_cookie(&state).await;
                    // Without the exception, the managed username is refused (§5).
                    let (status, body) = call(
                        &common::admin_router(&state),
                        &cookie,
                        "PUT",
                        &format!("/admin/users/{linked}"),
                        Some(json!({ "username": "locally-chosen" })),
                    )
                    .await;
                    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

                    sqlx::query(
                        "UPDATE directory_entries SET skip_username = TRUE \
                 WHERE source_id = $1 AND external_id = 'e-1'",
                    )
                    .bind(source.id)
                    .execute(&state.pool)
                    .await
                    .expect("set the exception");

                    // The same write now goes through, and only the username moved.
                    let (status, body) = call(
                        &common::admin_router(&state),
                        &cookie,
                        "PUT",
                        &format!("/admin/users/{linked}"),
                        Some(json!({ "username": "locally-chosen" })),
                    )
                    .await;
                    assert_eq!(status, StatusCode::OK, "{body}");
                    assert_eq!(
                        username_of(&state.pool, linked).await.as_deref(),
                        Some("locally-chosen")
                    );

                    // The authority still owns the other managed fields.
                    let authority = signet::authority::managing_authority(&state.pool, linked)
                        .await
                        .expect("resolve the authority")
                        .expect("the link is an authority");
                    assert!(authority.write_error("email").is_some());
                    assert!(authority.write_error("display_name").is_some());
                },
            )
            .await;
        },
    )
    .await;
}
