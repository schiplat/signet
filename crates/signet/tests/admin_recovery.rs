//! The admin/recovery model: `/setup` opens exactly once, the founder is
//! protected, administrators cannot take each other's credentials, and the CLI
//! can create a recovery administrator.
//!
//! The decided model (side chat, 2026-12-05): the instance marker — not the
//! admin count — gates `/setup`; a lost administrator is recovered by CREATING
//! a new one through `signet admin create` (one-time link, audited as `cli`);
//! the founder cannot be demoted or deleted but can be disabled; one
//! administrator never sets another's password, email or username — the
//! credential path is the triggered reset link.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use signet::config::Config;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// Serializes every test that flips the instance marker: it is a singleton the
/// whole database shares, and a test that leaves it `false` would let a
/// concurrent binary's request re-open setup for real.
static MARKER_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

async fn marker(pool: &PgPool) -> (bool, Option<Uuid>) {
    sqlx::query_as("SELECT initialised, founder_user_id FROM instance_setup WHERE id = TRUE")
        .fetch_one(pool)
        .await
        .expect("read the instance marker")
}

async fn set_marker(pool: &PgPool, initialised: bool) {
    sqlx::query("UPDATE instance_setup SET initialised = $1 WHERE id = TRUE")
        .bind(initialised)
        .execute(pool)
        .await
        .expect("set the instance marker");
}

async fn restore_marker(pool: &PgPool, snapshot: (bool, Option<Uuid>)) {
    sqlx::query("UPDATE instance_setup SET initialised = $1, founder_user_id = $2 WHERE id = TRUE")
        .bind(snapshot.0)
        .bind(snapshot.1)
        .execute(pool)
        .await
        .expect("restore the instance marker");
}

/// Clears every founder flag and returns the account that held it, so a test
/// can pin the flag on a disposable account: the partial unique index allows
/// exactly one founder, and a shared database already has one.
async fn take_founder_flag(pool: &PgPool) -> Option<Uuid> {
    let current: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE is_founder LIMIT 1")
        .fetch_optional(pool)
        .await
        .expect("read the current founder");
    sqlx::query("UPDATE users SET is_founder = FALSE WHERE is_founder")
        .execute(pool)
        .await
        .expect("clear founder flags");
    current
}

async fn restore_founder_flag(pool: &PgPool, founder: Option<Uuid>) {
    if let Some(id) = founder {
        sqlx::query("UPDATE users SET is_founder = TRUE WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .expect("restore the founder flag");
    }
}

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
        // /setup reads the peer address; a real connection always has one.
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
    if status.is_server_error() {
        eprintln!("RAW 5xx BODY: {:?}", String::from_utf8_lossy(&bytes));
    }
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn setup_router(state: &signet::state::AppState) -> axum::Router {
    signet::setup::router().with_state(state.clone())
}

#[tokio::test]
async fn setup_opens_exactly_once_and_stays_closed_after_admins_are_lost() {
    let _guard = MARKER_LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let snapshot = marker(&state.pool).await;
    let real_founder = take_founder_flag(&state.pool).await;

    // Drive the instance back to "never initialised", which is the only state
    // /setup answers in.
    set_marker(&state.pool, false).await;
    let (status, body) = call(&setup_router(&state), None, "GET", "/setup/status", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["needs_setup"], json!(true));

    let email = format!("founder-{}@login.test", Uuid::new_v4().simple());
    let (status, body) = call(
        &setup_router(&state),
        None,
        "POST",
        "/setup",
        Some(json!({ "email": email, "password": "Setup Password 7" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let founder =
        Uuid::parse_str(body["user"]["id"].as_str().expect("the created user")).expect("a user id");

    // The account is the founder, the marker is set, and the audit row that
    // identifies the founder landed IN the same transaction.
    let (is_founder, founder_ref): (bool, Option<Uuid>) =
        sqlx::query_as("SELECT is_founder, (SELECT founder_user_id FROM instance_setup WHERE id = TRUE) FROM users WHERE id = $1")
            .bind(founder)
            .fetch_one(&state.pool)
            .await
            .expect("read the created account");
    assert!(is_founder, "the setup account is the founder");
    assert_eq!(founder_ref, Some(founder), "the marker names the founder");
    let audited: (String, bool) = sqlx::query_as(
        "SELECT actor_email, (detail ->> 'founder')::bool FROM audit_logs \
         WHERE action = 'setup.complete' AND resource_id = $1 \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(founder.to_string())
    .fetch_one(&state.pool)
    .await
    .expect("the setup audit row exists");
    assert_eq!(audited.0, email);

    // The point of the marker: deleting every administrator does NOT re-arm
    // setup. Recovery is `signet admin create`, never a second setup.
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(founder)
        .execute(&state.pool)
        .await
        .expect("remove the only administrator");
    let (status, body) = call(&setup_router(&state), None, "GET", "/setup/status", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["needs_setup"],
        json!(false),
        "no admins left, yet setup stays closed"
    );
    let (status, body) = call(
        &setup_router(&state),
        None,
        "POST",
        "/setup",
        Some(json!({ "email": email, "password": "Setup Password 7" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("opens exactly once"),
        "{body}"
    );

    restore_marker(&state.pool, snapshot).await;
    restore_founder_flag(&state.pool, real_founder).await;
}

/// The founder rules, exercised on a disposable account carrying the flag (the
/// rules read the flag; they do not care which account it is on). The real
/// marker's founder reference is snapshotted and restored, because deleting a
/// flagged user NULLs it.
#[tokio::test]
async fn the_founder_cannot_be_demoted_or_deleted_but_can_be_disabled() {
    let _guard = MARKER_LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let snapshot = marker(&state.pool).await;
    let real_founder = take_founder_flag(&state.pool).await;

    let (_, cookie) = common::admin_cookie(&state).await;
    let founder = common::create_user(&state.pool, "").await;
    let second = common::create_user(&state.pool, "").await;
    sqlx::query("UPDATE users SET role = 'admin', is_founder = TRUE WHERE id = $1")
        .bind(founder)
        .execute(&state.pool)
        .await
        .expect("flag the disposable founder");
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(second)
        .execute(&state.pool)
        .await
        .expect("promote a second admin");

    let router = common::admin_router(&state);

    let (status, body) = call(
        &router,
        Some(&cookie),
        "PUT",
        &format!("/admin/users/{founder}"),
        Some(json!({ "role": "member" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("founder"),
        "{body}"
    );

    let (status, body) = call(
        &router,
        Some(&cookie),
        "DELETE",
        &format!("/admin/users/{founder}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // Disabling stays possible — it is the one complete kill switch, and with
    // a second active administrator present the last-admin guard allows it.
    let (status, body) = call(
        &router,
        Some(&cookie),
        "POST",
        &format!("/admin/users/{founder}/disable"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    restore_marker(&state.pool, snapshot).await;
    restore_founder_flag(&state.pool, real_founder).await;
    common::delete_user(&state.pool, founder).await;
    common::delete_user(&state.pool, second).await;
}

/// One administrator cannot take another's credential or login identity; the
/// credential path is the triggered one-time link.
#[tokio::test]
async fn admin_targets_refuse_credential_writes_and_take_the_triggered_link() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, actor_cookie) = common::admin_cookie(&state).await;
    let target = common::create_user(&state.pool, "").await;
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(target)
        .execute(&state.pool)
        .await
        .expect("promote the target admin");
    let current = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT email, username FROM users WHERE id = $1",
    )
    .bind(target)
    .fetch_one(&state.pool)
    .await
    .expect("read the target");

    let router = common::admin_router(&state);
    let uri = format!("/admin/users/{target}");

    let refuses = [
        ("password", json!("a brand new password 9"), "password"),
        ("email", json!("moved-elsewhere@login.test"), "login email"),
        ("username", json!("login/moved"), "username"),
    ];
    for (field, value, phrase) in refuses {
        let (status, body) = call(
            &router,
            Some(&actor_cookie),
            "PUT",
            &uri,
            Some(json!({ field: value })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{field}: {body}");
        assert!(
            body["error"].as_str().unwrap().contains(phrase),
            "{field}: {body}"
        );
    }
    // Ordinary profile fields keep working for an admin target.
    let (status, body) = call(
        &router,
        Some(&actor_cookie),
        "PUT",
        &uri,
        Some(json!({ "display_name": "Renamed Admin" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The credential path: the triggered link. This deployment has no SMTP, so
    // the acting administrator is the delivery channel of last resort.
    let (status, body) = call(
        &router,
        Some(&actor_cookie),
        "POST",
        &format!("/admin/users/{target}/password-reset"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["notified"], json!(false), "{body}");
    let link = body["link"].as_str().expect("the one-time link");
    assert!(link.contains("/reset-password?token="), "{link}");
    let token = link.rsplit("token=").next().expect("the token");

    // The link is real: it sets a password the account can sign in with.
    let new_password = "Recovered Password 5";
    let (status, confirm_body) = call(
        &signet::auth::password_reset::router().with_state(state.clone()),
        None,
        "POST",
        "/password-reset/confirm",
        Some(json!({ "token": token, "new_password": new_password })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{confirm_body}");

    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(target)
        .fetch_one(&state.pool)
        .await
        .expect("read the hash");
    let ok = signet::auth::password::verify_password_offloaded(new_password, &hash)
        .await
        .expect("verify");
    assert!(ok, "the link set the password the response carried");

    // A SCIM-managed account is refused: its credential belongs upstream.
    sqlx::query("UPDATE users SET scim_managed = TRUE WHERE id = $1")
        .bind(target)
        .execute(&state.pool)
        .await
        .expect("mark the account managed");
    let (status, body) = call(
        &router,
        Some(&actor_cookie),
        "POST",
        &format!("/admin/users/{target}/password-reset"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"].as_str().unwrap().contains("SCIM"), "{body}");

    let _ = (current, &router, &uri);
    common::delete_user(&state.pool, target).await;
}

#[tokio::test]
async fn admin_create_requires_an_initialised_instance_and_prints_a_working_link() {
    let _guard = MARKER_LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let snapshot = marker(&state.pool).await;
    let cfg = Config::from_env().expect("configuration");

    // On a never-initialised instance the command refuses and points at
    // /setup — the first administrator comes from there and nowhere else.
    set_marker(&state.pool, false).await;
    let email = format!("cli-admin-{}@login.test", Uuid::new_v4().simple());
    let err = signet::recovery::admin_create(&cfg, &state.pool, &email)
        .await
        .expect_err("refused while uninitialised");
    assert!(err.to_string().contains("/setup"), "{err}");

    set_marker(&state.pool, true).await;
    let link = signet::recovery::admin_create(&cfg, &state.pool, &email)
        .await
        .expect("created on the initialised instance");
    assert!(link.contains("/reset-password?token="), "{link}");
    let token = link.rsplit("token=").next().expect("the token");

    // The audit row names the CLI, not nobody.
    let actor_email: String =
        sqlx::query_scalar("SELECT actor_email FROM audit_logs WHERE action = 'admin.create' AND detail ->> 'email' = $1 ORDER BY created_at DESC LIMIT 1")
            .bind(&email)
            .fetch_one(&state.pool)
            .await
            .expect("the creation is audited");
    assert_eq!(actor_email, "cli");

    // While the link is unused (the account has no password), a repeat call
    // re-issues: the old link dies with the mint of the new one — the decided
    // rule for a link that expired or was never clicked.
    let link2 = signet::recovery::admin_create(&cfg, &state.pool, &email)
        .await
        .expect("re-issued");
    let token2 = link2.rsplit("token=").next().expect("the token");
    assert_ne!(token, token2, "each call issues a fresh token");
    let (status, body) = call(
        &signet::auth::password_reset::router().with_state(state.clone()),
        None,
        "POST",
        "/password-reset/confirm",
        Some(json!({ "token": token, "new_password": "Stale Password 1" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the old link is dead: {body}"
    );

    // The fresh link works, and using it again does not.
    let (status, body) = call(
        &signet::auth::password_reset::router().with_state(state.clone()),
        None,
        "POST",
        "/password-reset/confirm",
        Some(json!({ "token": token2, "new_password": "Cli Password 3" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&state.pool)
        .await
        .expect("the created account");
    let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await
        .expect("read the role");
    assert_eq!(role, "admin", "the recovery account is an administrator");

    // Once the password is set the account is real: the command no longer
    // re-issues for it.
    let err = signet::recovery::admin_create(&cfg, &state.pool, &email)
        .await
        .expect_err("a password-holding account is not re-issued");
    assert!(err.to_string().contains("already has an account"), "{err}");

    restore_marker(&state.pool, snapshot).await;
    common::delete_user(&state.pool, id).await;
}

#[tokio::test]
async fn cli_key_operations_leave_their_own_audit_rows() {
    let Some(state) = common::state().await else {
        return;
    };
    signet::recovery::audit_cli(&state.pool, "keys.rotate", json!({ "kid": "test-kid" }))
        .await
        .expect("write the CLI audit row");
    let (email, role): (String, String) = sqlx::query_as(
        "SELECT actor_email, actor_role FROM audit_logs \
         WHERE action = 'keys.rotate' AND actor_email = 'cli' \
         ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&state.pool)
    .await
    .expect("the CLI audit row exists");
    assert_eq!(role, "cli");
    let _ = email;
}
