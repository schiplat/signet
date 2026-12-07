//! The alert dispatcher's behaviour: switches, audiences, the settings notice
//! that ignores the switches, and the bulk digest.
//!
//! These tests read the outbox rather than a relay, because delivery is not the
//! thing under test — what gets enqueued for whom is.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use signet::state::AppState;
use sqlx::PgPool;
use tower::ServiceExt;

struct Lock(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);

static ALERTS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Serialise: the switches live in `app_settings` rows that are singletons in a
/// shared database.
async fn lock() -> Lock {
    Lock(ALERTS_LOCK.lock().await)
}

async fn clear(pool: &PgPool) {
    sqlx::query("DELETE FROM app_settings WHERE key = 'alerts.enabled' OR key LIKE 'alerts.%'")
        .execute(pool)
        .await
        .expect("clear alert switches");
}

/// Emails enqueued for one address since a marker, newest first.
async fn outbox_for(pool: &PgPool, to: &str) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT email_subject, email_to FROM outbox \
         WHERE kind = 'email' AND email_to = $1 ORDER BY created_at DESC",
    )
    .bind(to)
    .fetch_all(pool)
    .await
    .expect("read the outbox")
}

async fn drain_outbox(pool: &PgPool) {
    sqlx::query("DELETE FROM outbox")
        .execute(pool)
        .await
        .expect("clear the outbox");
}

async fn admin_call(
    state: &AppState,
    cookie: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let body = match body {
        Some(v) => Body::from(v.to_string()),
        None => Body::empty(),
    };
    let response = signet::settings::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("cookie", cookie)
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(body)
                .expect("build request"),
        )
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

#[tokio::test]
async fn the_instance_view_is_the_administrator_catalogue() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (status, body) = admin_call(&state, &cookie, "GET", "/admin/settings/alerts", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], json!(true), "master on by default");
    let rows = body["alerts"].as_array().expect("alerts array");
    assert!(
        rows.len() >= 20,
        "the administrator catalogue should carry the control-plane set, got {}",
        rows.len()
    );
    for row in rows {
        for field in [
            "key",
            "action",
            "audience",
            "label",
            "description",
            "default",
            "prominent",
            "enabled",
        ] {
            assert!(row.get(field).is_some(), "row missing {field}: {row}");
        }
        // The instance view must never carry a per-account alert: those live in
        // /me/alerts, one row per user.
        assert_eq!(
            row["audience"],
            json!("admins"),
            "instance view leaked an account alert: {row}"
        );
    }

    // The admin recipients list is exposed (empty on a single-admin instance,
    // or the peers' addresses).
    assert!(body["admin_recipients"].is_array());
}

/// The account view is per-user: anyone signed in reaches it, it carries only
/// account alerts, and a member cannot write an administrator switch through it.
#[tokio::test]
async fn the_account_view_is_per_user_and_account_only() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear(&state.pool).await;
    let hash = signet::auth::password::hash_password_offloaded("i.psum dolor sit amet")
        .await
        .expect("hash");
    let id = common::create_user(&state.pool, &hash).await;
    let cookie = common::member_cookie(&state, id).await;

    let (status, body) = admin_call(&state, &cookie, "GET", "/me/alerts", None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a plain member reaches their own view: {body}"
    );
    let rows = body["alerts"].as_array().expect("alerts array");
    assert!(!rows.is_empty());
    for row in rows {
        assert_eq!(row["audience"], json!("account"), "{row}");
        assert!(row.get("prominent").is_some(), "{row}");
    }
    // The prominent split exists: some visible by default, some folded away.
    assert!(rows.iter().any(|r| r["prominent"] == json!(true)));
    assert!(rows.iter().any(|r| r["prominent"] == json!(false)));

    // A member cannot write an administrator alert through their own endpoint.
    let (status, _) = admin_call(
        &state,
        &cookie,
        "PATCH",
        "/me/alerts",
        Some(json!({ "alerts": [{ "key": "admin_create", "enabled": false }] })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a member must not switch off the administrator alerts"
    );

    common::delete_user(&state.pool, id).await;
    clear(&state.pool).await;
}

#[tokio::test]
async fn unknown_alert_keys_are_refused() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (status, _) = admin_call(
        &state,
        &cookie,
        "PATCH",
        "/admin/settings/alerts",
        Some(json!({ "alerts": [{ "key": "not_a_real_alert", "enabled": true }] })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a typo must not create a dead row"
    );

    // ...and nothing was written.
    let stored: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM app_settings WHERE key = 'alerts.not_a_real_alert'",
    )
    .fetch_one(&state.pool)
    .await
    .expect("count");
    assert_eq!(stored, 0);
}

#[tokio::test]
async fn a_switch_round_trips_and_persists() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (status, body) = admin_call(
        &state,
        &cookie,
        "PATCH",
        "/admin/settings/alerts",
        Some(json!({
            "alerts": [{ "key": "settings_smtp", "enabled": false }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = body["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == "settings_smtp")
        .expect("settings_smtp");
    assert_eq!(row["enabled"], json!(false));
    assert_eq!(row["default"], json!(true), "the default is still reported");

    // A second GET reads the stored value, not the default.
    let (_, body) = admin_call(&state, &cookie, "GET", "/admin/settings/alerts", None).await;
    let row = body["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == "settings_smtp")
        .unwrap();
    assert_eq!(row["enabled"], json!(false));

    clear(&state.pool).await;
}

/// The message that reports the switches being turned off must not itself be
/// silenced by them.
#[tokio::test]
async fn the_alert_settings_notice_ignores_the_master_switch() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear(&state.pool).await;
    drain_outbox(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    // Turn everything off.
    let (status, body) = admin_call(
        &state,
        &cookie,
        "PATCH",
        "/admin/settings/alerts",
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], json!(false));

    // The notice still went out — to the actor, because this instance has no
    // other active administrator to tell.
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT email_subject, email_to FROM outbox WHERE kind = 'email'")
            .fetch_all(&state.pool)
            .await
            .expect("read outbox");
    assert!(
        rows.iter()
            .any(|(subject, _)| subject.contains("security-alert settings changed")),
        "the notice about the switches must not be silenced by them: {rows:?}"
    );

    clear(&state.pool).await;
    drain_outbox(&state.pool).await;
}

/// No stored row means the catalogue default: an instance that upgraded must
/// not lose every alert to a table that predates the catalogue.
#[tokio::test]
async fn a_missing_row_reads_the_catalogue_default() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (_, body) = admin_call(&state, &cookie, "GET", "/admin/settings/alerts", None).await;
    let rows = body["alerts"].as_array().unwrap();
    for row in rows {
        assert_eq!(
            row["enabled"], row["default"],
            "with no stored row, enabled must equal the catalogue default: {row}"
        );
    }
}

/// A bulk disable enqueues one digest per administrator, not one per account.
#[tokio::test]
async fn a_bulk_disable_sends_one_digest() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear(&state.pool).await;
    drain_outbox(&state.pool).await;

    let (admin, cookie) = common::admin_cookie(&state).await;
    let hash = signet::auth::password::hash_password_offloaded("i.psum dolor sit amet")
        .await
        .expect("hash");
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(common::create_user(&state.pool, &hash).await);
    }

    let response = signet::admin::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/batch-disable")
                .header("cookie", &cookie)
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::from(json!({ "ids": ids }).to_string()))
                .expect("build request"),
        )
        .await
        .expect("router answers");
    assert_eq!(response.status(), StatusCode::OK);

    let digests: Vec<(String, String)> = sqlx::query_as(
        "SELECT email_subject, email_to FROM outbox \
         WHERE kind = 'email' AND email_subject LIKE '%suspended in bulk%'",
    )
    .fetch_all(&state.pool)
    .await
    .expect("read outbox");

    // Exactly one digest per recipient — three accounts, one message.
    let batch = digests.first().expect("a bulk digest was enqueued");
    let body = sqlx::query_scalar::<_, String>(
        "SELECT email_subject FROM outbox WHERE kind = 'email' \
         AND email_subject LIKE '%suspended in bulk%' AND email_to = $1",
    )
    .bind(&batch.1)
    .fetch_all(&state.pool)
    .await
    .expect("count per recipient");
    assert_eq!(
        body.len(),
        1,
        "one digest per administrator, not one per account"
    );

    for id in ids {
        common::delete_user(&state.pool, id).await;
    }
    let _ = admin;
    clear(&state.pool).await;
    drain_outbox(&state.pool).await;
}

/// A subscription switch off means no message for that event.
#[tokio::test]
async fn a_switched_off_alert_sends_nothing() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear(&state.pool).await;
    drain_outbox(&state.pool).await;
    let (id, email) = {
        let hash = signet::auth::password::hash_password_offloaded("i.psum dolor sit amet")
            .await
            .expect("hash");
        let id = common::create_user(&state.pool, &hash).await;
        (
            id,
            sqlx::query_scalar::<_, String>("SELECT email FROM users WHERE id = $1")
                .bind(id)
                .fetch_one(&state.pool)
                .await
                .expect("read email"),
        )
    };

    // Account alerts are the owner's own preferences: set them through the
    // account endpoint with the member's own session. Both keys are optional
    // alerts - the mandatory set cannot be written at all (covered in
    // mandatory_alerts_ignore_the_stored_preference).
    let member = common::member_cookie(&state, id).await;
    let (status, body) = admin_call(
        &state,
        &member,
        "PATCH",
        "/me/alerts",
        Some(json!({
            "alerts": [
                { "key": "api_token_create", "enabled": false },
                { "key": "mfa_recovery_use", "enabled": true },
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The disabled switch: nothing enqueued.
    signet::notify::dispatch(
        &state,
        "api_token_create",
        Some(id),
        Some(id),
        signet::notify::events::api_token_created(&email, "probe-token", "2027-01-01T00:00:00Z"),
    )
    .await;
    assert!(
        outbox_for(&state.pool, &email).await.is_empty(),
        "a switched-off alert must not enqueue"
    );

    // The enabled switch: one message, and it names the event.
    signet::notify::dispatch(
        &state,
        "mfa_recovery_use",
        Some(id),
        Some(id),
        signet::notify::events::recovery_used(&email, Some("192.168.1.24")),
    )
    .await;
    let rows = outbox_for(&state.pool, &email).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].0.contains("recovery code"), "{}", rows[0].0);

    common::delete_user(&state.pool, id).await;
    clear(&state.pool).await;
    drain_outbox(&state.pool).await;
}

/// The master switch silences the per-alert switches.
#[tokio::test]
async fn the_master_switch_silences_every_alert() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear(&state.pool).await;
    drain_outbox(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    admin_call(
        &state,
        &cookie,
        "PATCH",
        "/admin/settings/alerts",
        Some(json!({ "enabled": false })),
    )
    .await;
    drain_outbox(&state.pool).await;

    let hash = signet::auth::password::hash_password_offloaded("i.psum dolor sit amet")
        .await
        .expect("hash");
    let id = common::create_user(&state.pool, &hash).await;
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await
        .expect("read email");

    signet::notify::dispatch(
        &state,
        "password_change",
        Some(id),
        Some(id),
        signet::notify::composer::Email::new(
            "Your Signet password was changed",
            signet::notify::catalog::Audience::Account,
        )
        .lead("test"),
    )
    .await;
    assert!(
        outbox_for(&state.pool, &email).await.is_empty(),
        "master off must silence an individually-enabled alert"
    );

    common::delete_user(&state.pool, id).await;
    clear(&state.pool).await;
    drain_outbox(&state.pool).await;
}

/// Takeover-signal alerts cannot be switched off: the API refuses it, and the
/// dispatcher ignores a stale `false` row.
#[tokio::test]
async fn mandatory_alerts_ignore_the_stored_preference() {
    let _guard = lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear(&state.pool).await;
    drain_outbox(&state.pool).await;

    let hash = signet::auth::password::hash_password_offloaded("i.psum dolor sit amet")
        .await
        .expect("hash");
    let id = common::create_user(&state.pool, &hash).await;
    let member = common::member_cookie(&state, id).await;
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await
        .expect("read email");

    // The account view reports the mandatory flag.
    let (status, body) = admin_call(&state, &member, "GET", "/me/alerts", None).await;
    assert_eq!(status, StatusCode::OK);
    let mfa = body["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == "mfa_disable")
        .expect("mfa_disable in the account view");
    assert_eq!(mfa["mandatory"], json!(true));

    // Disabling it is refused, with the reason.
    let (status, _) = admin_call(
        &state,
        &member,
        "PATCH",
        "/me/alerts",
        Some(json!({ "alerts": [{ "key": "mfa_disable", "enabled": false }] })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Enabling it is fine (it is the default anyway).
    let (status, _) = admin_call(
        &state,
        &member,
        "PATCH",
        "/me/alerts",
        Some(json!({ "alerts": [{ "key": "mfa_disable", "enabled": true }] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Even a stale false row in the table does not silence the dispatch:
    // the takeover signal reaches the owner whatever the table says.
    sqlx::query(
        "INSERT INTO user_alert_preferences (user_id, alert_key, enabled, updated_at) \
         VALUES ($1, 'mfa_disable', FALSE, NOW()) \
         ON CONFLICT (user_id, alert_key) DO UPDATE SET enabled = FALSE",
    )
    .bind(id)
    .execute(&state.pool)
    .await
    .expect("plant a stale false");
    signet::notify::dispatch(
        &state,
        "mfa_disable",
        Some(id),
        Some(id),
        signet::notify::events::mfa_disabled(&email, "TOTP authenticator"),
    )
    .await;
    assert!(
        !outbox_for(&state.pool, &email).await.is_empty(),
        "a mandatory alert must deliver even against a stored false"
    );

    common::delete_user(&state.pool, id).await;
    clear(&state.pool).await;
    drain_outbox(&state.pool).await;
}
