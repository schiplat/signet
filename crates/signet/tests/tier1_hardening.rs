//! Tier-1 operations hardening: credential lifecycle and the manager boundary.
//!
//! What is pinned here, per the first-tier work packages:
//! * **Unified teardown** — the account-wide funnel retires refresh tokens and
//!   admin API tokens along with sessions; a password write deletes any
//!   half-finished MFA ceremony; "sign out other devices" retires tokens too;
//!   a user DELETE notifies its relying parties (targets collected before the
//!   consents cascade away).
//! * **PAT lifecycle** — a password change kills the owner's tokens, tokens
//!   default to 90 days, and a token cannot mint tokens.
//! * **Manager boundary** — rotating a client secret, flipping its enabled
//!   state, or changing its redirect/grant/logout configuration is an
//!   administrator action; group membership edits obey the role boundary; the
//!   `groups` arrays refuse upstream-owned group names.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::extract::Form;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use signet::state::AppState;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use uuid::Uuid;

async fn call(
    router: &axum::Router,
    cookie: Option<&str>,
    bearer: Option<&str>,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    if let Some(bearer) = bearer {
        builder = builder.header("authorization", format!("Bearer {bearer}"));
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

/// Creates a PAT for `user` the way the API does and returns the plaintext.
async fn mint_pat(pool: &PgPool, user: Uuid, name: &str) -> String {
    let plaintext = format!("sgn_pat_{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO admin_api_tokens (id, user_id, name, token_hash) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(user)
    .bind(name)
    .bind(signet::crypto::util::sha256_hex(&plaintext))
    .execute(pool)
    .await
    .expect("mint the PAT");
    plaintext
}

/// A live refresh token for `(user, client)`. The FK demands a real client,
/// so one is created per call and left for the sweep.
async fn mint_refresh(pool: &PgPool, user: Uuid) {
    let client_id = format!("lc-{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO client_apps (id, client_id, client_secret_hash, redirect_uris, ip_allowlist_enabled) \
         VALUES ($1, $2, 'test', ARRAY['http://localhost/cb'], FALSE)",
    )
    .bind(Uuid::new_v4())
    .bind(&client_id)
    .execute(pool)
    .await
    .expect("insert the token client");
    sqlx::query(
        "INSERT INTO refresh_tokens (id, token_hash, client_id, user_id, scope, expires_at) \
         VALUES ($1, $2, $3, $4, 'openid', NOW() + INTERVAL '30 days')",
    )
    .bind(Uuid::new_v4())
    .bind(format!("hash-{}", Uuid::new_v4().simple()))
    .bind(&client_id)
    .bind(user)
    .execute(pool)
    .await
    .expect("mint the refresh token");
}

async fn pat_alive(pool: &PgPool, user: Uuid) -> bool {
    let (alive,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM admin_api_tokens WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .expect("count live PATs");
    alive > 0
}

async fn refresh_alive(pool: &PgPool, user: Uuid) -> bool {
    let (alive,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .expect("count live refresh tokens");
    alive > 0
}

// ── Unified teardown ────────────────────────────────────────────────────────

#[tokio::test]
async fn an_admin_password_write_kills_challenges_tokens_and_sessions() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let member = common::create_user(&state.pool, "").await;
    let (member_cookie, member_pat) = {
        let token = signet::auth::session::create_session(&state.pool, member, 1, None, None)
            .await
            .expect("member session");
        let pat = mint_pat(&state.pool, member, "member automation").await;
        (
            format!("{}={token}", signet::auth::session::SESSION_COOKIE),
            pat,
        )
    };
    // A half-finished TOTP enrollment, as an attacker who had the old
    // credential would leave behind.
    sqlx::query(
        "INSERT INTO mfa_challenges (id, user_id, purpose, token_hash, expires_at) \
         VALUES ($1, $2, 'enroll', $3, NOW() + INTERVAL '10 minutes')",
    )
    .bind(Uuid::new_v4())
    .bind(member)
    .bind(signet::crypto::util::sha256_hex(&format!(
        "pending-{}",
        Uuid::new_v4().simple()
    )))
    .execute(&state.pool)
    .await
    .expect("plant the challenge");
    mint_refresh(&state.pool, member).await;

    let (status, body) = call(
        &common::admin_router(&state),
        Some(&cookie),
        None,
        "PUT",
        &format!("/admin/users/{member}"),
        Some(json!({ "password": "Admin Set 12" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let challenges: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mfa_challenges WHERE user_id = $1")
            .bind(member)
            .fetch_one(&state.pool)
            .await
            .expect("count challenges");
    assert_eq!(challenges, 0, "the ceremony dies with the old credential");
    assert!(!pat_alive(&state.pool, member).await, "the PAT is revoked");
    assert!(
        !refresh_alive(&state.pool, member).await,
        "delegated refresh tokens are revoked"
    );

    // The member's own session is gone too, and with it the old PAT no longer
    // answers the admin API.
    let (status, _) = call(
        &common::admin_router(&state),
        Some(&member_cookie),
        Some(&member_pat),
        "GET",
        "/admin/users",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "everything is dead");

    common::delete_user(&state.pool, member).await;
}

#[tokio::test]
async fn sign_out_other_devices_retires_the_standing_credentials() {
    let Some(state) = common::state().await else {
        return;
    };
    let member = common::create_user(&state.pool, "").await;
    let (kept, kicked) = {
        let a = signet::auth::session::create_session(&state.pool, member, 1, None, None)
            .await
            .expect("session A");
        let b = signet::auth::session::create_session(&state.pool, member, 1, None, None)
            .await
            .expect("session B");
        (format!("{}={a}", signet::auth::session::SESSION_COOKIE), b)
    };
    mint_pat(&state.pool, member, "roaming").await;
    mint_refresh(&state.pool, member).await;

    let (status, body) = call(
        &signet::auth::router().with_state(state.clone()),
        Some(&kept),
        None,
        "POST",
        "/me/sessions",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
        .bind(member)
        .fetch_one(&state.pool)
        .await
        .expect("count sessions");
    assert_eq!(sessions, 1, "only the kept session survives");
    assert!(
        !refresh_alive(&state.pool, member).await,
        "delegated tokens are retired with the kicked devices"
    );
    assert!(
        !pat_alive(&state.pool, member).await,
        "PATs are retired too"
    );

    common::delete_user(&state.pool, member).await;
    let _ = kicked;
}

type LogoutTokens = Arc<Mutex<Vec<String>>>;

/// Deleting a user notifies the relying parties that hold a grant: the
/// targets are collected before the consents cascade away, and the logout
/// token names the subject the RP keyed its session on.
#[tokio::test]
async fn deleting_a_user_notifies_its_relying_party() {
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the RP stub");
    let stub_addr = listener.local_addr().expect("stub address");
    let received: LogoutTokens = Arc::new(Mutex::new(Vec::new()));
    let stub_calls = Arc::clone(&received);
    let stub = Router::new().route(
        "/backchannel",
        axum::routing::post(move |Form(form): Form<HashMap<String, String>>| {
            let calls = Arc::clone(&stub_calls);
            async move {
                if let Some(token) = form.get("logout_token") {
                    calls.lock().expect("the stub lock").push(token.clone());
                }
                StatusCode::OK
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, stub).await.expect("stub serves");
    });

    let client_id = format!("bc-del-{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO client_apps \
             (id, client_id, client_secret_hash, redirect_uris, \
              backchannel_logout_uri, ip_allowlist_enabled) \
         VALUES ($1, $2, 'test', ARRAY['http://localhost/cb'], $3, FALSE)",
    )
    .bind(Uuid::new_v4())
    .bind(&client_id)
    .bind(format!("http://{stub_addr}/backchannel"))
    .execute(&state.pool)
    .await
    .expect("insert the RP client");

    let (_, cookie) = common::admin_cookie(&state).await;
    let doomed = common::create_user(&state.pool, "").await;
    sqlx::query(
        "INSERT INTO oauth_consents (id, user_id, client_id, scopes) VALUES ($1, $2, $3, 'openid')",
    )
    .bind(Uuid::new_v4())
    .bind(doomed)
    .bind(&client_id)
    .execute(&state.pool)
    .await
    .expect("grant the client");
    let (subject,): (String,) = sqlx::query_as("SELECT sub FROM users WHERE id = $1")
        .bind(doomed)
        .fetch_one(&state.pool)
        .await
        .expect("read the subject");

    let (status, body) = call(
        &common::admin_router(&state),
        Some(&cookie),
        None,
        "DELETE",
        &format!("/admin/users/{doomed}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The notification is durable in the outbox; deliver this test's own row
    // instead of a shared batch pass, so concurrent tests' email/webhook
    // backlog cannot push it past the 200-row limit.
    let row_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM outbox WHERE kind = 'backchannel' \
         AND payload->>'client_id' = $1",
    )
    .bind(&client_id)
    .fetch_one(&state.pool)
    .await
    .expect("the notification is queued");
    assert!(
        signet::outbox::deliver_row_by_id(&state, row_id)
            .await
            .expect("deliver the notification"),
        "the queued row is claimed and delivered"
    );
    let tokens = received.lock().expect("the stub lock").clone();
    assert_eq!(tokens.len(), 1, "exactly one logout notification");
    let (_, payload, _) = jwt_parts(&tokens[0]);
    let claims: Value = serde_json::from_str(&payload).expect("decode the payload");
    assert_eq!(
        claims["sub"],
        json!(subject),
        "the RP keys its session by sub"
    );
    assert_eq!(claims["aud"], json!(client_id));

    sqlx::query("DELETE FROM client_apps WHERE client_id = $1")
        .bind(&client_id)
        .execute(&state.pool)
        .await
        .expect("clean up the RP client");
    common::delete_user(&state.pool, cookie_user(&state.pool, &cookie).await).await;
}

fn jwt_parts(token: &str) -> (String, String, String) {
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(b), Some(c)) => {
            use base64::Engine;
            let decode = |s: &str| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(s)
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default()
            };
            (decode(a), decode(b), c.to_string())
        }
        _ => (String::new(), String::new(), String::new()),
    }
}

async fn cookie_user(pool: &PgPool, cookie: &str) -> Uuid {
    let token = cookie.split('=').nth(1).expect("a cookie value");
    let hash = signet::crypto::util::sha256_hex(token);
    sqlx::query_scalar("SELECT user_id FROM sessions WHERE token_hash = $1")
        .bind(&hash)
        .fetch_one(pool)
        .await
        .expect("read the session owner")
}

// ── PAT lifecycle ───────────────────────────────────────────────────────────

#[tokio::test]
async fn tokens_default_to_ninety_days_and_cannot_mint_tokens() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let router = common::admin_router(&state);

    let (status, body) = call(
        &router,
        Some(&cookie),
        None,
        "POST",
        "/admin/tokens",
        Some(json!({ "name": "defaults" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let plaintext = body["token"].as_str().expect("the plaintext token");

    let days: f64 = sqlx::query_scalar(
        "SELECT (EXTRACT(EPOCH FROM (expires_at - NOW())) / 86400.0)::float8 \
         FROM admin_api_tokens WHERE token_hash = $1",
    )
    .bind(signet::crypto::util::sha256_hex(plaintext))
    .fetch_one(&state.pool)
    .await
    .expect("read the expiry");
    assert!(
        (89.0..=91.0).contains(&days),
        "the default expiry is 90 days, got {days}"
    );

    // The PAT authenticates to the admin API... but creating a token from it
    // would let a leak outlive its own revocation.
    let (status, body) = call(
        &router,
        None,
        Some(plaintext),
        "POST",
        "/admin/tokens",
        Some(json!({ "name": "child" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("cannot create"),
        "{body}"
    );

    sqlx::query("DELETE FROM admin_api_tokens WHERE token_hash = $1")
        .bind(signet::crypto::util::sha256_hex(plaintext))
        .execute(&state.pool)
        .await
        .expect("clean up the token");
}

// ── Manager boundary ────────────────────────────────────────────────────────

async fn manager_cookie(state: &AppState) -> (Uuid, String) {
    let id = common::create_user(&state.pool, "").await;
    sqlx::query("UPDATE users SET role = 'manager' WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .expect("promote to manager");
    let token = signet::auth::session::create_session(&state.pool, id, 1, None, None)
        .await
        .expect("manager session");
    (
        id,
        format!("{}={token}", signet::auth::session::SESSION_COOKIE),
    )
}

#[tokio::test]
async fn the_manager_boundary_on_clients() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, admin) = common::admin_cookie(&state).await;
    let (_, manager) = manager_cookie(&state).await;
    let router = common::admin_router(&state);
    let redirect = "http://localhost/cb";

    let (status, body) = call(
        &router,
        Some(&admin),
        None,
        "POST",
        "/admin/clients",
        Some(json!({
            "client_id": format!("bnd-{}", Uuid::new_v4().simple()),
            "redirect_uris": [redirect],
            "client_name": "Bounded",
            "ip_allowlist_enabled": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["client"]["id"].as_str().unwrap().to_string();
    let client_id = body["client"]["client_id"].as_str().unwrap().to_string();

    // A takeover-shaped change is refused...
    let (status, body) = call(
        &router,
        Some(&manager),
        None,
        "PUT",
        &format!("/admin/clients/{id}"),
        Some(json!({ "redirect_uris": ["http://manager.example/cb"] })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body["error"].as_str().unwrap().contains("redirect_uris"));

    // ...a rotation is refused...
    let (status, _) = call(
        &router,
        Some(&manager),
        None,
        "POST",
        &format!("/admin/clients/{id}/rotate-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // ...an outage is refused...
    let (status, _) = call(
        &router,
        Some(&manager),
        None,
        "POST",
        &format!("/admin/clients/{id}/disable"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // ...while presentation edits go through, and re-sending the stored
    // redirect unchanged is not a write.
    let (status, body) = call(
        &router,
        Some(&manager),
        None,
        "PUT",
        &format!("/admin/clients/{id}"),
        Some(json!({
            "redirect_uris": [redirect],
            "scopes": ["openid", "profile"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scopes"], json!(["openid", "profile"]));

    // The administrator keeps the full surface.
    let (status, body) = call(
        &router,
        Some(&admin),
        None,
        "PUT",
        &format!("/admin/clients/{id}"),
        Some(json!({ "redirect_uris": ["http://admin.example/cb"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    sqlx::query("DELETE FROM client_apps WHERE client_id = $1")
        .bind(&client_id)
        .execute(&state.pool)
        .await
        .expect("clean up the client");
    let _ = (id, manager);
}

#[tokio::test]
async fn the_group_boundary_refuses_admin_targets_and_upstream_names() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, admin) = common::admin_cookie(&state).await;
    let (_, manager) = manager_cookie(&state).await;
    let member = common::create_user(&state.pool, "").await;
    let router = common::admin_router(&state);

    let group_name = format!("bnd-{}", Uuid::new_v4().simple());
    // The group endpoints are mounted on the top-level router, not the admin
    // one; the manager's authority is the same either way.
    let groups_router = signet::groups::router().with_state(state.clone());
    let (status, body) = call(
        &groups_router,
        Some(&manager),
        None,
        "POST",
        "/admin/groups",
        Some(json!({ "name": group_name, "kind": "group" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let group_id = body["id"].as_str().unwrap().to_string();

    // A manager may group members...
    let (status, body) = call(
        &groups_router,
        Some(&manager),
        None,
        "POST",
        &format!("/admin/groups/{group_id}/members"),
        Some(json!({ "user_ids": [member] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // ...but not administrators — their claims are exactly what the manager
    // boundary exists to protect.
    let admin_id = cookie_user(&state.pool, &admin).await;
    let (status, body) = call(
        &groups_router,
        Some(&manager),
        None,
        "POST",
        &format!("/admin/groups/{group_id}/members"),
        Some(json!({ "user_ids": [admin_id] })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // And the array field is the same wall: a group owned by the directory
    // cannot be joined by writing its name onto a user.
    let upstream_name = format!("upstream-{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO scim_groups (id, display_name, kind, source) \
         VALUES ($1, $2, 'group', 'directory')",
    )
    .bind(Uuid::new_v4())
    .bind(&upstream_name)
    .execute(&state.pool)
    .await
    .expect("seed the upstream-owned group");
    let (status, body) = call(
        &router,
        Some(&manager),
        None,
        "PUT",
        &format!("/admin/users/{member}"),
        Some(json!({ "groups": [upstream_name] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("managed by directory"),
        "{body}"
    );

    for user in [member, admin_id] {
        common::delete_user(&state.pool, user).await;
    }
    sqlx::query("DELETE FROM scim_groups WHERE display_name = $1")
        .bind(&group_name)
        .execute(&state.pool)
        .await
        .expect("clean up the local group");
    sqlx::query("DELETE FROM scim_groups WHERE display_name = $1")
        .bind(&upstream_name)
        .execute(&state.pool)
        .await
        .expect("clean up the upstream group");
    let _ = manager;
}

// ── Failed sign-ins aggregation ─────────────────────────────────────────────

/// The Overview card's backend: rejected passwords grouped by account over
/// the window, ordered by attempts. The action rows on the card call the
/// existing endpoints, which their own tests cover.
#[tokio::test]
async fn failed_login_stats_aggregate_by_account() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let victim = common::create_user(&state.pool, "").await;
    let victim_email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(victim)
        .fetch_one(&state.pool)
        .await
        .expect("read the address");
    let bystander = common::create_user(&state.pool, "").await;

    // Three rejections for the victim across two addresses, none for the
    // bystander, one for an account deleted since (aggregation must survive
    // it).
    let ip_a = format!("10.{}.0.1", Uuid::new_v4().as_u128() % 200);
    let ip_b = format!("10.{}.0.2", Uuid::new_v4().as_u128() % 200);
    for ip in [ip_a.as_str(), ip_a.as_str(), ip_b.as_str()] {
        signet::audit::record(
            &state,
            signet::audit::AuditEvent {
                actor: Some(
                    sqlx::query_as::<_, signet::models::User>(&format!(
                        "SELECT {} FROM users WHERE id = $1",
                        signet::models::USER_COLS
                    ))
                    .bind(victim)
                    .fetch_one(&state.pool)
                    .await
                    .expect("load the victim"),
                ),
                action: "auth.login_failed",
                resource_type: "user",
                resource_id: Some(victim.to_string()),
                detail: json!({}),
                ip: Some(ip.to_string()),
                user_agent: None,
                client_id: None,
            },
        )
        .await;
    }
    // actor_user_id NULL: the account was deleted since, so only the email
    // identifies it - the aggregation must survive that shape.
    sqlx::query(
        "INSERT INTO audit_logs (id, actor_user_id, actor_email, actor_role, action, \
         resource_type, resource_id, detail) \
         VALUES ($1, NULL, 'gone@login.test', 'member', 'auth.login_failed', 'user', NULL, '{}')",
    )
    .bind(Uuid::new_v4())
    .execute(&state.pool)
    .await
    .expect("record the deleted-account failure");

    let (status, body) = call(
        &common::admin_router(&state),
        Some(&cookie),
        None,
        "GET",
        "/admin/stats/failed-logins?window_hours=24",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["total"].as_i64().unwrap() >= 3, "{body}");

    let accounts = body["accounts"].as_array().expect("accounts");
    let row = accounts
        .iter()
        .find(|a| a["actor_email"] == json!(victim_email))
        .expect("the victim is aggregated");
    assert_eq!(row["attempts"], json!(3), "{row}");
    assert_eq!(row["distinct_ips"], json!(2), "{row}");
    assert!(
        row["actor_user_id"].as_str().is_some(),
        "the aggregated row carries the account id: {row}"
    );

    // Staff can read it; members cannot.
    let member = common::create_user(&state.pool, "").await;
    let member_cookie = {
        let token = signet::auth::session::create_session(&state.pool, member, 1, None, None)
            .await
            .expect("member session");
        format!("{}={token}", signet::auth::session::SESSION_COOKIE)
    };
    let (status, _) = call(
        &common::admin_router(&state),
        Some(&member_cookie),
        None,
        "GET",
        "/admin/stats/failed-logins",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    common::delete_user(&state.pool, victim).await;
    common::delete_user(&state.pool, member).await;
    common::delete_user(&state.pool, bystander).await;
}
