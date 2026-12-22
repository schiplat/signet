//! Extra claims add to a token; they never restate what the issuer says, and
//! only an administrator may change them.
//!
//! A client's `extra_claims` merge into every token it is issued *after* the
//! issuer computed its own claims. Nothing filtered the names and every client
//! write was staff-reachable, so a manager could register a client with
//! `{"sub": "<someone else>"}`, `{"exp": <the far future>}` or
//! `{"aud": "<another RP>"}` and receive a correctly signed token for an
//! identity that was not theirs — then sign in to that RP as anyone. The tests
//! pin the three lines of the fix.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use jsonwebtoken::{decode, Algorithm, Validation};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const REDIRECT_URI: &str = "http://localhost/cb";

async fn call(
    router: &axum::Router,
    cookie: &str,
    method: &str,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("cookie", cookie)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("build the request"),
        )
        .await
        .expect("the admin router must answer");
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

/// A session cookie for a fresh user with the given role. Returns the user id
/// so the caller can remove it again.
async fn cookie_for(state: &signet::state::AppState, role: &str) -> (Uuid, String) {
    let id = common::create_user(&state.pool, "").await;
    sqlx::query("UPDATE users SET role = $2 WHERE id = $1")
        .bind(id)
        .bind(role)
        .execute(&state.pool)
        .await
        .expect("set the role");
    let token = signet::auth::session::create_session(&state.pool, id, 1, None, None)
        .await
        .expect("create a session");
    (
        id,
        format!("{}={token}", signet::auth::session::SESSION_COOKIE),
    )
}

/// A registration body for an m2m client carrying `extra_claims`.
fn client_body(extra_claims: Value) -> Value {
    json!({
        "client_id": format!("claims-{}", Uuid::new_v4().simple()),
        "redirect_uris": [REDIRECT_URI],
        "grant_types": ["client_credentials"],
        "extra_claims": extra_claims,
        "ip_allowlist_enabled": false,
    })
}

async fn post_token(state: &signet::state::AppState, body: String) -> (StatusCode, Value) {
    let response = signet::oidc::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::from(body))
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

async fn minted_claims(state: &signet::state::AppState, client_id: &str, secret: &str) -> Value {
    let (status, body) = post_token(
        state,
        format!("grant_type=client_credentials&client_id={client_id}&client_secret={secret}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["access_token"].as_str().expect("token");
    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = false;
    validation.validate_aud = false;
    let data = decode::<Value>(token, state.keys.load().decoding(), &validation).expect("decode");
    data.claims
}

async fn remove_clients(pool: &sqlx::PgPool, client_ids: &[String]) {
    sqlx::query("DELETE FROM client_apps WHERE client_id = ANY($1)")
        .bind(client_ids)
        .execute(pool)
        .await
        .expect("remove the test clients");
}

#[tokio::test]
async fn reserved_claim_names_are_refused_when_a_client_is_saved() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, cookie) = common::admin_cookie(&state).await;
    let router = common::admin_router(&state);

    // Every claim the issuer states itself is off limits, for administrators
    // too: the forgery needed nothing more than this write.
    for name in [
        "iss",
        "sub",
        "aud",
        "azp",
        "exp",
        "iat",
        "nbf",
        "auth_time",
        "nonce",
        "at_hash",
        "jti",
        "sid",
        "token_use",
        "scope",
        "email",
        "email_verified",
        "name",
        "preferred_username",
        "groups",
        "phone_number",
        "phone_number_verified",
    ] {
        let (status, body) = call(
            &router,
            &cookie,
            "POST",
            "/admin/clients",
            client_body(json!({ name: "forged" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("set by the issuer"),
            "{name}: {body}"
        );
    }
    // `exp` was the never-expires variant, and a number is a scalar like any
    // other.
    let (status, body) = call(
        &router,
        &cookie,
        "POST",
        "/admin/clients",
        client_body(json!({ "exp": 9999999999u64 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // A name of the client's own is what the field is for.
    let (status, body) = call(
        &router,
        &cookie,
        "POST",
        "/admin/clients",
        client_body(json!({ "team": "infra", "tier": 2 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["client"]["extra_claims"]["team"], json!("infra"));
    remove_clients(
        &state.pool,
        &[body["client"]["client_id"].as_str().unwrap().to_string()],
    )
    .await;
}

#[tokio::test]
async fn a_manager_cannot_change_extra_claims() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_, admin) = common::admin_cookie(&state).await;
    let (manager, manager_cookie) = cookie_for(&state, "manager").await;
    let router = common::admin_router(&state);

    let (status, body) = call(
        &router,
        &admin,
        "POST",
        "/admin/clients",
        client_body(json!({ "team": "infra" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let client_id = body["client"]["client_id"].as_str().unwrap().to_string();
    let id = body["client"]["id"].as_str().unwrap().to_string();

    // A manager cannot register a client that carries claims …
    let (status, body) = call(
        &router,
        &manager_cookie,
        "POST",
        "/admin/clients",
        client_body(json!({ "team": "infra" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("administrator"),
        "{body}"
    );
    // … nor change them on one that does …
    let (status, body) = call(
        &router,
        &manager_cookie,
        "PUT",
        &format!("/admin/clients/{id}"),
        json!({ "extra_claims": { "team": "dev" } }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // … but the stored value may ride along unchanged: the dashboard submits
    // the whole client, and a manager must still be able to edit the rest.
    let (status, body) = call(
        &router,
        &manager_cookie,
        "PUT",
        &format!("/admin/clients/{id}"),
        json!({ "extra_claims": { "team": "infra" }, "ip_allowlist_enabled": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["extra_claims"]["team"], json!("infra"));

    // An administrator still can.
    let (status, body) = call(
        &router,
        &admin,
        "PUT",
        &format!("/admin/clients/{id}"),
        json!({ "extra_claims": { "team": "dev" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["extra_claims"]["team"], json!("dev"));

    // The audit row carries the change as before → after, so a later
    // investigation can see what a client's tokens were made to say.
    let detail: Value = sqlx::query_scalar(
        "SELECT detail FROM audit_logs \
         WHERE action = 'client.update' AND resource_id = $1 \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&client_id)
    .fetch_one(&state.pool)
    .await
    .expect("the update is audited");
    assert_eq!(detail["extra_claims"]["before"]["team"], json!("infra"));
    assert_eq!(detail["extra_claims"]["after"]["team"], json!("dev"));

    remove_clients(&state.pool, &[client_id]).await;
    common::delete_user(&state.pool, manager).await;
}

/// Second line of defence: a value stored before the rule existed — written
/// past the API on purpose — must not reach a token either.
#[tokio::test]
async fn a_stored_reserved_claim_never_reaches_a_token() {
    let Some(state) = common::state().await else {
        return;
    };
    let client_id = format!("claims-stale-{}", Uuid::new_v4().simple());
    let secret = "stale-secret-0123456789abcdef";
    let hash = signet::auth::client_secret::digest(&state.client_secret_key, secret);
    sqlx::query(
        r#"
        INSERT INTO client_apps
            (id, client_id, client_secret_hash, redirect_uris, grant_types,
             scopes, ip_allowlist_enabled, extra_claims)
        VALUES ($1, $2, $3, ARRAY[$4], ARRAY['client_credentials'],
                ARRAY['openid'], FALSE, $5)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(&client_id)
    .bind(hash)
    .bind(REDIRECT_URI)
    .bind(json!({
        "sub": "forged-admin",
        "aud": "another-rp",
        "exp": 9999999999u64,
        "token_use": "access",
        "scope": "openid profile email",
        "email": "someone@corp.example",
        "team": "infra",
    }))
    .execute(&state.pool)
    .await
    .expect("insert the stale client");

    let claims = minted_claims(&state, &client_id, secret).await;

    // The issuer's own values, not the stored ones.
    assert_eq!(claims["sub"], json!(client_id));
    assert_eq!(claims["aud"], json!(client_id));
    assert_eq!(claims["scope"], json!("openid"));
    assert_eq!(claims["token_use"], json!("access"));
    assert!(claims.get("email").is_none(), "{claims}");
    let exp = claims["exp"].as_i64().expect("exp");
    let ttl = state.rt().access_token_ttl_secs;
    assert!(
        (ttl - 60..=ttl + 60).contains(&(exp - chrono::Utc::now().timestamp())),
        "exp follows the runtime policy, not the stored claim: {claims}"
    );
    // The client's own claim still rides along.
    assert_eq!(claims["team"], json!("infra"));

    remove_clients(&state.pool, &[client_id]).await;
}
