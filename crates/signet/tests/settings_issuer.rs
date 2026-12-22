//! The issuer as a dashboard setting.
//!
//! What these tests pin down is the contract that makes a web-editable issuer
//! safe enough: the database wins over the environment (so the dashboard stays
//! editable even when `SIGNET_ISSUER` is set; the variable is the fallback),
//! the first save locks further edits until repeated changes are explicitly
//! allowed, clearing the override (DELETE) falls back to the environment, a
//! change applies to this process immediately (discovery and token validation
//! both read the runtime value), and every change is audited.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(
    state: &signet::state::AppState,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    let body = match body {
        Some(v) => Body::from(v.to_string()),
        None => Body::empty(),
    };
    let response = signet::settings::router()
        .with_state(state.clone())
        .oneshot(builder.body(body).expect("build request"))
        .await
        .expect("settings router answers");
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

async fn oidc_get(state: &signet::state::AppState, uri: &str) -> Value {
    let response = signet::oidc::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oidc router answers");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

/// `server.issuer` is a singleton row in a shared database, so the tests in
/// this binary must not interleave: each one would see the other's save.
static ISSUER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Leaves no `server.*` override behind for the next run.
async fn clear_server_rows(pool: &sqlx::PgPool) {
    sqlx::query("DELETE FROM app_settings WHERE key LIKE 'server.%'")
        .execute(pool)
        .await
        .expect("clear issuer settings");
}

#[tokio::test]
async fn the_issuer_is_saved_once_then_locked_until_unlocked() {
    let _guard = ISSUER_LOCK.lock().await;
    let Some(state) = common::state_with(|cfg| {
        cfg.issuer_from_env = false;
        cfg.cookie_secure_forced = false;
    })
    .await
    else {
        return;
    };
    // A previous failed run may have left the override behind; the assertions
    // below start from "no dashboard value".
    clear_server_rows(&state.pool).await;

    let (admin, cookie) = common::admin_cookie(&state).await;
    common::with_user(state.clone(), admin, move |state, _| async move {
        // 1. Nothing saved: the built-in default is in force and edits are open.
        let (status, body) =
            call(&state, "GET", "/admin/settings/server", Some(&cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["source"], json!("default"));
        assert_eq!(body["env_fallback"], json!(false));
        assert_eq!(body["locked"], json!(false));

        // 2. First save through the dashboard: persisted, applied immediately,
        //    and the field locks behind it.
        let (status, body) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "issuer": "https://sso.example.com" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["source"], json!("database"));
        assert_eq!(body["issuer"], json!("https://sso.example.com"));
        assert_eq!(body["locked"], json!(true));
        assert_eq!(body["allow_repeat_changes"], json!(false));

        assert_eq!(
            state.issuer(),
            "https://sso.example.com",
            "the running process switches to the new issuer"
        );
        assert!(
            state.cookie_secure(),
            "an https issuer secures cookies without a restart"
        );
        let doc = oidc_get(&state, "/.well-known/openid-configuration").await;
        assert_eq!(doc["issuer"], json!("https://sso.example.com"));
        assert_eq!(
            doc["token_endpoint"],
            json!("https://sso.example.com/oauth/token")
        );

        // 3. Locked: a second change is refused until repeated changes are allowed.
        let (status, _) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "issuer": "https://other.example.com" })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(state.issuer(), "https://sso.example.com");

        // 4. Unlock (audited), then change again.
        let (status, body) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "allow_repeat_changes": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["locked"], json!(false));

        let (status, body) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "issuer": "https://id.example.com" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(state.issuer(), "https://id.example.com");

        // 5. Shape validation: an origin only, no path.
        let (status, _) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "issuer": "https://id.example.com/oauth" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(state.issuer(), "https://id.example.com");

        // 6. Both the change and the unlock were audited.
        let audited: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs \
             WHERE action IN ('settings.issuer_update', 'settings.issuer_repeat_policy') \
               AND resource_id = 'issuer'",
        )
        .fetch_one(&state.pool)
        .await
        .expect("count issuer audit events");
        assert!(
            audited >= 3,
            "expected at least three events, found {audited}"
        );

        clear_server_rows(&state.pool).await;
    })
    .await;
}

#[tokio::test]
async fn the_database_overrides_the_environment_and_reset_falls_back() {
    let _guard = ISSUER_LOCK.lock().await;
    // The operator's requirement: with SIGNET_ISSUER present the dashboard is
    // still authoritative. The variable seeds the value, the first save
    // overrides it, and DELETE restores it.
    let Some(state) = common::state_with(|cfg| {
        cfg.issuer_from_env = true;
        cfg.issuer = "https://env.example".into();
        cfg.cookie_secure_forced = false;
    })
    .await
    else {
        return;
    };
    clear_server_rows(&state.pool).await;

    let (admin, cookie) = common::admin_cookie(&state).await;
    common::with_user(state.clone(), admin, move |state, _| async move {
        // 1. No saved value: the environment is the effective fallback.
        let (status, body) =
            call(&state, "GET", "/admin/settings/server", Some(&cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["source"], json!("environment"));
        assert_eq!(body["env_fallback"], json!(true));
        assert_eq!(body["issuer"], json!("https://env.example"));
        assert_eq!(body["locked"], json!(false));
        assert_eq!(state.issuer(), "https://env.example");

        // 2. A dashboard save wins over the environment and applies immediately.
        let (status, body) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "issuer": "https://db.example" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["source"], json!("database"));
        assert_eq!(body["issuer"], json!("https://db.example"));
        assert_eq!(
            state.issuer(),
            "https://db.example",
            "the database value is the effective issuer, even with the env var set"
        );

        // 3. Clearing the override returns to the environment value.
        let (status, body) = call(
            &state,
            "DELETE",
            "/admin/settings/server",
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["source"], json!("environment"));
        assert_eq!(body["issuer"], json!("https://env.example"));
        assert_eq!(state.issuer(), "https://env.example");
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM app_settings WHERE key LIKE 'server.%'")
                .fetch_one(&state.pool)
                .await
                .expect("count server rows");
        assert_eq!(remaining, 0, "both issuer rows are cleared");

        let audited: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs \
             WHERE action = 'settings.issuer_reset' AND resource_id = 'issuer'",
        )
        .fetch_one(&state.pool)
        .await
        .expect("count reset events");
        assert!(audited >= 1, "the reset is audited");

        clear_server_rows(&state.pool).await;
    })
    .await;
}

/// A GET /health behind only the security middleware, so the HSTS assertion is
/// about that middleware's issuer-scheme rule and nothing else.
async fn guarded_health(
    state: &signet::state::AppState,
) -> axum::response::Response<axum::body::Body> {
    let app: axum::Router = axum::Router::new()
        .route("/health", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            signet::http::headers::security,
        ))
        .with_state(state.clone());
    app.oneshot(
        Request::builder()
            .uri("/health")
            .body(Body::empty())
            .expect("build request"),
    )
    .await
    .expect("the guarded router answers")
}

/// Whatever the URL parser accepts, the database holds one canonical origin:
/// `iss`, discovery and every client config are compared as strings, so
/// several spellings of the same origin must not be able to reach storage.
#[tokio::test]
async fn the_saved_issuer_is_stored_as_its_canonical_origin() {
    let _guard = ISSUER_LOCK.lock().await;
    let Some(state) = common::state_with(|cfg| {
        cfg.issuer_from_env = false;
        cfg.cookie_secure_forced = false;
    })
    .await
    else {
        return;
    };
    clear_server_rows(&state.pool).await;

    let (admin, cookie) = common::admin_cookie(&state).await;
    common::with_user(state.clone(), admin, move |state, _| async move {
        // Repeated saves without unlocking: canonicalization is not an edit.
        let (status, _) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "allow_repeat_changes": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Each accepted spelling lands as the same canonical origin.
        for (typed, canonical) in [
            ("HTTPS://SSO.Example.COM:443/", "https://sso.example.com"),
            ("https:example.com", "https://example.com"),
            ("https:///example.org", "https://example.org"),
            ("http://127.0.0.1:8443/", "http://127.0.0.1:8443"),
        ] {
            let (status, body) = call(
                &state,
                "PATCH",
                "/admin/settings/server",
                Some(&cookie),
                Some(json!({ "issuer": typed })),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{typed}: {body}");
            assert_eq!(body["issuer"], json!(canonical), "typed {typed:?}");
            assert_eq!(state.issuer(), canonical, "typed {typed:?}");
        }

        // An https issuer drives the browser hardening...
        let (status, _) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "issuer": "https://sso.example.com" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let response = guarded_health(&state).await;
        assert!(
            response.headers().contains_key("strict-transport-security"),
            "HSTS is sent while the issuer is https"
        );

        // ...and an http one drops it again.
        let (status, _) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "issuer": "http://intranet.example" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let response = guarded_health(&state).await;
        assert!(
            !response.headers().contains_key("strict-transport-security"),
            "no HSTS while the issuer is http"
        );

        // Rejected shapes leave the stored issuer alone.
        for bad in [
            "sso.example.com",
            "ftp://sso.example.com",
            "https://user:pw@sso.example.com",
            "https://sso.example.com/oauth",
            "https://sso.example.com?q=1",
            "https://sso.example.com#f",
            "https://",
            "https://exa mple.com",
        ] {
            let (status, _) = call(
                &state,
                "PATCH",
                "/admin/settings/server",
                Some(&cookie),
                Some(json!({ "issuer": bad })),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
        }
        assert_eq!(state.issuer(), "http://intranet.example");

        clear_server_rows(&state.pool).await;
    })
    .await;
}

/// The Require HTTPS switch: an https issuer is the precondition for turning
/// it on, an http issuer cannot be saved while it is on, and Reset cannot
/// quietly fall back to the http `SIGNET_ISSUER`/default. Off, the built-in
/// local default keeps working - which is the point of leaving http legal at
/// all.
#[tokio::test]
async fn require_https_blocks_http_issuers_and_http_fallbacks() {
    let _guard = ISSUER_LOCK.lock().await;
    let Some(state) = common::state_with(|cfg| {
        cfg.issuer_from_env = false;
        cfg.cookie_secure_forced = false;
    })
    .await
    else {
        return;
    };
    clear_server_rows(&state.pool).await;

    let (admin, cookie) = common::admin_cookie(&state).await;
    common::with_user(state.clone(), admin, move |state, _| async move {
        // 1. Off by default, and the built-in default issuer is http.
        let (status, body) =
            call(&state, "GET", "/admin/settings/server", Some(&cookie), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["require_https"], json!(false));
        assert_eq!(body["issuer"], json!("http://localhost:8443"));

        // 2. Turning it on over an http issuer is refused, and nothing is
        //    written.
        let (status, _) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "require_https": true })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, body) =
            call(&state, "GET", "/admin/settings/server", Some(&cookie), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["require_https"], json!(false));

        // 3. An https issuer is still saveable; enforcement then switches on.
        let (status, _) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "issuer": "https://sso.example.com" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "allow_repeat_changes": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "require_https": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["require_https"], json!(true));
        assert!(state.require_https());
        assert!(state.issuer_is_https());
        assert!(state.cookie_secure());

        // 4. While on, an http issuer is refused - even with repeats allowed.
        let (status, body) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "issuer": "http://127.0.0.1:8443" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(state.issuer(), "https://sso.example.com");

        // 5. Reset cannot quietly fall back to the http default.
        let (status, _) = call(
            &state,
            "DELETE",
            "/admin/settings/server",
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(state.issuer(), "https://sso.example.com");
        assert!(state.require_https());

        // 6. The switch off is the way out, and it is audited.
        let (status, _) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "require_https": false })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = call(
            &state,
            "PATCH",
            "/admin/settings/server",
            Some(&cookie),
            Some(json!({ "issuer": "http://127.0.0.1:8443" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["issuer"], json!("http://127.0.0.1:8443"));
        assert!(!state.issuer_is_https());
        assert!(!state.cookie_secure());

        // 7. Both toggles are on the audit trail.
        let audited: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs \
             WHERE action = 'settings.https_policy' AND resource_id = 'issuer'",
        )
        .fetch_one(&state.pool)
        .await
        .expect("count https policy events");
        assert!(
            audited >= 2,
            "expected an on and an off event, found {audited}"
        );

        clear_server_rows(&state.pool).await;
    })
    .await;
}

/// The relying party is **derived from the effective issuer** — with nothing
/// to save and nothing to override. That is the property that keeps passkeys
/// working after an issuer change: the browser checks the ceremony against the
/// origin it is actually on, so a relying party that did not move with the
/// issuer would reject every one, and the server would never see why.
#[tokio::test]
async fn the_webauthn_relying_party_is_derived_from_the_issuer() {
    let _guard = ISSUER_LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    clear_server_rows(&state.pool).await;
    let (_, cookie) = common::admin_cookie(&state).await;

    let (status, body) = call(&state, "GET", "/admin/settings/server", Some(&cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let issuer = body["issuer"].as_str().expect("issuer is a string");
    let host = url::Url::parse(issuer)
        .expect("issuer parses")
        .host_str()
        .unwrap()
        .to_string();
    assert_eq!(
        body["webauthn"]["rp_origin"].as_str(),
        Some(issuer.trim_end_matches('/')),
        "the RP origin is the effective issuer: {body}"
    );
    assert_eq!(
        body["webauthn"]["rp_id"], host,
        "its hostname, nothing else"
    );

    // And it moves with the issuer: save a new issuer and the pair follows in
    // the same response, with no separate relying-party setting involved.
    let (status, body) = call(
        &state,
        "PATCH",
        "/admin/settings/server",
        Some(&cookie),
        Some(json!({ "issuer": "https://sso.example.com", "allow_repeat_changes": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["webauthn"]["rp_id"], "sso.example.com");
    assert_eq!(body["webauthn"]["rp_origin"], "https://sso.example.com");

    clear_server_rows(&state.pool).await;
    let effective = signet::settings::effective_issuer(&state.pool, &state.config)
        .await
        .expect("issuer");
    state.publish_issuer(effective.clone());
}
