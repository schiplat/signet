//! Forward-auth: the proxy-facing verification endpoint.
//!
//! One test drives the whole lifecycle because the cookie domain is a
//! process-wide `OnceLock` (set once at boot in production): the no-domain
//! assertions must run before the domain is armed, and the redirect
//! assertions need it armed. A single serialized test keeps those phases
//! honest.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

const DOMAIN: &str = "corp.example";

async fn verify(
    state: &signet::state::AppState,
    cookie: Option<&str>,
    rd: Option<&str>,
) -> (StatusCode, Option<String>, Value) {
    let mut builder = Request::builder().uri({
        match rd {
            Some(rd) => format!("/verify?rd={}", urlencoding::encode(rd)),
            None => "/verify".to_string(),
        }
    });
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    let response = signet::forward_auth::router()
        .with_state(state.clone())
        .oneshot(builder.body(Body::empty()).expect("build request"))
        .await
        .expect("router answers");
    let status = response.status();
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body: Value = serde_json::from_slice(
        &response
            .into_body()
            .collect()
            .await
            .expect("read body")
            .to_bytes(),
    )
    .unwrap_or(Value::Null);
    (status, location, body)
}

#[tokio::test]
async fn the_forward_auth_lifecycle() {
    let Some(state) = common::state().await else {
        return;
    };

    // A member carrying two group names across both columns: the claim (and
    // the X-Forwarded-Groups header) unions them.
    let hash = signet::auth::password::hash_password_offloaded("i.psum dolor sit amet")
        .await
        .expect("hash");
    let id = common::create_user(&state.pool, &hash).await;
    let group_ids: Vec<uuid::Uuid> =
        sqlx::query_scalar("SELECT signet_group_ids(ARRAY['eng', 'ops'], 'local', NULL)")
            .fetch_one(&state.pool)
            .await
            .expect("resolve group ids");
    sqlx::query("UPDATE users SET groups = $2 WHERE id = $1")
        .bind(id)
        .bind(&group_ids)
        .execute(&state.pool)
        .await
        .expect("set groups");
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await
        .expect("read email");
    let member = common::member_cookie(&state, id).await;

    // ── Phase 1: no cookie domain (the historic default). ────────────────
    // Unauthenticated answers 401 with no bounce: without a cookie domain the
    // browser cannot carry the session to a sibling host, so a redirect would
    // loop forever between login and the protected host.
    let (status, location, _) = verify(&state, None, Some("https://grafana.corp.example/")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(location.is_none() || !location.as_deref().unwrap().contains("forward_rd"));

    // ── Phase 2: arm the domain; the redirect path opens. ────────────────
    // Written through the same store the settings PATCH uses, then published
    // to the state snapshot — mirroring PATCH /admin/settings/server.
    sqlx::query(
        "INSERT INTO app_settings (key, value, updated_at) VALUES ('session.cookie_domain', $1, NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(serde_json::json!(DOMAIN))
    .execute(&state.pool)
    .await
    .expect("arm the cookie domain");
    state.publish_cookie_domain(DOMAIN.to_string());

    // Still 401 without a session, but rd now buys the signed bounce.
    let (status, location, _) =
        verify(&state, None, Some("https://grafana.corp.example/d/abc")).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "rd + domain => 302 to login");
    let target = location.expect("302 carries Location");
    assert!(target.starts_with("/login?"), "{target}");
    assert!(target.contains("forward_rd="), "{target}");
    assert!(target.contains("forward_sig="), "{target}");

    // A foreign host is refused even with the domain armed: the bounce would
    // be an open redirect.
    let (status, location, _) = verify(&state, None, Some("https://evil.example.net/")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        location.is_none() || !location.as_deref().unwrap().contains("forward_rd"),
        "a foreign host must not get a bounce"
    );

    // ── Phase 3: a valid session answers 200 with the identity headers. ──
    let (status, _, body) = verify(&state, Some(&member), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Headers live on the response; read them through a fresh oneshot that
    // keeps the parts.
    let response = signet::forward_auth::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .uri("/verify")
                .header("cookie", &member)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("router answers");
    let get_header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    assert_eq!(
        get_header("X-Forwarded-User").as_deref(),
        Some(email.as_str())
    );
    assert_eq!(
        get_header("X-Forwarded-Email").as_deref(),
        Some(email.as_str())
    );
    let groups = get_header("X-Forwarded-Groups").expect("groups header");
    assert!(groups.contains("eng") && groups.contains("ops"), "{groups}");
    assert!(!get_header("X-Forwarded-Name").expect("name").is_empty());

    // ── Phase 4: the signed bounce check. ────────────────────────────────
    // Capture a fresh signed rd from the redirect.
    let (_, location, _) = verify(&state, None, Some("https://grafana.corp.example/d/abc")).await;
    let target = location.expect("302");
    let query = target.split('?').nth(1).expect("query");
    let params: std::collections::HashMap<String, String> = query
        .split('&')
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (k.to_string(), v.to_string())
        })
        .collect();
    let rd = params.get("forward_rd").expect("forward_rd");
    let exp = params.get("forward_exp").expect("forward_exp");
    let sig = params.get("forward_sig").expect("forward_sig");

    // A member session asking about the signed rd: 200, ok.
    let response = signet::forward_auth::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/verify/rd?rd={rd}&exp={exp}&sig={sig}"))
                .header("cookie", &member)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("router answers");
    assert_eq!(response.status(), StatusCode::OK);

    // Tampered rd: 403.
    let response = signet::forward_auth::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/verify/rd?rd=https%3A%2F%2Fevil.example.net%2F&exp={exp}&sig={sig}"
                ))
                .header("cookie", &member)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("router answers");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Expired: 400.
    let stale_sig = signet::crypto::util::hmac_sha256_hex(
        state.forward_auth_key.as_ref(),
        b"forward-auth-rd|1000|https://grafana.corp.example/",
    );
    let response = signet::forward_auth::router()
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/verify/rd?rd=https%3A%2F%2Fgrafana.corp.example%2F&exp=1000&sig={stale_sig}"
                ))
                .header("cookie", &member)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("router answers");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    sqlx::query("DELETE FROM app_settings WHERE key = 'session.cookie_domain'")
        .execute(&state.pool)
        .await
        .expect("clear cookie domain");
    common::delete_user(&state.pool, id).await;
}
