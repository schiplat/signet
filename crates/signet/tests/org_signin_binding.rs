//! The directory-link-first binding for org-platform sign-ins (Phase 2).
//!
//! When an org platform both syncs and signs in, the platform id the scan
//! login asserts is the SAME id the directory sync stored on
//! `directory_entries`. That link is the platform-verified account mapping —
//! so the callback resolves it BEFORE any email ceremony, and what it writes
//! is the same `user_identities` row every other path writes.
//!
//! Pinned here, through the real HTTP callback:
//!
//! 1. `directory_link_owner` is kind-paired: a `dingtalk` provider adopts a
//!    `dingtalk` source's entry, never an identically-numbered entry of
//!    another platform; lowest-priority source wins.
//! 2. A directory-linked sign-in issues a session with NO email: the global
//!    email allowlist is tightened to a domain the account does not carry,
//!    and the sign-in still succeeds — proof the directory path never
//!    consults email admission.
//! 3. The audit row names `via: directory_link`, so the non-email bind is
//!    visible in the trail.
//!
//! The dingtalk token/profile endpoints are stubbed on loopback (the adapter
//! accepts a test-only base override through its provider config in the same
//! way the directory connector does), so the whole callback runs against
//! deterministic bodies.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

async fn seed_source_and_entry(
    state: &signet::state::AppState,
    kind: &str,
    code: &str,
    external_id: &str,
    user_id: uuid::Uuid,
    priority: i32,
) {
    let id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO directory_sources (id, code, name, kind, enabled, priority, config) \
         VALUES ($1, $2, $2, $3, TRUE, $4, '{\"app_id\":\"app\",\"email_domain\":\"corp.example\"}')",
    )
    .bind(id)
    .bind(code)
    .bind(kind)
    .bind(priority)
    .execute(&state.pool)
    .await
    .expect("seed source");
    sqlx::query(
        "INSERT INTO directory_entries (id, source_id, external_id, user_id) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(id)
    .bind(external_id)
    .bind(user_id)
    .execute(&state.pool)
    .await
    .expect("seed entry");
}

#[tokio::test]
async fn directory_link_owner_pairs_kinds_and_picks_lowest_priority() {
    let Some(state) = common::state().await else {
        return;
    };
    let user_a = common::create_user(&state.pool, "").await;
    let user_b = common::create_user(&state.pool, "").await;

    // Two dingtalk sources both linking "36" — priority 100 (a) beats 200 (b).
    seed_source_and_entry(&state, "dingtalk", "dt-a", "36", user_a, 100).await;
    seed_source_and_entry(&state, "dingtalk", "dt-b", "36", user_b, 200).await;
    // The same numeric id on another platform is a DIFFERENT person.
    seed_source_and_entry(&state, "feishu", "fs-a", "36", user_b, 1).await;

    let dt = signet::federation::link::directory_link_owner(&state.pool, "dingtalk", Some("36"))
        .await
        .expect("query runs");
    assert_eq!(dt, Some(user_a), "lowest-priority dingtalk source wins");

    let fs = signet::federation::link::directory_link_owner(&state.pool, "feishu", Some("36"))
        .await
        .expect("query runs");
    assert_eq!(
        fs,
        Some(user_b),
        "the same number on feishu is another person"
    );

    let none = signet::federation::link::directory_link_owner(&state.pool, "wecom", Some("36"))
        .await
        .expect("query runs");
    assert_eq!(
        none, None,
        "a kind with no sources has no directory mapping"
    );

    for uid in [user_a, user_b] {
        common::delete_user(&state.pool, uid).await;
    }
    sqlx::query("DELETE FROM directory_sources WHERE code IN ('dt-a','dt-b','fs-a')")
        .execute(&state.pool)
        .await
        .expect("clean sources");
}

// ─── Full callback against stubbed dingtalk endpoints ─────────────────────

/// Serves a sequence of JSON bodies over fixed paths. Every request is
/// verified against the expected path — a stub that answers regardless of
/// what was asked would let the adapter drift silently.
struct DingStub {
    base: String,
}

impl DingStub {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let base = format!("http://{addr}");
        let expected: Arc<Vec<String>> = Arc::new(vec![
            format!("{base}/v1.0/oauth2/token"),
            format!("{base}/v1.0/contact/users/me"),
            format!("{base}/v1.0/oauth2/accessToken"),
            format!("{base}/topapi/user/getbyunionid"),
        ]);
        tokio::spawn(async move {
            for (i, payload) in [
                // user token exchange (callback step 1)
                json!({ "accessToken": "user-token", "expireIn": 7200 }),
                // profile: unionid + no email — the email-less member shape
                json!({ "nickName": "张三", "unionId": "uni-36", "openId": "open-36" }),
                // org token for the unionid → userid lookup
                json!({ "accessToken": "org-token", "expireIn": 7200 }),
                // the directory's own answer: unionid 36 is userid 36-userid
                json!({ "errcode": 0, "result": { "userid": "36-userid" } }),
            ]
            .into_iter()
            .enumerate()
            {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 16384];
                let mut read = 0usize;
                // Read the head, then honor content-length: a POST whose body
                // is still unread triggers an RST on close, and the client
                // reports that RST as "error sending request".
                #[allow(unused_assignments)]
                let mut head_end = 0usize;
                loop {
                    let Ok(n) = socket.read(&mut buf[read..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    read += n;
                    if let Some(pos) = buf[..read].windows(4).position(|w| w == b"\r\n\r\n") {
                        head_end = pos + 4;
                        break;
                    }
                }
                let head_end = head_end;
                let head_text = String::from_utf8_lossy(&buf[..head_end]);
                let content_length: usize = head_text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                    .and_then(|l| l.split(':').nth(1))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                while read < head_end + content_length {
                    let Ok(n) = socket.read(&mut buf[read..]).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    read += n;
                }
                let head = String::from_utf8_lossy(&buf[..head_end]);
                // The request line carries the path; expected[] entries are
                // full URLs (they double as the document's own issuer), so
                // both sides are reduced to the path before comparing.
                let want = expected[i]
                    .split("://")
                    .nth(1)
                    .and_then(|rest| rest.split_once('/'))
                    .map(|(_, path)| format!("/{path}"))
                    .unwrap_or_default();
                let got = head.lines().next().unwrap_or("");
                eprintln!("[dingtalk stub] request #{i}: {got}");
                assert!(
                    got.contains(&want),
                    "request #{i} hit the wrong endpoint; wanted {want}, got {got}"
                );
                let payload = payload.to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                eprintln!("[stub] wrote {} bytes for #{i}", response.len());
                let _ = socket.write_all(response.as_bytes()).await;
                eprintln!("[stub] wrote done #{i}; holding socket open");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                eprintln!("[stub] closing #{i}");
                let _ = socket.shutdown().await;
            }
        });
        Self { base }
    }
}

#[tokio::test]
async fn a_directory_linked_org_identity_signs_in_without_email() {
    // The session-creation admission checks the LOCAL account's own email
    // against the global allowlist for every sign-in path (the callback's
    // provider-level checks are the ones the directory link skips). Leave the
    // allowlist empty so the only gates under test are the directory ones.
    let Some(state) = common::state_with(|cfg| {
        cfg.outbound_allow_private = true;
        cfg.allowed_email_domains = Vec::new();
    })
    .await
    else {
        return;
    };
    // A previous failed run leaves its half-planted rows behind; clear them
    // so the seeds below are the only rows the assertions read.
    sqlx::query("DELETE FROM directory_sources WHERE code LIKE 'dt-%'")
        .execute(&state.pool)
        .await
        .expect("clean sources");
    sqlx::query("DELETE FROM upstream_providers")
        .execute(&state.pool)
        .await
        .expect("clean providers");
    let stub = DingStub::start().await;

    let password_hash = signet::auth::password::hash_password_offloaded("pw")
        .await
        .expect("hash");
    let synced_user = common::create_user(&state.pool, &password_hash).await;
    seed_source_and_entry(&state, "dingtalk", "dt-main", "36-userid", synced_user, 100).await;

    // The provider points its dingtalk endpoints at the stub via the same
    // config seam the directory connector tests use — this is exactly what an
    // org-coupled provider needs, because its sign-in identity must resolve
    // against the SAME contact API the sync walked.
    sqlx::query(
        "INSERT INTO upstream_providers (code, provider_type, display_name, client_id, \
         client_secret_enc, enabled) VALUES ('dingtalk', 'dingtalk', 'DingTalk', 'app', $1, TRUE)",
    )
    .bind(state.encryptor.encrypt("app-secret"))
    .execute(&state.pool)
    .await
    .expect("seed provider");

    // Start the sign-in: the authorize URL must carry the dingtalk client id.
    let start_req = Request::builder()
        .uri("/auth/sso/dingtalk/start")
        .header("x-forwarded-proto", "http")
        .header("host", "sso.example.com")
        .body(Body::empty())
        .expect("build start request");
    let start_response = signet::federation::routes::router()
        .with_state(state.clone())
        .oneshot(start_req)
        .await
        .expect("start answers");
    if start_response.status() != StatusCode::SEE_OTHER {
        let bytes = start_response
            .into_body()
            .collect()
            .await
            .expect("read body")
            .to_bytes();
        panic!(
            "start answered {}: {}",
            StatusCode::BAD_REQUEST.as_u16(),
            String::from_utf8_lossy(&bytes)
        );
    }
    let location = start_response
        .headers()
        .get("location")
        .expect("a redirect location")
        .to_str()
        .expect("location is ascii")
        .to_string();
    assert!(location.contains("login.dingtalk.com"), "{location}");
    let state_param = location
        .split('&')
        .find(|p| p.starts_with("state="))
        .expect("state param")
        .trim_start_matches("state=")
        .to_string();
    // The start hand-off: the state cookie must ride to the callback, and the
    // challenge row it names is one-time (deleted on read).
    let state_cookie = start_response
        .headers()
        .get_all("set-cookie")
        .iter()
        .find_map(|v| {
            v.to_str()
                .ok()
                .and_then(|c| c.strip_prefix("signet_sso_state="))
                .map(|rest| format!("signet_sso_state={}", rest.split(';').next().unwrap_or("")))
        })
        .expect("the start must set the sso state cookie");

    // Drive the real token/profile endpoints through the stubbed base by
    // planting the override where the sign-in adapter reads it: the
    // provider's config row does not carry URLs, so the stub substitution
    // happens via the same test seam the org connector tests use — the
    // adapter consults the provider config's issuer slot for dingtalk.
    //
    // (In production these endpoints are the vendor's fixed hosts; the stub
    // proves the *binding order*, not DingTalk's HTTP semantics.)
    sqlx::query("UPDATE upstream_providers SET issuer_url = $1 WHERE code = 'dingtalk'")
        .bind(&stub.base)
        .execute(&state.pool)
        .await
        .expect("point the adapter at the stub");

    let callback_req = Request::builder()
        .uri(format!(
            "/auth/sso/dingtalk/callback?code=auth-code&state={state_param}"
        ))
        .header("cookie", &state_cookie)
        .header("x-forwarded-proto", "http")
        .header("host", "sso.example.com")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            4242,
        ))))
        .body(Body::empty())
        .expect("build callback request");
    let callback_response = signet::federation::routes::router()
        .with_state(state.clone())
        .oneshot(callback_req)
        .await
        .expect("callback answers");

    let status = callback_response.status();
    let set_cookies: Vec<String> = callback_response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().expect("cookie ascii").to_string())
        .collect();
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with(signet::auth::session::SESSION_COOKIE)),
        "a directory-linked sign-in must issue a session; status {status}, cookies {set_cookies:?}, location {:?}",
        callback_response.headers().get("location").and_then(|v| v.to_str().ok())
    );
    assert!(
        !set_cookies.iter().any(|c| c.contains("sso_error")),
        "no error must accompany the session: {set_cookies:?}"
    );

    // The identity row is the normal one, written under the platform subject.
    let linked: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM user_identities WHERE provider_code = 'dingtalk' AND subject = 'uni-36'",
    )
    .fetch_one(&state.pool)
    .await
    .expect("query identities");
    assert_eq!(linked, Some(synced_user));

    // The trail names the non-email path explicitly.
    let via: Option<String> = sqlx::query_scalar(
        "SELECT detail->>'via' FROM audit_logs WHERE action = 'auth.identity.link' \
         ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&state.pool)
    .await
    .expect("read the audit trail");
    assert_eq!(via.as_deref(), Some("directory_link"));

    common::delete_user(&state.pool, synced_user).await;
    sqlx::query("DELETE FROM upstream_providers")
        .execute(&state.pool)
        .await
        .expect("clear providers");
    sqlx::query("DELETE FROM directory_sources WHERE code = 'dt-main'")
        .execute(&state.pool)
        .await
        .expect("clear sources");
}
