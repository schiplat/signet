//! Incremental directory pulls (§7.4): a source configured with an
//! updated-since watermark reads a delta instead of walking the whole
//! directory.
//!
//! The contract pinned here:
//!
//! * the first run of a source has no watermark to measure from, so it pulls
//!   the full roster (`mode: full`) and sends no parameter;
//! * once a run has succeeded, the next run sends the configured parameter
//!   (`updatedSince=<RFC3339>`), reports `mode: incremental`, and — crucially
//!   — does **not** treat "absent from the delta" as "left the company": a
//!   user missing from the delta stays enabled;
//! * when the upstream refuses the parameter (an endpoint that does not
//!   implement it answers 500), the run falls back to a full pull
//!   (`mode: full`, `incremental_fallback: true`) and reconciles like any
//!   full run — an entry absent from the fallback roster is disabled;
//! * the pure pieces are pinned too: the LDAP filter composition, the
//!   GeneralizedTime spelling, the URL assembly, and the config validation
//!   that refuses an empty attribute/parameter name.

mod common;

use serde_json::{json, Value};
use signet::directory::engine::{self, SyncOptions, Trigger};
use signet::directory::ldap::{incremental_user_filter, ldap_timestamp};
use signet::directory::source::{HttpJsonConfig, SourceConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

// ─── Pure pieces ──────────────────────────────────────────────────────────

#[test]
fn the_ldap_incremental_filter_ands_the_change_clause() {
    // A single-clause base filter.
    assert_eq!(
        incremental_user_filter("(objectClass=person)", "modifyTimestamp", "20261222000000Z"),
        "(&(objectClass=person)(modifyTimestamp>=20261222000000Z))"
    );
    // A base that is already a list keeps working: `&` of two filters.
    assert_eq!(
        incremental_user_filter(
            "(&(objectClass=person)(mail=*))",
            "whenChanged",
            "20261222120000Z"
        ),
        "(&(&(objectClass=person)(mail=*))(whenChanged>=20261222120000Z))"
    );
}

#[test]
fn the_watermark_renders_as_generalized_time() {
    use chrono::TimeZone;
    let at = chrono::Utc.with_ymd_and_hms(2026, 12, 22, 9, 5, 7).unwrap();
    assert_eq!(ldap_timestamp(at), "20261222090507Z");
}

#[test]
fn the_updated_since_parameter_rides_on_every_page_url() {
    let cfg = HttpJsonConfig::parse(&json!({
        "url": "https://dir.example.com/users",
        "users_path": "users",
        "external_id_path": "id",
        "email_path": "email",
        "updated_since_param": "updatedSince",
    }))
    .expect("config");

    let url =
        signet::directory::http_json::page_url(&cfg, &None, 1, Some("2026-12-22T09:05:07+00:00"))
            .expect("url");
    let query = url.query().expect("query string");
    assert!(
        query.contains("updatedSince="),
        "the watermark must be sent: {query}"
    );

    // A full pull (no watermark) sends nothing: the parameter is only for a
    // delta the source can actually justify.
    let url = signet::directory::http_json::page_url(&cfg, &None, 1, None).expect("url");
    assert!(url.query().is_none(), "a full pull must not send the param");
}

#[test]
fn an_empty_incremental_setting_is_refused_rather_than_half_configured() {
    let ldap = SourceConfig::parse(
        "ldap",
        &json!({
            "url": "ldaps://dir.example.com",
            "bind_dn": "cn=svc",
            "base_dn": "dc=example,dc=com",
            "username_attribute": "uid",
            "external_id_attribute": "entryUUID",
            "incremental_attribute": "  ",
        }),
    )
    .unwrap_err();
    assert!(ldap.to_string().contains("incremental_attribute"), "{ldap}");

    let http = SourceConfig::parse(
        "http_json",
        &json!({
            "url": "https://dir.example.com/users",
            "users_path": "users",
            "external_id_path": "id",
            "email_path": "email",
            "updated_since_param": "",
        }),
    )
    .unwrap_err();
    assert!(http.to_string().contains("updated_since_param"), "{http}");
}

// ─── End-to-end through the engine ────────────────────────────────────────

/// One configured source, a loopback upstream that answers each request in
/// order, and the assertions that pin the delta contract.
#[tokio::test]
async fn an_incremental_run_sends_the_watermark_and_never_disables_from_a_delta() {
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    let full = json!({"data": {"users": [
        {"id": "u1", "email": "u1@incr.test", "login": "u1", "name": "One"},
        {"id": "u2", "email": "u2@incr.test", "login": "u2", "name": "Two"},
    ]}});
    let delta = json!({"data": {"users": [
        // Only u1 changed since the last run; u2's absence must not read as
        // "u2 left the company".
        {"id": "u1", "email": "u1@incr.test", "login": "u1", "name": "One Renamed"},
    ]}});
    // Run 3's fallback roster deliberately drops u2: once the run is a real
    // full pull, absence is evidence again.
    // u1 carries a change so the run is not read as "every entry skipped"
    // (an unchanged entry counts as skipped, and one skipped entry with one
    // disable is exactly the all-skipped breaker's signature).
    let fallback_roster = json!({"data": {"users": [
        {"id": "u1", "email": "u1@incr.test", "login": "u1", "name": "One After Fallback"},
    ]}});
    let server = TestServer::start(vec![
        // Run 1 — no watermark yet: full pull.
        Ok(full),
        // Run 2 — delta pull.
        Ok(delta),
        // Run 3 — the upstream refuses the parameter; the retry (full) comes
        // from a roster without u2, so u2 is disabled for real this time.
        Err(500),
        Ok(fallback_roster),
    ])
    .await;
    let source = create_incremental_source(&state.pool, &server.url()).await;

    common::scoped(state, source.clone(), |state, source| async move {
        // ── Run 1: no watermark, full pull, no parameter sent. ──────────
        let first = engine::run_source(
            &state,
            &source.code,
            Trigger::Manual,
            None,
            &SyncOptions::default(),
        )
        .await
        .expect("run 1");
        assert_eq!(first.mode, "full", "the first run has no watermark");
        assert_eq!(first.counts.created, 2, "changes: {:#?}", first.changes);
        let paths = server.requested_paths().await;
        assert_eq!(paths.len(), 1, "one request so far: {paths:?}");
        assert!(
            !paths[0].contains("updatedSince="),
            "a full pull must not send the parameter: {paths:?}"
        );

        // ── Run 2: delta pull — parameter sent, u2 must survive. ────────
        let second = engine::run_source(
            &state,
            &source.code,
            Trigger::Manual,
            None,
            &SyncOptions::default(),
        )
        .await
        .expect("run 2");
        assert_eq!(second.mode, "incremental", "run 2 has a watermark");
        assert!(!second.reconciled, "a delta says nothing about who left");
        assert_eq!(
            second.counts.updated, 1,
            "u1 changed upstream: {:#?}",
            second.changes
        );
        assert_eq!(second.counts.disabled, 0, "a delta never disables");
        let paths = server.requested_paths().await;
        assert!(
            paths[1].contains("updatedSince="),
            "run 2 must send the watermark: {paths:?}"
        );
        let u2 = common::email_for_link(&state.pool, source.id, "u2")
            .await
            .expect("u2 is linked");
        let (status, directory_disabled): (String, bool) =
            sqlx::query_as("SELECT status, directory_disabled FROM users WHERE email = $1")
                .bind(&u2)
                .fetch_one(&state.pool)
                .await
                .expect("u2 row");
        assert_eq!(
            (status.as_str(), directory_disabled),
            ("active", false),
            "absent from the delta is not absent from the company"
        );
        let detail = last_run_detail(&state.pool, source.id).await;
        assert_eq!(detail["mode"], json!("incremental"), "{detail}");
        assert_eq!(detail["incremental_fallback"], json!(false), "{detail}");
        assert!(detail["watermark"].is_string(), "{detail}");

        // ── Run 3: the upstream refuses the parameter → full fallback. ──
        let third = engine::run_source(
            &state,
            &source.code,
            Trigger::Manual,
            None,
            &SyncOptions::default(),
        )
        .await
        .expect("run 3 falls back to a full pull");
        assert_eq!(
            third.mode, "full",
            "the fallback is a full pull: {third:#?}"
        );
        assert!(third.reconciled, "the fallback read the whole roster");
        let paths = server.requested_paths().await;
        assert_eq!(paths.len(), 4, "refused delta + fallback retry: {paths:?}");
        assert!(
            paths[2].contains("updatedSince="),
            "run 3 first tried the delta: {paths:?}"
        );
        assert!(
            !paths[3].contains("updatedSince="),
            "the retry must be a full pull: {paths:?}"
        );
        // The fallback roster no longer lists u2, so this disable is real.
        let (status, directory_disabled): (String, bool) =
            sqlx::query_as("SELECT status, directory_disabled FROM users WHERE email = $1")
                .bind(&u2)
                .fetch_one(&state.pool)
                .await
                .expect("u2 row");
        assert!(directory_disabled, "absent from a full pull is real");
        assert_eq!(status.as_str(), "disabled");
        let detail = last_run_detail(&state.pool, source.id).await;
        assert_eq!(detail["mode"], json!("full"), "{detail}");
        assert_eq!(detail["incremental_fallback"], json!(true), "{detail}");
    })
    .await;
}

/// Inserts an http_json source configured for incremental pulls.
async fn create_incremental_source(
    pool: &sqlx::PgPool,
    url: &str,
) -> signet::directory::source::SourceRow {
    let code = format!("it-inc-{}", Uuid::new_v4().simple());
    let config = serde_json::json!({
        "url": url,
        "users_path": "data.users",
        "external_id_path": "id",
        "email_path": "email",
        "username_path": "login",
        "display_name_path": "name",
        "groups_path": "groups",
        "updated_since_param": "updatedSince",
    });
    sqlx::query(
        r#"
        INSERT INTO directory_sources
            (id, code, name, kind, enabled, priority, config, sync_groups)
        VALUES ($1, $2, $2, 'http_json', TRUE, 100, $3, TRUE)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(&code)
    .bind(&config)
    .execute(pool)
    .await
    .expect("insert incremental source");

    signet::directory::source::get_by_code(pool, &code)
        .await
        .expect("load the source that was just inserted")
}

/// The `stats` blob of the source's newest run row (the fetch mode lands there).
async fn last_run_detail(pool: &sqlx::PgPool, source_id: uuid::Uuid) -> Value {
    sqlx::query_scalar::<_, Value>(
        "SELECT stats FROM directory_sync_runs WHERE source_id = $1 \
         ORDER BY started_at DESC LIMIT 1",
    )
    .bind(source_id)
    .fetch_one(pool)
    .await
    .expect("the newest run row")
}

// ─── Test server ──────────────────────────────────────────────────────────

type Response = Result<Value, u16>;

/// A minimal single-purpose HTTP/1.1 responder: each entry in `responses` is
/// served once, in order, and the request line is recorded. Extra requests
/// get a 404.
struct TestServer {
    addr: SocketAddr,
    requests: Arc<tokio::sync::Mutex<Vec<String>>>,
}

impl TestServer {
    async fn start(responses: Vec<Response>) -> Self {
        let requests = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let seen = requests.clone();
        tokio::spawn(async move {
            for response in responses {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let Ok(request) = read_request(&mut socket).await else {
                    return;
                };
                seen.lock().await.push(request);
                let (status, payload) = match response {
                    Ok(body) => (200, body.to_string()),
                    Err(code) => (code, "no secrets here".to_string()),
                };
                let http = format!(
                    "HTTP/1.1 {status} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    if status == 200 { "OK" } else { "Internal Server Error" },
                    payload.len(),
                    payload
                );
                let _ = socket.write_all(http.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        Self { addr, requests }
    }

    fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    async fn requested_paths(&self) -> Vec<String> {
        self.requests.lock().await.clone()
    }
}

/// Reads one request head, ignoring the body (these are GETs).
async fn read_request(socket: &mut tokio::net::TcpStream) -> std::io::Result<String> {
    let mut buf = vec![0u8; 4096];
    let mut read = 0usize;
    let mut head_end = None;
    while head_end.is_none() {
        let n = socket.read(&mut buf[read..]).await?;
        if n == 0 {
            break;
        }
        read += n;
        head_end = buf[..read]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4);
        if read == buf.len() {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf[..head_end.unwrap_or(read)]).to_string();
    Ok(head
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string())
}
