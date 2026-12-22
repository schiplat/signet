//! The live probe's raw view (§13.1.4).
//!
//! The probe used to answer with the normalized entry only, which left "why did
//! my mapping resolve nothing?" unanswerable: the evidence is what the directory
//! actually calls its attributes, and that is exactly what normalization hides.
//! These tests pin down the contract of the raw view:
//!
//! 1. `http_json` returns the entry object exactly as the upstream sent it,
//!    nesting included - a transformed copy would defeat the purpose;
//! 2. an entry that cannot be normalized still returns `raw`, reported as
//!    `fetched: true, found: false` rather than as a 502 - the raw attributes
//!    are what the admin needs in order to fix the mapping;
//! 3. a source that answers with an empty listing is `fetched: false` with a
//!    200, so "wrong base DN" stays distinguishable from "directory down";
//! 4. LDAP's raw view keeps the directory's own spelling, does not trim values,
//!    and renders binary identifiers (the AD `objectGUID` case).
//!
//! The probe opens a connection under the same outbound policy as a sync, and
//! the private-target refusal is asserted here too: making the probe reachable
//! must not have opened a path around [`signet::outbound`].
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use signet::directory::ldap::RawEntry;
use signet::state::AppState;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

// ─── LDAP raw attribute rendering ─────────────────────────────────────────

/// The raw view is the one place the directory's spelling is preserved.
///
/// Lookup lowercases attribute keys, and if display did too, the attribute list
/// would show `objectclass`/`entryuuid` when the directory says `objectClass`/
/// `entryUUID` - which is precisely the mismatch an admin is trying to find. The
/// values are shown as received for the same reason: a leading space is a real
/// upstream quirk, and trimming it here would hide the thing being diagnosed.
#[test]
fn ldap_raw_attributes_keep_the_directories_spelling_and_values() {
    let guid = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    let entry = RawEntry::from_parts(
        "uid=ada,ou=people,dc=corp,dc=example".into(),
        vec![
            (
                "objectClass".into(),
                vec!["top".into(), "person".into(), "inetOrgPerson".into()],
            ),
            ("sAMAccountName".into(), vec![" ada ".into()]),
            ("mail".into(), vec!["ada@corp.example".into()]),
            // An empty value is still a value the entry carries; dropping it
            // would make the raw view disagree with the search response.
            ("description".into(), vec![String::new()]),
        ],
        vec![("objectGUID".into(), vec![guid.to_vec()])],
    );

    let raw = entry.raw_attributes();
    let names: Vec<&str> = raw.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "description",
            "mail",
            "objectClass",
            "objectGUID",
            "sAMAccountName"
        ],
        "attributes are listed sorted, spelled the way the directory spelled them"
    );

    let object_class = raw.iter().find(|a| a.name == "objectClass").unwrap();
    assert_eq!(object_class.values, vec!["top", "person", "inetOrgPerson"]);
    assert!(!object_class.binary);

    let login = raw.iter().find(|a| a.name == "sAMAccountName").unwrap();
    assert_eq!(
        login.values,
        vec![" ada "],
        "values are shown as received, not trimmed"
    );

    let object_guid = raw.iter().find(|a| a.name == "objectGUID").unwrap();
    assert!(object_guid.binary, "binary identifiers are flagged");
    assert_eq!(
        object_guid.values,
        vec![signet::directory::ldap::format_guid(&guid).unwrap()],
        "a 16-byte GUID renders as a GUID, not as base64 noise"
    );

    // Any other binary value falls back to base64 - lossless, and flagged so it
    // is not mistaken for something to type into a mapping field.
    let odd = RawEntry::from_parts(
        "cn=x".into(),
        vec![],
        vec![("jpegPhoto".into(), vec![vec![0xff, 0xd8, 0xff, 0x00]])],
    );
    let raw = odd.raw_attributes();
    assert_eq!(raw.len(), 1);
    assert!(raw[0].binary);
    assert_eq!(raw[0].values, vec!["/9j/AA=="]);
}

// ─── The probe endpoint ───────────────────────────────────────────────────

async fn probe(state: &AppState, cookie: &str, code: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(format!("/admin/directory/sources/{code}/probe"))
        .header("cookie", cookie)
        .body(Body::empty())
        .expect("build request");
    let response = common::directory_router(state)
        .oneshot(request)
        .await
        .expect("send request");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    (
        status,
        serde_json::from_slice(&body).expect("the probe answers JSON"),
    )
}

/// The raw document is the upstream entry, untouched - the normalized form sits
/// next to it, not in place of it.
#[tokio::test]
async fn the_http_json_probe_returns_the_raw_entry_beside_the_normalized_one() {
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    let entry = json!({
        "id": 42,
        "email": "Ada@Corp.Example",
        "login": "ada",
        "name": "Ada Lovelace",
        "groups": ["eng", "ops"],
        // Nesting and a field the mapping ignores: both must survive verbatim,
        // because the raw view exists to show what the mapping did *not* pick.
        "profile": { "title": "Engineer", "phone": "+1 555 0100" },
        "active": true,
    });
    let server = TestServer::start(vec![json!({ "data": { "users": [entry.clone()] } })]).await;
    let source = common::create_http_json_source(&state.pool, &server.url()).await;
    let (admin_id, cookie) = common::admin_cookie(&state).await;
    let request_count = server.clone();

    common::with_user(state.clone(), admin_id, move |state, _| async move {
        common::scoped(state.clone(), source, move |state, source| async move {
            let (status, body) = probe(&state, &cookie, &source.code).await;
            assert_eq!(status, StatusCode::OK, "probe failed: {body}");
            assert_eq!(body["fetched"], json!(true));
            assert_eq!(body["found"], json!(true));
            assert_eq!(
                body["raw"], entry,
                "the raw entry must be passed through as-is"
            );
            assert_eq!(body["entry"]["external_id"], json!("42"));
            assert_eq!(body["entry"]["username"], json!("ada"));
            assert_eq!(body["entry"]["groups"], json!(["eng", "ops"]));
            assert_eq!(
                request_count.request_count().await,
                1,
                "the probe reads one page, not the whole listing"
            );
        })
        .await;
    })
    .await;
}

/// An entry whose mapping resolves nothing is the case the raw view was added
/// for: the probe must return the evidence, not a 502.
#[tokio::test]
async fn an_unmappable_entry_still_returns_its_raw_attributes() {
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    // No `id`: `to_upstream` refuses it, so the normalized side is empty.
    let entry = json!({ "email": "x@corp.example", "login": "x", "employeeNumber": "E-7" });
    let server = TestServer::start(vec![json!({ "data": { "users": [entry.clone()] } })]).await;
    let source = common::create_http_json_source(&state.pool, &server.url()).await;
    let (admin_id, cookie) = common::admin_cookie(&state).await;

    common::with_user(state.clone(), admin_id, move |state, _| async move {
        common::scoped(state.clone(), source, move |state, source| async move {
            let before: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM audit_logs WHERE action = 'directory.source.probe' \
                 AND resource_id = $1",
            )
            .bind(&source.code)
            .fetch_one(&state.pool)
            .await
            .expect("count probe audit rows");

            let (status, body) = probe(&state, &cookie, &source.code).await;
            assert_eq!(status, StatusCode::OK, "probe failed: {body}");
            assert_eq!(
                body["fetched"],
                json!(true),
                "the directory answered with an entry"
            );
            assert_eq!(body["found"], json!(false), "the mapping resolved nothing");
            assert_eq!(body["entry"], Value::Null);
            assert_eq!(
                body["raw"], entry,
                "raw attributes are exactly what is needed to fix the mapping"
            );

            // The trail records the probe even when it could not normalize; the
            // detail stays at `{found}` and never carries entry data.
            let after: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM audit_logs WHERE action = 'directory.source.probe' \
                 AND resource_id = $1",
            )
            .bind(&source.code)
            .fetch_one(&state.pool)
            .await
            .expect("count probe audit rows");
            assert_eq!(after, before + 1, "the probe must be audited");
        })
        .await;
    })
    .await;
}

/// An empty listing is an answer, not a failure: `fetched: false` with a 200.
#[tokio::test]
async fn an_empty_listing_is_reported_as_fetched_false() {
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    let server = TestServer::start(vec![json!({ "data": { "users": [] } })]).await;
    let source = common::create_http_json_source(&state.pool, &server.url()).await;
    let (admin_id, cookie) = common::admin_cookie(&state).await;

    common::with_user(state.clone(), admin_id, move |state, _| async move {
        common::scoped(state.clone(), source, move |state, source| async move {
            let (status, body) = probe(&state, &cookie, &source.code).await;
            assert_eq!(status, StatusCode::OK, "an empty listing is not an error");
            assert_eq!(body["fetched"], json!(false));
            assert_eq!(body["found"], json!(false));
            assert_eq!(body["raw"], Value::Null);
        })
        .await;
    })
    .await;
}

/// The probe reads a stored credential and a live target, so it goes through the
/// outbound guard like every other fetch - a loopback source is refused unless
/// the deployment allows private targets.
#[tokio::test]
async fn the_probe_still_refuses_private_targets() {
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = false).await else {
        return;
    };
    let server = TestServer::start(vec![json!({ "data": { "users": [] } })]).await;
    let source = common::create_http_json_source(&state.pool, &server.url()).await;
    let (admin_id, cookie) = common::admin_cookie(&state).await;

    common::with_user(state.clone(), admin_id, move |state, _| async move {
        common::scoped(state.clone(), source, move |state, source| async move {
            let (status, body) = probe(&state, &cookie, &source.code).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "a private target must be refused: {body}"
            );
            let message = body["error"].as_str().unwrap_or_default();
            assert!(
                message.contains("publicly routable"),
                "the refusal must name the policy: {message}"
            );
        })
        .await;
    })
    .await;
}

// ─── Test server ──────────────────────────────────────────────────────────

/// A minimal single-purpose HTTP/1.1 responder, mirroring the one in
/// `http_json_source.rs`: the probe needs one real body per request, and a
/// dev-dependency for that would be all cost.
struct TestServer {
    addr: SocketAddr,
    requests: Arc<tokio::sync::Mutex<Vec<String>>>,
}

impl Clone for TestServer {
    fn clone(&self) -> Self {
        Self {
            addr: self.addr,
            requests: self.requests.clone(),
        }
    }
}

impl TestServer {
    async fn start(bodies: Vec<serde_json::Value>) -> Self {
        let requests = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let seen = requests.clone();
        tokio::spawn(async move {
            for body in bodies {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let mut read = 0usize;
                loop {
                    let Ok(n) = socket.read(&mut buf[read..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    read += n;
                    if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                seen.lock()
                    .await
                    .push(String::from_utf8_lossy(&buf[..read]).to_string());
                let payload = body.to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        Self { addr, requests }
    }

    fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    async fn request_count(&self) -> usize {
        self.requests.lock().await.len()
    }
}
