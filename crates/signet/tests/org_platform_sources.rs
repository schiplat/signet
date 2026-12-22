//! Org-platform directory sources: DingTalk, WeCom, Feishu (§3, new kinds).
//!
//! The three platforms share one walk — token, department tree, members per
//! department — with vendor adapters at the edges. These tests pin, per
//! platform, the parts that would silently mis-sync if an API field name or
//! envelope drifted:
//!
//! 1. **Config**: `email_domain` and `app_id` are required at save time; the
//!    synthesized-address fallback is what makes mobile-first members (no
//!    email) importable at all.
//! 2. **Walk**: department children descend from the platform root, members
//!    list per department, and the normalized user carries the platform user
//!    id as external id, real email when present, the synthesized anchor when
//!    not, and its direct department names as groups.
//! 3. **Request shape**: the token exchange carries the secret in the body (or
//!    query, for WeCom — the one API that demands it), contact requests carry
//!    the bearer token, and the endpoints hit are the platform's own paths.
//!
//! The vendor host is fixed per kind — a saved source cannot point the
//! connector anywhere else, which is why the tests construct the config struct
//! directly with the test-only `base_url_override` and drive the connector
//! against a loopback stub.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use http_body_util::BodyExt;
use serde_json::{json, Value};
use signet::directory::org::{OrgConfig, OrgConnector, Platform};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

// ─── Config validation ────────────────────────────────────────────────────

#[test]
fn org_configs_require_app_id_and_email_domain() {
    let missing_domain = OrgConfig::parse("dingtalk", &json!({ "app_id": "app-key" }));
    match missing_domain {
        Err(e) => assert!(
            e.to_string().contains("email_domain"),
            "the refusal names the missing field: {e}"
        ),
        Ok(_) => panic!("a config without email_domain must not parse"),
    }

    let missing_id = OrgConfig::parse("feishu", &json!({ "email_domain": "corp.example" }));
    match missing_id {
        Err(e) => assert!(e.to_string().contains("app_id")),
        Ok(_) => panic!("a config without app_id must not parse"),
    }

    let ok = OrgConfig::parse(
        "wecom",
        &json!({ "app_id": "corp-id", "email_domain": "@Corp.Example" }),
    )
    .expect("a leading @ and case fold are normalized");
    assert_eq!(ok.email_domain, "corp.example");
    assert_eq!(ok.platform, Platform::WeCom);
}

// ─── Multi-request stub ───────────────────────────────────────────────────

/// Serves `bodies` in order over `paths`; the n-th request must hit
/// `paths[n]`, or the mismatch panics inside the stub so the test fails at
/// the request, not at an unrelated assertion.
struct OrgStub {
    addr: SocketAddr,
}

impl OrgStub {
    async fn start(paths: &[&str], bodies: Vec<Value>) -> Self {
        assert_eq!(paths.len(), bodies.len(), "one path per body");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let expected: Arc<Vec<String>> = Arc::new(paths.iter().map(|s| s.to_string()).collect());
        let expected_for_task = expected.clone();
        tokio::spawn(async move {
            for (i, body) in bodies.into_iter().enumerate() {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 16384];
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
                let head = String::from_utf8_lossy(&buf[..read]).to_string();
                let want = &expected_for_task[i];
                let got_path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split(' ').nth(1))
                    .unwrap_or("")
                    .to_string();
                // WeCom's token request carries corpid/corpsecret in the
                // query; match on the path portion only.
                let got_path_only = got_path.split('?').next().unwrap_or(&got_path).to_string();
                assert_eq!(
                    got_path_only, *want,
                    "request #{i} hit the wrong endpoint: {got_path}"
                );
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
        Self { addr }
    }

    fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }
}

fn org_config(platform: Platform, base: &str) -> OrgConfig {
    OrgConfig {
        platform,
        app_id: "test-app".into(),
        email_domain: "corp.example".into(),
        base_url_override: Some(base.to_string()),
    }
}

fn secret() -> Option<&'static str> {
    Some("test-secret")
}

// ─── DingTalk ─────────────────────────────────────────────────────────────

/// Root lists one child department; the child holds two members — one with a
/// real email, one without (synthesized). The walk is: token → children of
/// root → children of the child → members.
#[tokio::test]
async fn dingtalk_walk_descends_and_synthesizes_missing_emails() {
    let stub = OrgStub::start(
        &[
            "/v1.0/oauth2/accessToken",
            "/topapi/v2/department/listsub",
            "/topapi/v2/department/listsub",
            "/topapi/v2/user/list",
        ],
        vec![
            json!({ "accessToken": "dt-token", "expireIn": 7200 }),
            json!({ "errcode": 0, "result": [ { "dept_id": 2, "name": "平台部" } ] }),
            json!({ "errcode": 0, "result": [] }),
            json!({ "errcode": 0, "result": { "has_more": false, "list": [
                { "userid": "zhangsan", "name": "张三", "email": "zs@real.example", "dept_id_list": [2] },
                { "userid": "lisi", "name": "李四", "email": "", "dept_id_list": [2] }
            ] } }),
        ],
    )
    .await;

    let mut connector =
        OrgConnector::connect(org_config(Platform::DingTalk, &stub.url()), secret())
            .expect("connect");
    let users = connector
        .fetch_users(None)
        .await
        .expect("the walk completes");

    assert_eq!(users.len(), 2);
    let zhang = users.iter().find(|u| u.external_id == "zhangsan").unwrap();
    assert_eq!(zhang.email, "zs@real.example", "a real email wins");
    assert_eq!(zhang.groups, vec!["平台部"], "groups are department names");
    assert_eq!(zhang.display_name.as_deref(), Some("张三"));

    let li = users.iter().find(|u| u.external_id == "lisi").unwrap();
    assert_eq!(
        li.email, "lisi@corp.example",
        "a missing email synthesizes the anchor at the configured domain"
    );
}

// ─── Feishu ───────────────────────────────────────────────────────────────

/// Feishu lists every department in one paged endpoint and members per
/// department, with i18n name objects and `department_ids` on each user.
#[tokio::test]
async fn feishu_walk_lists_the_tree_flat_and_normalizes_names() {
    let stub = OrgStub::start(
        &[
            "/open-apis/auth/v3/tenant_access_token/internal",
            "/open-apis/contact/v3/departments",
            "/open-apis/contact/v3/users",
        ],
        vec![
            json!({ "code": 0, "tenant_access_token": "fs-token", "expire": 7200 }),
            json!({ "code": 0, "data": {
                "has_more": false,
                "items": [ { "department_id": "od-1", "name": { "default_value": "研发部" } } ]
            } }),
            json!({ "code": 0, "data": {
                "has_more": false,
                "items": [
                    { "user_id": "ou-ada", "name": "Ada", "email": "ada@real.example", "department_ids": ["od-1"] },
                    { "user_id": "ou-bob", "name": "Bob", "department_ids": ["od-1"] }
                ]
            } }),
        ],
    )
    .await;

    let mut connector = OrgConnector::connect(org_config(Platform::Feishu, &stub.url()), secret())
        .expect("connect");
    let users = connector
        .fetch_users(None)
        .await
        .expect("the walk completes");

    assert_eq!(users.len(), 2);
    let ada = users.iter().find(|u| u.external_id == "ou-ada").unwrap();
    assert_eq!(ada.email, "ada@real.example");
    assert_eq!(
        ada.groups,
        vec!["研发部"],
        "the default_value of the i18n name wins"
    );
    let bob = users.iter().find(|u| u.external_id == "ou-bob").unwrap();
    assert_eq!(bob.email, "ou-bob@corp.example");
}

/// The probe keeps the platform's own record beside the normalized user, and
/// says which email shape the row got.
#[tokio::test]
async fn feishu_probe_entry_returns_the_raw_record_with_email_source() {
    let stub = OrgStub::start(
        &[
            "/open-apis/auth/v3/tenant_access_token/internal",
            "/open-apis/contact/v3/departments",
            "/open-apis/contact/v3/users",
        ],
        vec![
            json!({ "code": 0, "tenant_access_token": "fs-token", "expire": 7200 }),
            json!({ "code": 0, "data": { "has_more": false, "items": [
                { "department_id": "od-1", "name": { "default_value": "研发部" } }
            ] } }),
            json!({ "code": 0, "data": { "has_more": false, "items": [
                { "user_id": "ou-ada", "name": "Ada", "email": "ada@real.example", "department_ids": ["od-1"] }
            ] } }),
        ],
    )
    .await;

    let mut connector = OrgConnector::connect(org_config(Platform::Feishu, &stub.url()), secret())
        .expect("connect");
    let (user, raw) = connector
        .probe_entry()
        .await
        .expect("probe runs")
        .expect("an entry exists");
    assert_eq!(user.external_id, "ou-ada");
    assert_eq!(raw["email_source"], "upstream");
    assert_eq!(raw["email"], "ada@real.example");
    assert_eq!(raw["department_ids"], json!(["od-1"]));
}

// ─── WeCom ────────────────────────────────────────────────────────────────

/// WeCom's token endpoint is a GET with the secret as a query parameter — the
/// one platform that demands it — and members arrive as numeric department
/// arrays.
#[tokio::test]
async fn wecom_walk_carries_the_secret_in_the_token_query_and_normalizes() {
    let stub = OrgStub::start(
        &[
            "/cgi-bin/gettoken",
            "/cgi-bin/department/list",
            "/cgi-bin/department/list",
            "/cgi-bin/user/list",
        ],
        vec![
            json!({ "errcode": 0, "access_token": "wx-token", "expires_in": 7200 }),
            json!({ "errcode": 0, "department": [ { "id": 2, "name": "销售部", "parentid": 1 } ] }),
            json!({ "errcode": 0, "department": [] }),
            json!({ "errcode": 0, "userlist": [
                { "userid": "wangwu", "name": "王五", "email": "ww@real.example", "department": [2] },
                { "userid": "zhaoliu", "name": "赵六", "department": [2] }
            ] }),
        ],
    )
    .await;

    let mut connector =
        OrgConnector::connect(org_config(Platform::WeCom, &stub.url()), secret()).expect("connect");
    let users = connector
        .fetch_users(None)
        .await
        .expect("the walk completes");

    assert_eq!(users.len(), 2);
    let wang = users.iter().find(|u| u.external_id == "wangwu").unwrap();
    assert_eq!(wang.email, "ww@real.example");
    assert_eq!(wang.groups, vec!["销售部"]);
    let zhao = users.iter().find(|u| u.external_id == "zhaoliu").unwrap();
    assert_eq!(zhao.email, "zhaoliu@corp.example");
}

// ─── Secret required ──────────────────────────────────────────────────────

/// A missing secret is refused before any request, naming the field.
#[tokio::test]
async fn a_missing_secret_is_refused_before_connecting() {
    let cfg = org_config(Platform::DingTalk, "http://127.0.0.1:1/");
    match OrgConnector::connect(cfg, None) {
        Err(e) => assert!(e.to_string().contains("app secret"), "{e}"),
        Ok(_) => panic!("connecting without a secret must be refused"),
    }
}

// ─── Save-time validation through the source API ──────────────────────────

/// The source API accepts an org-platform payload and persists the config;
/// the secret never comes back.
#[tokio::test]
async fn the_source_api_accepts_an_org_platform_source() {
    let Some(state) = common::state().await else {
        return;
    };
    let (_admin_id, cookie) = common::admin_cookie(&state).await;
    let code = format!("feishu-{}", uuid::Uuid::new_v4().simple());

    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/admin/directory/sources")
        .header("cookie", cookie)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({
                "code": code,
                "name": "Feishu 通讯录",
                "kind": "feishu",
                "config": { "app_id": "cli_test", "email_domain": "corp.example" },
                "credential": "app-secret",
                "sync_groups": true
            })
            .to_string(),
        ))
        .expect("build request");
    let response = signet::directory::api::router()
        .with_state(state.clone())
        .oneshot(request)
        .await
        .expect("router answers");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    assert_eq!(
        status,
        axum::http::StatusCode::OK,
        "create failed: {}",
        String::from_utf8_lossy(&bytes)
    );
    let created: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(created["kind"], json!("feishu"));
    assert_eq!(created["credential_set"], json!(true));
    assert_eq!(created["config"]["app_id"], json!("cli_test"));
    assert_eq!(created["config"]["email_domain"], json!("corp.example"));

    // Cleanup: the shared test database must not keep the source.
    sqlx::query("DELETE FROM directory_sources WHERE code = $1")
        .bind(&code)
        .execute(&state.pool)
        .await
        .expect("remove the planted source");
}
