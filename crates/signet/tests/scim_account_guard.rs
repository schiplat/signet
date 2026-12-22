//! SCIM provisions users; it does not confer Signet administration.
//!
//! `PUT /scim/v2/Users/{id}` rewrites the login address of whichever account
//! the path names — `find_user` matches an administrator like anyone else — and
//! a password reset follows the address. Three requests took the bearer token
//! from "pushes users" to "signs in as the administrator": `PUT` the admin's
//! `emails` to an address the token holder reads, request a reset for it,
//! confirm. Two lines close it: a staff account is outside SCIM's authority
//! unless SCIM provisioned it, and a reset is refused for any account SCIM
//! manages.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use signet::state::AppState;
use tower::ServiceExt;
use uuid::Uuid;

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

async fn scim_call(
    router: &axum::Router,
    token: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(match body {
                    Some(json) => Body::from(json.to_string()),
                    None => Body::empty(),
                })
                .expect("build the request"),
        )
        .await
        .expect("the SCIM router must answer");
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

/// A local account with the given role, as an administrator creates it.
/// Returns its id and address.
async fn local_user(state: &AppState, role: &str) -> (Uuid, String) {
    let id = common::create_user(&state.pool, "").await;
    sqlx::query("UPDATE users SET role = $2 WHERE id = $1")
        .bind(id)
        .bind(role)
        .execute(&state.pool)
        .await
        .expect("set the role");
    let email = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await
        .expect("read the address");
    (id, email)
}

/// `(email, status, scim_managed)` as stored.
async fn account(state: &AppState, id: Uuid) -> (String, String, bool) {
    sqlx::query_as("SELECT email, status, scim_managed FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await
        .expect("read the account")
}

/// An address inside the domain every test list admits, so a leftover
/// allowlist row cannot refuse the write for the wrong reason.
fn fresh_address() -> String {
    format!("hijack-{}@login.test", Uuid::new_v4().simple())
}

fn put_body(email: &str) -> Value {
    json!({
        "schemas": [USER_SCHEMA],
        "userName": format!("scim-{}", Uuid::new_v4().simple()),
        "displayName": "Renamed",
        "active": true,
        "emails": [{ "value": email, "primary": true }],
    })
}

fn deactivate() -> Value {
    json!({
        "schemas": [PATCH_SCHEMA],
        "Operations": [{ "op": "replace", "path": "active", "value": false }]
    })
}

#[tokio::test]
async fn scim_cannot_rewrite_a_staff_account_it_did_not_provision() {
    let Some(state) = common::state().await else {
        return;
    };
    let (admin, admin_email) = local_user(&state, "admin").await;
    let (manager, manager_email) = local_user(&state, "manager").await;
    let (member, member_email) = local_user(&state, "member").await;

    common::with_scim_token(state.clone(), move |state, token| async move {
        let router = common::scim_router(&state);

        for (id, email) in [(admin, admin_email), (manager, manager_email)] {
            let before = account(&state, id).await;
            let takeover = fresh_address();

            // The first step of the takeover: re-point the login address.
            let (status, body) = scim_call(
                &router,
                &token,
                "PUT",
                &format!("/scim/v2/Users/{email}"),
                Some(put_body(&takeover)),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(
                body["error"].as_str().unwrap().contains("staff account"),
                "{body}"
            );
            // Deactivating and deleting are staff-account writes too.
            for (method, body) in [("PATCH", Some(deactivate())), ("DELETE", None)] {
                let (status, body) = scim_call(
                    &router,
                    &token,
                    method,
                    &format!("/scim/v2/Users/{email}"),
                    body,
                )
                .await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            }
            assert_eq!(account(&state, id).await, before, "nothing moved");
        }

        // Control: adopting a plain local account is what a push does when an
        // IdP starts managing it, and that must keep working.
        let takeover = fresh_address();
        let (status, body) = scim_call(
            &router,
            &token,
            "PUT",
            &format!("/scim/v2/Users/{member_email}"),
            Some(put_body(&takeover)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            account(&state, member).await,
            (takeover, "active".to_string(), true)
        );

        for id in [admin, manager, member] {
            common::delete_user(&state.pool, id).await;
        }
    })
    .await;
}

/// The point of the staff rule is the takeover, not offboarding: an account
/// SCIM provisioned and Signet later promoted must still be disableable by the
/// upstream that owns it.
#[tokio::test]
async fn a_scim_provisioned_account_stays_writable_after_promotion() {
    let Some(state) = common::state().await else {
        return;
    };
    let name = format!("promoted-{}", Uuid::new_v4().simple());

    common::with_scim_token(state.clone(), move |state, token| async move {
        let router = common::scim_router(&state);
        let email = format!("{name}@login.test");
        let created = json!({
            "schemas": [USER_SCHEMA],
            "userName": name,
            "displayName": "Promoted",
            "emails": [{ "value": email, "primary": true }],
        });
        let (status, body) =
            scim_call(&router, &token, "POST", "/scim/v2/Users", Some(created)).await;
        assert!(status.is_success(), "{body}");
        let id = Uuid::parse_str(body["id"].as_str().expect("the new id")).expect("a uuid");

        sqlx::query("UPDATE users SET role = 'manager' WHERE id = $1")
            .bind(id)
            .execute(&state.pool)
            .await
            .expect("promote the account");

        let (status, body) = scim_call(
            &router,
            &token,
            "PATCH",
            &format!("/scim/v2/Users/{id}"),
            Some(deactivate()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(account(&state, id).await.1, "disabled");

        common::delete_user(&state.pool, id).await;
    })
    .await;
}

/// The second step of the takeover: a reset link follows whatever address an
/// account carries. For an account SCIM manages that address is the upstream's
/// to re-point, so no link is minted at all — the same rule directory-managed
/// accounts already follow.
#[tokio::test]
async fn a_password_reset_skips_scim_managed_accounts() {
    let Some(state) = common::state_with(|cfg| cfg.dev_log_links = true).await else {
        return;
    };
    let (managed, managed_email) = local_user(&state, "member").await;
    sqlx::query("UPDATE users SET scim_managed = TRUE WHERE id = $1")
        .bind(managed)
        .execute(&state.pool)
        .await
        .expect("mark the account SCIM-managed");
    let (plain, plain_email) = local_user(&state, "member").await;

    let router = signet::auth::password_reset::router().with_state(state.clone());
    let outstanding = |id: Uuid| {
        let pool = state.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("count the tokens")
        }
    };

    // Both answer the same way — the endpoint never says who exists — but only
    // the ordinary account gets a token.
    for email in [&managed_email, &plain_email] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/password-reset/request")
                    .header("content-type", "application/json")
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                        [127, 0, 0, 1],
                        4242,
                    ))))
                    .body(Body::from(json!({ "email": email }).to_string()))
                    .expect("build the request"),
            )
            .await
            .expect("the route must answer");
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(
        outstanding(managed).await,
        0,
        "no link for a SCIM-managed account"
    );
    assert_eq!(
        outstanding(plain).await,
        1,
        "the control account is reset as usual"
    );

    for id in [managed, plain] {
        common::delete_user(&state.pool, id).await;
    }
}
