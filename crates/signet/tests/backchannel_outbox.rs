//! Back-channel logout rides the durable outbox: a rejected delivery is
//! retried with backoff (a fresh logout token per attempt), and a successful
//! one is removed. Previously the notification was fire-and-forget and a
//! single receiver blip or process restart lost it for good.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use axum::extract::Form;
use axum::http::StatusCode;
use axum::Router;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// A stub RP whose `/backchannel` fails the first `fail_first` calls (500)
/// and succeeds afterwards. Records every logout token it sees.
async fn start_stub(fail_first: usize) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the RP stub");
    let addr = listener.local_addr().expect("stub address");
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let stub_calls = Arc::clone(&calls);
    let stub_received = Arc::clone(&received);
    let stub = Router::new().route(
        "/backchannel",
        axum::routing::post(move |Form(form): Form<HashMap<String, String>>| {
            let received = Arc::clone(&stub_received);
            let calls = Arc::clone(&stub_calls);
            async move {
                if let Some(token) = form.get("logout_token") {
                    received.lock().expect("stub lock").push(token.clone());
                }
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if n < fail_first {
                    StatusCode::INTERNAL_SERVER_ERROR
                } else {
                    StatusCode::OK
                }
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, stub).await.expect("stub serves");
    });
    (format!("http://{addr}/backchannel"), received)
}

async fn insert_client_and_grant(state: &signet::state::AppState, uri: &str, user: Uuid) -> String {
    let client_id = format!("bc-outbox-{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO client_apps \
             (id, client_id, client_secret_hash, redirect_uris, \
              backchannel_logout_uri, ip_allowlist_enabled) \
         VALUES ($1, $2, 'test', ARRAY['http://localhost/cb'], $3, FALSE)",
    )
    .bind(Uuid::new_v4())
    .bind(&client_id)
    .bind(uri)
    .execute(&state.pool)
    .await
    .expect("insert the RP client");
    sqlx::query(
        "INSERT INTO oauth_consents (id, user_id, client_id, scopes) \
         VALUES ($1, $2, $3, 'openid')",
    )
    .bind(Uuid::new_v4())
    .bind(user)
    .bind(&client_id)
    .execute(&state.pool)
    .await
    .expect("grant the client");
    client_id
}

fn decode_payload(token: &str) -> Value {
    use base64::Engine;
    let mut parts = token.split('.');
    let _ = parts.next();
    let payload = parts.next().expect("payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("decode payload");
    serde_json::from_slice(&bytes).expect("parse payload")
}

/// A failed delivery is retried on the next pass with a fresh token, and the
/// outbox row is only removed once the RP accepts.
#[tokio::test]
async fn a_failed_backchannel_logout_is_retried_until_delivered() {
    let Some(state) = common::state_with(|cfg| cfg.outbound_allow_private = true).await else {
        return;
    };
    let (uri, received) = start_stub(1).await;
    let user = common::create_user(&state.pool, "").await;
    let client_id = insert_client_and_grant(&state, &uri, user).await;

    signet::oidc::fire_backchannel_logout(&state, user).await;

    let queued: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM outbox WHERE kind = 'backchannel' \
         AND payload->>'client_id' = $1",
    )
    .bind(&client_id)
    .fetch_one(&state.pool)
    .await
    .expect("count queued backchannel rows");
    assert_eq!(queued, 1, "the notification is enqueued durably");

    let row_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM outbox WHERE kind = 'backchannel' \
         AND payload->>'client_id' = $1",
    )
    .bind(&client_id)
    .fetch_one(&state.pool)
    .await
    .expect("read the queued row id");

    // First pass: the stub answers 500; the row survives with attempts = 1
    // and is pushed out of the due window.
    assert!(signet::outbox::deliver_row_by_id(&state, row_id)
        .await
        .expect("first delivery pass"));
    let (attempts, last_error): (i32, Option<String>) = sqlx::query_as(
        "SELECT attempts, last_error FROM outbox WHERE kind = 'backchannel' \
         AND payload->>'client_id' = $1",
    )
    .bind(&client_id)
    .fetch_one(&state.pool)
    .await
    .expect("read the surviving row");
    assert_eq!(attempts, 1, "one failed attempt recorded");
    assert!(
        last_error.is_some(),
        "the failure is recorded for the operator: {last_error:?}"
    );

    // Make the row due again (backoff is minute-scale) and run a second pass:
    // the stub now accepts.
    sqlx::query(
        "UPDATE outbox SET next_attempt_at = NOW() - INTERVAL '1 second' \
         WHERE kind = 'backchannel' AND payload->>'client_id' = $1",
    )
    .bind(&client_id)
    .execute(&state.pool)
    .await
    .expect("make the row due");
    assert!(signet::outbox::deliver_row_by_id(&state, row_id)
        .await
        .expect("second delivery pass"));

    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM outbox WHERE kind = 'backchannel' \
         AND payload->>'client_id' = $1",
    )
    .bind(&client_id)
    .fetch_one(&state.pool)
    .await
    .expect("count remaining rows");
    assert_eq!(remaining, 0, "a delivered notification is removed");

    let tokens = received.lock().expect("stub lock").clone();
    assert_eq!(tokens.len(), 2, "delivered once per attempt");
    let first = decode_payload(&tokens[0]);
    let second = decode_payload(&tokens[1]);
    assert_eq!(first["aud"], second["aud"]);
    assert_eq!(first["aud"], client_id);
    assert_ne!(
        first["jti"], second["jti"],
        "each attempt carries a fresh token"
    );
    assert!(
        second["events"]
            .get("http://schemas.openid.net/event/backchannel-logout")
            .is_some(),
        "the back-channel-logout event member is present: {:?}",
        second["events"]
    );

    sqlx::query("DELETE FROM outbox WHERE kind = 'backchannel' AND payload->>'client_id' = $1")
        .bind(&client_id)
        .execute(&state.pool)
        .await
        .expect("clean up outbox rows");
    sqlx::query("DELETE FROM client_apps WHERE client_id = $1")
        .bind(&client_id)
        .execute(&state.pool)
        .await
        .expect("remove the RP client");
    common::delete_user(&state.pool, user).await;
}
