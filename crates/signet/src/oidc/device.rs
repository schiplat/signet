//! Device Authorization Grant (RFC 8628): sign in CLI tools, TVs and
//! anything else without (or with an awkward) browser-and-redirect loop.
//!
//! The ceremony has three actors:
//!
//! * the **device** mints a pair at `POST /oauth/device/code` — a secret
//!   `device_code` for polling and a short human-friendly `user_code` for the
//!   verification page;
//! * a **signed-in person** enters that code at `/device` (the SPA) and
//!   approves or denies the request — the bind is explicit, never automatic;
//! * the **device** polls `POST /oauth/token` with its `device_code` until
//!   the answer is a token set, `authorization_pending`, `slow_down`,
//!   `expired_token` or `access_denied`.
//!
//! The security posture lives in the boring details: the `device_code` is
//! stored hashed (it is a bearer credential for the poll endpoint), the
//! `user_code` is normalized before hashing (case and dashes are display
//! sugar), polling respects the per-row interval with `slow_down` growth, and
//! the whole row dies in fifteen minutes.

use crate::crypto::util::{random_token, sha256_hex};
use crate::error::{AppError, AppResult};
use crate::models::effective_groups;
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

pub const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const DEVICE_TTL_SECS: i64 = 900;
const DEFAULT_INTERVAL_SECS: i64 = 5;
/// Codes come from an unambiguous 24-letter alphabet (`0O1IL5S` look alike on
/// the screens this feature targets), split `XXXX-XXXX` for reading aloud.
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKMPQRTUVWXY346789";
const USER_CODE_LEN: usize = 8;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/oauth/device/code", post(device_authorization))
        // The SPA endpoints live on the api_v1 prefix; this router is merged
        // into it from lib.rs. pending answers GET (a read) and confirm POST
        // (a decision).
        .route("/device/pending", get(pending).post(pending))
        .route("/device/confirm", post(confirm))
}

/// Normalizes what a human typed into the stored/looked-up form: uppercase,
/// separators dropped.
fn normalize_user_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn user_code_hash(normalized: &str) -> String {
    sha256_hex(normalized)
}

fn generate_user_code() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; USER_CODE_LEN];
    rand::thread_rng().fill_bytes(&mut bytes);
    let chars: Vec<String> = bytes
        .iter()
        .map(|b| {
            let idx = (*b as usize) % USER_CODE_ALPHABET.len();
            (USER_CODE_ALPHABET[idx] as char).to_string()
        })
        .collect();
    format!("{}-{}", chars[..4].join(""), chars[4..].join(""))
}

#[derive(Debug, Deserialize)]
struct DeviceAuthorizationBody {
    scope: Option<String>,
}

/// RFC 8628 §3.1: the device mints the ceremony. Client-authenticated like
/// the token endpoint, and only for clients registered for the device grant.
async fn device_authorization(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<DeviceAuthorizationBody>,
) -> AppResult<Json<Value>> {
    let (client_id, client_secret) =
        crate::oidc::token::resolve_client_credentials_parts(&headers, None, None)?;
    let client = crate::oidc::token::load_client(&state, &client_id).await?;
    if !crate::auth::client_secret::verify(
        &state,
        &client.client_id,
        &client_secret,
        &client.client_secret_hash,
    )
    .await?
    {
        return Err(AppError::oauth_unauthorized(
            "invalid_client",
            "invalid client credentials",
        ));
    }
    if !client.grant_types.iter().any(|g| g == DEVICE_GRANT) {
        return Err(AppError::oauth(
            "unauthorized_client",
            "client is not registered for the device grant",
        ));
    }
    let scope = crate::oidc::request_scope(body.scope.as_deref(), "")
        .map_err(|e| AppError::oauth("invalid_request", e.to_string()))?;
    for s in scope.split_whitespace() {
        if !client.scopes.iter().any(|a| a == s) {
            return Err(AppError::oauth(
                "invalid_scope",
                format!("scope not allowed for this client: {s}"),
            ));
        }
    }

    let device_code = random_token(32);
    let user_code = generate_user_code();
    sqlx::query(
        r#"
        INSERT INTO device_codes
            (id, client_id, device_code_hash, user_code_hash, scope, interval_secs, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, NOW() + make_interval(secs => $7::int))
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(&client.client_id)
    .bind(sha256_hex(&device_code))
    .bind(user_code_hash(&normalize_user_code(&user_code)))
    .bind(&scope)
    .bind(DEFAULT_INTERVAL_SECS)
    .bind(DEVICE_TTL_SECS)
    .execute(&state.pool)
    .await?;

    let base = state.public_base();
    Ok(Json(json!({
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": format!("{base}/device"),
        "verification_uri_complete": format!(
            "{base}/device?user_code={}",
            urlencoding::encode(&user_code)
        ),
        "expires_in": DEVICE_TTL_SECS,
        "interval": DEFAULT_INTERVAL_SECS,
    })))
}

// ── The human's half: SPA endpoints (session-authenticated) ────────────────

#[derive(Debug, Deserialize)]
pub struct DevicePendingQuery {
    pub user_code: Option<String>,
}

struct PendingDevice {
    client_id: String,
    scope: String,
}

async fn find_pending_by_user_code(
    state: &AppState,
    user_code: &str,
) -> AppResult<Option<PendingDevice>> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT client_id, scope FROM device_codes \
         WHERE user_code_hash = $1 AND status = 'pending' AND expires_at > NOW()",
    )
    .bind(user_code_hash(&normalize_user_code(user_code)))
    .fetch_optional(&state.pool)
    .await?;
    Ok(row.map(|(client_id, scope)| PendingDevice { client_id, scope }))
}

/// What the verification page shows before the user decides: which client is
/// asking and for what.
pub async fn pending(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DevicePendingQuery>,
) -> AppResult<Json<Value>> {
    crate::auth::current_user(&state, &headers).await?;
    let user_code = q.user_code.as_deref().unwrap_or("");
    let Some(row) = find_pending_by_user_code(&state, user_code).await? else {
        return Err(AppError::not_found(
            "no pending device request for this code (it may have expired)",
        ));
    };
    let client_name: String = sqlx::query_scalar(
        "SELECT COALESCE(NULLIF(client_name, ''), client_id) FROM client_apps WHERE client_id = $1",
    )
    .bind(&row.client_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or_else(|_| row.client_id.clone());
    Ok(Json(json!({
        "client_id": row.client_id,
        "client_name": client_name,
        "scope": row.scope,
    })))
}

/// The user's decision. On allow the row is bound to the session's user and
/// the device's next poll mints tokens; on deny it is marked so the next poll
/// answers `access_denied`. The status flip consumes the row's pending state
/// atomically.
pub async fn confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> AppResult<Json<Value>> {
    let user = crate::auth::current_user(&state, &headers).await?;
    let user_code = body
        .get("user_code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::bad_request("user_code is required"))?;
    let allow = body.get("allow").and_then(|v| v.as_bool()).unwrap_or(false);

    type DecisionRow = (String, String, String);
    let outcome: DecisionRow = sqlx::query_as(
        "UPDATE device_codes \
         SET status = CASE WHEN $1::bool THEN 'approved' ELSE 'denied' END, \
             user_id = $2::uuid \
         WHERE user_code_hash = $3 AND status = 'pending' AND expires_at > NOW() \
         RETURNING status, client_id, scope",
    )
    .bind(allow)
    .bind(user.id)
    .bind(user_code_hash(&normalize_user_code(user_code)))
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        AppError::not_found("no pending device request for this code (it may have expired)")
    })?;

    // The decision grants (or refuses) a credential for the account, so both
    // outcomes are audited; an approval additionally mandatory-alerts the
    // account - the device can now obtain tokens as this user.
    crate::audit::record(
        &state,
        crate::audit::AuditEvent {
            actor: Some(user.clone()),
            action: "oauth.device_decision",
            resource_type: "client",
            resource_id: Some(outcome.1.clone()),
            detail: json!({
                "client_id": outcome.1.clone(),
                "scope": outcome.2.clone(),
                "decision": if allow { "approved" } else { "denied" },
            }),
            ip: None,
            user_agent: None,
            client_id: Some(outcome.1.clone()),
        },
    )
    .await;
    if allow {
        crate::notify::dispatch(
            &state,
            "device_approved",
            Some(user.id),
            Some(user.id),
            crate::notify::composer::Email::new(
                "A device was approved to access your account",
                crate::notify::catalog::Audience::Account,
            )
            .lead("A device sign-in request for your account was just approved.")
            .fact("Account", &user.email)
            .fact("Application", &outcome.1)
            .fact("Scopes", &outcome.2)
            .fact("When", crate::notify::composer::now_line())
            .advice(
                "If this was not you, change your password immediately and review active \
                 sessions - the device can now obtain tokens as you.",
            ),
        )
        .await;
    }

    Ok(Json(json!({ "ok": true, "status": outcome.0 })))
}

// ── The device's polling half: the token grant ─────────────────────────────

/// RFC 8628 §3.4/§3.5: polling answers `authorization_pending` until a human
/// approves, `slow_down` when the client polls sooner than its interval,
/// `access_denied` after a denial, `expired_token` past the deadline - and a
/// token set once approved.
///
/// The interval check compares against the pre-update `last_poll_at` (read in
/// a `before` CTE): `RETURNING` sees the row after `last_poll_at = NOW()`,
/// which would make every poll look slow and grow the interval forever.
pub(crate) async fn issue_from_device(
    state: &AppState,
    client: &crate::models::ClientApp,
    form: &crate::oidc::token::TokenForm,
) -> AppResult<axum::response::Response> {
    let device_code = form
        .device_code
        .as_deref()
        .ok_or_else(|| AppError::oauth("invalid_request", "missing device_code"))?;
    type DeviceRowTuple = (
        Uuid,
        String,
        String,
        Option<Uuid>,
        i32,
        String,
        chrono::DateTime<chrono::Utc>,
    );
    let row: Option<DeviceRowTuple> = sqlx::query_as(
        "SELECT id, client_id, status, user_id, interval_secs, scope, expires_at \
             FROM device_codes WHERE device_code_hash = $1",
    )
    .bind(sha256_hex(device_code))
    .fetch_optional(&state.pool)
    .await?;

    let Some((id, row_client, status, _user_id, _interval, scope, expires_at)) = row else {
        return Err(AppError::oauth("invalid_grant", "invalid device_code"));
    };
    if row_client != client.client_id {
        return Err(AppError::oauth("invalid_grant", "client mismatch"));
    }
    if expires_at < chrono::Utc::now() {
        return Err(AppError::oauth(
            "expired_token",
            "the device code has expired",
        ));
    }

    // Interval enforcement: a poll arriving sooner than the row's floor grows
    // the floor by five seconds (bounded) and answers slow_down, whatever the
    // row's status. `before` carries the previous poll time past RETURNING,
    // which reads the new row.
    let slowed: bool = sqlx::query_scalar(
        r#"
        WITH before AS (
            SELECT last_poll_at, interval_secs FROM device_codes WHERE id = $1
        )
        UPDATE device_codes d
        SET last_poll_at = NOW(),
            interval_secs = CASE
                WHEN b.last_poll_at IS NOT NULL
                     AND NOW() - b.last_poll_at < make_interval(secs => b.interval_secs)
                THEN LEAST(b.interval_secs + 5, 60)
                ELSE b.interval_secs
            END
        FROM before b
        WHERE d.id = $1
        RETURNING b.last_poll_at IS NOT NULL
            AND NOW() - b.last_poll_at < make_interval(secs => b.interval_secs)
        "#,
    )
    .bind(id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(false);
    if slowed {
        return Err(AppError::oauth("slow_down", "poll less frequently"));
    }

    match status.as_str() {
        "pending" => Err(AppError::oauth(
            "authorization_pending",
            "awaiting user approval",
        )),
        "denied" => Err(AppError::oauth("access_denied", "the request was denied")),
        _ => {
            // One-time consume, mirroring the auth-code race treatment: two
            // concurrent polls must not both mint.
            let user_id = sqlx::query_scalar::<_, Option<Uuid>>(
                "DELETE FROM device_codes WHERE id = $1 AND status = 'approved' RETURNING user_id",
            )
            .bind(id)
            .fetch_optional(&state.pool)
            .await?
            .flatten();
            let Some(user_id) = user_id else {
                return Err(AppError::oauth(
                    "authorization_pending",
                    "awaiting user approval",
                ));
            };
            let user = crate::oidc::token::active_user_for_grant(state, user_id).await?;
            crate::oidc::token::build_token_response(
                &state.pool,
                state,
                client,
                &user,
                &scope,
                None,
                None,
                None,
                None,
            )
            .await
        }
    }
}

/// Unused today; kept for the SPA surface that renders the group names the
/// same way OIDC clients see them.
#[allow(dead_code)]
fn groups_line(groups: &[String], directory_groups: &[String]) -> String {
    effective_groups(groups, directory_groups).join(",")
}
