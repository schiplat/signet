use super::require_admin_user;
use crate::audit::{record, AuditEvent};
use crate::crypto::util::{random_token, sha256_hex};
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::state::AppState;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/tokens", get(list_api_tokens).post(create_api_token))
        .route(
            "/admin/tokens/{id}",
            axum::routing::delete(revoke_api_token),
        )
}

// --- Admin API machine credentials (PAT) ---
//
// Bearer tokens that let automation call this API without a browser session.
// A token carries no authority of its own: every call resolves its owning
// user and applies their *current* role and status, so demoting or disabling
// an admin retires their tokens on the next request. The plaintext is shown
// once at creation; only the SHA-256 digest is stored.

#[derive(Debug, sqlx::FromRow, serde::Serialize)]
struct AdminApiTokenRow {
    id: Uuid,
    name: String,
    user_email: String,
    created_at: chrono::DateTime<chrono::Utc>,
    last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Deserialize)]
struct CreateApiTokenBody {
    name: String,
    /// Optional lifetime in days; absent means the token never expires.
    #[serde(default)]
    expires_in_days: Option<i64>,
}

async fn list_api_tokens(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    require_admin_user(&state, &headers).await?;
    let rows: Vec<AdminApiTokenRow> = sqlx::query_as(
        r#"
        SELECT t.id, t.name, u.email AS user_email, t.created_at,
               t.last_used_at, t.expires_at, t.revoked_at
        FROM admin_api_tokens t
        JOIN users u ON u.id = t.user_id
        ORDER BY t.created_at DESC
        "#,
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({ "tokens": rows })))
}

async fn create_api_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<CreateApiTokenBody>,
) -> AppResult<Json<Value>> {
    // A token cannot mint tokens: the routes accept `Authorization: Bearer`
    // only from admin API tokens, so a Bearer here means the caller IS a PAT —
    // and a PAT that could issue fresh PATs would outlive its own revocation.
    // Token creation is a signed-in, interactive action.
    if headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().starts_with("Bearer "))
    {
        return Err(AppError::forbidden(
            "an API token cannot create API tokens; sign in to the dashboard and create it from the session",
        ));
    }
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let name = body.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::bad_request("name must be 1-100 characters"));
    }
    // A bounded default: a token that never expires turns a leaked PAT into a
    // permanent back door, and nobody rotates what has no deadline.
    let expires_in_days = body.expires_in_days.unwrap_or(90);
    if !(1..=3650).contains(&expires_in_days) {
        return Err(AppError::bad_request(
            "expires_in_days must be between 1 and 3650",
        ));
    }
    let expires_at = chrono::Utc::now() + chrono::Duration::days(expires_in_days);

    let plaintext = format!("sgn_pat_{}", random_token(32));
    let hash = sha256_hex(&plaintext);
    let id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO admin_api_tokens (id, user_id, name, token_hash, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(id)
    .bind(actor.id)
    .bind(name)
    .bind(&hash)
    .bind(expires_at)
    .execute(&state.pool)
    .await?;

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "api_token.create",
            resource_type: "api_token",
            resource_id: Some(id.to_string()),
            detail: json!({ "name": name, "expires_at": expires_at }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    // The plaintext token is shown once, to the actor. The account's address is
    // told a standing credential now exists — that is the copy a hijacker
    // cannot intercept.
    crate::notify::dispatch(
        &state,
        "api_token_create",
        Some(actor.id),
        Some(actor.id),
        crate::notify::events::api_token_created(&actor.email, name, &expires_at.to_rfc3339()),
    )
    .await;

    Ok(Json(json!({ "id": id, "token": plaintext })))
}

async fn revoke_api_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let res = sqlx::query("UPDATE admin_api_tokens SET revoked_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("token not found"));
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "api_token.revoke",
            resource_type: "api_token",
            resource_id: Some(id.to_string()),
            detail: json!({}),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}
