//! The signed-in user's own notifications: list, read count, mark-read.
//!
//! The bell in the top bar reads the count and the recent few; the full list
//! lives on My security. Everything here is scoped to the caller — one user's
//! id is the entire authorization model.

use crate::error::AppResult;
use crate::http::extract::AuditIp;
use crate::state::AppState;
use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/me/notifications", get(list).post(mark_read))
        .route("/me/notifications/{id}/read", post(mark_one))
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    page: Option<i64>,
    page_size: Option<i64>,
    /// `true` = only unread. Absent = everything.
    unread: Option<bool>,
}

async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(20).clamp(1, 50);
    let offset = (page - 1)
        .checked_mul(page_size)
        .ok_or_else(|| crate::error::AppError::bad_request("page is out of range"))?;

    let unread: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_notifications WHERE user_id = $1 AND read_at IS NULL",
    )
    .bind(actor.id)
    .fetch_one(&state.pool)
    .await?;

    let filter = if q.unread.unwrap_or(false) {
        "AND read_at IS NULL"
    } else {
        ""
    };
    type Row = (
        Uuid,
        String,
        String,
        String,
        chrono::DateTime<chrono::Utc>,
        Option<chrono::DateTime<chrono::Utc>>,
    );
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT id, alert_key, subject, body, created_at, read_at \\
             FROM user_notifications WHERE user_id = $1 {filter} \\
             ORDER BY created_at DESC LIMIT $2 OFFSET $3"
    ))
    .bind(actor.id)
    .bind(page_size)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM user_notifications WHERE user_id = $1 {filter}"
    ))
    .bind(actor.id)
    .fetch_one(&state.pool)
    .await?;

    let items: Vec<Value> = rows
        .iter()
        .map(|(id, key, subject, body, created_at, read_at)| {
            json!({
                "id": id,
                "alert_key": key,
                "subject": subject,
                "body": body,
                "created_at": created_at.to_rfc3339(),
                "read": read_at.is_some(),
            })
        })
        .collect();

    Ok(Json(json!({
        "items": items,
        "unread": unread,
        "total": total,
        "page": page,
        "page_size": page_size,
    })))
}

#[derive(Debug, Deserialize)]
struct MarkBody {
    /// Mark these ids read; absent with `all` = everything.
    ids: Option<Vec<Uuid>>,
    all: Option<bool>,
}

/// Marks notifications read and returns the new unread count, so the badge
/// updates from the response without a second round trip.
async fn mark_read(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<MarkBody>,
) -> AppResult<Json<Value>> {
    let _ = audit_ip;
    let actor = crate::auth::current_user(&state, &headers).await?;

    if body.all.unwrap_or(false) {
        sqlx::query(
            "UPDATE user_notifications SET read_at = NOW() \\
             WHERE user_id = $1 AND read_at IS NULL",
        )
        .bind(actor.id)
        .execute(&state.pool)
        .await?;
    } else {
        let ids = body.ids.unwrap_or_default();
        if !ids.is_empty() {
            sqlx::query(
                "UPDATE user_notifications SET read_at = NOW() \\
                 WHERE user_id = $1 AND read_at IS NULL AND id = ANY($2)",
            )
            .bind(actor.id)
            .bind(&ids)
            .execute(&state.pool)
            .await?;
        }
    }

    let unread: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_notifications WHERE user_id = $1 AND read_at IS NULL",
    )
    .bind(actor.id)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(json!({ "ok": true, "unread": unread })))
}

/// Marks one notification read; idempotent.
async fn mark_one(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    // The user_id predicate is the authorization: a foreign id simply matches
    // nothing.
    sqlx::query(
        "UPDATE user_notifications SET read_at = NOW() \\
         WHERE user_id = $1 AND id = $2 AND read_at IS NULL",
    )
    .bind(actor.id)
    .bind(id)
    .execute(&state.pool)
    .await?;
    Ok(Json(json!({ "ok": true })))
}
