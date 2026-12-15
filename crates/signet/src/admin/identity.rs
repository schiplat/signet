//! Admin views for the Identity section: device authorizations and the
//! cross-user consent (authorized apps) review.
//!
//! Both are read-mostly governance surfaces: the *decisions* live elsewhere
//! (the device owner approves at /device; the account owner revokes a grant
//! from My security) — what an administrator needs here is the cross-user
//! answer to "who can access what, through which credential", plus a revoke
//! for incident response.

use crate::admin::require_staff_user;
use crate::audit::{record, AuditEvent};
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::state::AppState;
use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/devices", get(list_devices))
        .route("/admin/devices/{id}", post(revoke_device))
        .route("/admin/consents", get(list_consents))
}

// ── Device authorizations ────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct DeviceListQuery {
    page: Option<i64>,
    page_size: Option<i64>,
    /// `pending` / `approved` / `denied`; absent = all live rows.
    status: Option<String>,
    /// Free-text filter over the app and the approving user — the same three
    /// columns the global search matches, so a search jump lands on the rows
    /// it promised.
    q: Option<String>,
}

/// Lists live device authorization ceremonies, newest first.
///
/// Pending rows are the user's own decision (not an admin queue); the admin
/// value here is visibility and revocation of **approved** grants.
async fn list_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DeviceListQuery>,
) -> AppResult<Json<Value>> {
    require_staff_user(&state, &headers).await?;
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1)
        .checked_mul(page_size)
        .ok_or_else(|| AppError::bad_request("page is out of range"))?;

    let status_filter = match q.status.as_deref() {
        Some(s @ ("pending" | "approved" | "denied")) => format!("= '{}'", s),
        _ => "IS NOT NULL".to_string(),
    };

    // NOTE: status is validated against the small allowlist above, so the
    // format! interpolation is over known-safe values only. The `q` filter is
    // the same escaped-`ILIKE` pattern the users list uses, so `_` and `%` in
    // a needle match literally.
    let pattern =
        q.q.as_deref()
            .map(str::trim)
            .filter(|needle| !needle.is_empty())
            .map(super::like_pattern);
    type DeviceListRow = (
        uuid::Uuid,
        String,
        String,
        Option<String>,
        String,
        String,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    );
    let rows: Vec<DeviceListRow> = sqlx::query_as(&format!(
        r#"
        SELECT d.id, d.client_id,
               COALESCE(NULLIF(c.client_name, ''), d.client_id) AS client_name,
               u.email, d.status, d.scope, d.created_at, d.expires_at
        FROM device_codes d
        JOIN client_apps c ON c.client_id = d.client_id
        LEFT JOIN users u ON u.id = d.user_id
        WHERE d.status {status_filter}
          AND ($1::text IS NULL OR d.client_id ILIKE $1 OR c.client_name ILIKE $1
               OR COALESCE(u.email, '') ILIKE $1)
        ORDER BY d.created_at DESC
        LIMIT $2 OFFSET $3
        "#
    ))
    .bind(&pattern)
    .bind(page_size)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM device_codes d \
         JOIN client_apps c ON c.client_id = d.client_id \
         LEFT JOIN users u ON u.id = d.user_id \
         WHERE d.status {status_filter} \
           AND ($1::text IS NULL OR d.client_id ILIKE $1 OR c.client_name ILIKE $1 \
                OR COALESCE(u.email, '') ILIKE $1)"
    ))
    .bind(&pattern)
    .fetch_one(&state.pool)
    .await?;

    let items: Vec<Value> = rows
        .iter()
        .map(
            |(id, client_id, client_name, email, status, scope, created_at, expires_at)| {
                json!({
                    "id": id,
                    "client_id": client_id,
                    "client_name": client_name,
                    "user_email": email,
                    "status": status,
                    "scope": scope,
                    "created_at": created_at.to_rfc3339(),
                    "expires_at": expires_at.to_rfc3339(),
                })
            },
        )
        .collect();

    Ok(Json(json!({
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })))
}

/// Revokes an approved device grant: the ceremony row is removed and the
/// refresh tokens minted through it (user + client pair) die with it. Access
/// tokens are short-lived and introspection-aware, so no further teardown is
/// needed.
async fn revoke_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<uuid::Uuid>,
) -> AppResult<Json<Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    let mut tx = state.pool.begin().await?;
    let row: Option<(String, Option<uuid::Uuid>)> =
        sqlx::query_as("DELETE FROM device_codes WHERE id = $1 RETURNING client_id, user_id")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((client_id, user_id)) = row else {
        tx.rollback().await.ok();
        return Err(AppError::NotFound("device authorization not found".into()));
    };
    if let Some(user_id) = user_id {
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = NOW() \
             WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(&client_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let actor_id = actor.id;
    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "oauth.device_revoke",
            resource_type: "client",
            resource_id: Some(client_id.clone()),
            detail: json!({ "client_id": client_id, "user_id": user_id }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: Some(client_id.clone()),
        },
    )
    .await;

    // The account can opt in to hearing that an administrator removed a
    // device's access (`device_revoke` is off by default); the acting admin
    // is never the recipient of an account alert.
    if let Some(user_id) = user_id {
        if let Ok(email) = sqlx::query_scalar::<_, String>("SELECT email FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&state.pool)
            .await
        {
            crate::notify::dispatch(
                &state,
                "device_revoke",
                Some(user_id),
                Some(actor_id),
                crate::notify::composer::Email::new(
                    "A device's access to your account was revoked",
                    crate::notify::catalog::Audience::Account,
                )
                .lead("An administrator revoked a device sign-in grant for your account.")
                .fact("Account", &email)
                .fact("Application", &client_id)
                .fact("When", crate::notify::composer::now_line())
                .advice(
                    "The device loses its access immediately; if this was not expected, \
                     review your signed-in devices and change your password.",
                ),
            )
            .await;
        }
    }

    Ok(Json(json!({ "ok": true })))
}

// ── Consents (authorized apps) across all users ──────────────────────────

#[derive(Debug, Deserialize)]
struct ConsentListQuery {
    page: Option<i64>,
    page_size: Option<i64>,
    /// Filter to one client (the client_id string, not the row id).
    client_id: Option<String>,
    q: Option<String>,
}

/// Cross-user access review: every user→application grant, newest first.
///
/// The per-user surface lives on the user's detail (`/admin/users/{id}/apps`);
/// this is the answer to "who has authorized this app across the whole
/// tenant", which a client incident needs.
async fn list_consents(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ConsentListQuery>,
) -> AppResult<Json<Value>> {
    require_staff_user(&state, &headers).await?;
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1)
        .checked_mul(page_size)
        .ok_or_else(|| AppError::bad_request("page is out of range"))?;
    let pattern = match q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(q) => format!("%{}%", q.replace('%', "\\%").replace('_', "\\_")),
        None => String::new(),
    };

    let rows: Vec<(
        uuid::Uuid,
        String,
        String,
        String,
        String,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT o.user_id, u.email, c.client_id, c.client_name, o.scopes, o.granted_at
        FROM oauth_consents o
        JOIN users u ON u.id = o.user_id
        JOIN client_apps c ON c.client_id = o.client_id
        WHERE ($1::text = '' OR c.client_id ILIKE $1 OR c.client_name ILIKE $1
               OR u.email ILIKE $1)
          AND ($2::text IS NULL OR o.client_id = $2)
        ORDER BY o.granted_at DESC
        LIMIT $3 OFFSET $4
        "#,
    )
    .bind(&pattern)
    .bind(q.client_id.as_deref())
    .bind(page_size)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*) FROM oauth_consents o
        JOIN users u ON u.id = o.user_id
        JOIN client_apps c ON c.client_id = o.client_id
        WHERE ($1::text = '' OR c.client_id ILIKE $1 OR c.client_name ILIKE $1
               OR u.email ILIKE $1)
          AND ($2::text IS NULL OR o.client_id = $2)
        "#,
    )
    .bind(&pattern)
    .bind(q.client_id.as_deref())
    .fetch_one(&state.pool)
    .await?;

    let items: Vec<Value> = rows
        .iter()
        .map(
            |(user_id, email, client_id, client_name, scopes, granted_at)| {
                json!({
                    "user_id": user_id,
                    "user_email": email,
                    "client_id": client_id,
                    "client_name": client_name,
                    "scopes": scopes,
                    "granted_at": granted_at.to_rfc3339(),
                })
            },
        )
        .collect();

    Ok(Json(json!({
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })))
}
