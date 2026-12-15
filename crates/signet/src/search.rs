//! `GET /api/v1/search` — the topbar / ⌘K search endpoint.
//!
//! The search is a shortcut, never a disclosure channel: every per-type query
//! matches only names, IDs and emails (never secrets, tokens or audit
//! payloads), and the type set is the caller's list-endpoint authorization —
//! staff get the six staff lists, admins additionally see providers, webhooks
//! and directory sources. Types the caller cannot access are absent from the
//! response and from `searched`, which is what the dashboard renders its
//! scope chips from, so "missing" reads as "no permission", not an error.
//!
//! Jump targets are list pages, not detail views — signet has none — so each
//! hit carries the entity's natural key and the page maps it to a filtered
//! list deep link.

use crate::admin::{like_pattern, require_staff_user};
use crate::error::{AppError, AppResult};
use crate::roles::Role;
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

/// Per-type result cap (search is a jump list, not a report).
const LIMIT_PER_TYPE: i64 = 5;

/// `q` shorter than this is a contract violation: the dashboard debounces and
/// never sends one, and the server must not fan out nine queries for a
/// single character either.
const MIN_QUERY_LEN: usize = 2;

pub const TYPE_USER: &str = "user";
pub const TYPE_GROUP: &str = "group";
pub const TYPE_CLIENT: &str = "client";
pub const TYPE_DEVICE: &str = "device";
pub const TYPE_CONSENT: &str = "consent";
pub const TYPE_AUDIT: &str = "audit";
pub const TYPE_PROVIDER: &str = "provider";
pub const TYPE_WEBHOOK: &str = "webhook";
pub const TYPE_SOURCE: &str = "source";

/// The staff-visible types, in display order — the same six lists a manager
/// can open.
pub const STAFF_TYPES: &[&str] = &[
    TYPE_USER,
    TYPE_GROUP,
    TYPE_CLIENT,
    TYPE_DEVICE,
    TYPE_CONSENT,
    TYPE_AUDIT,
];

/// Admin-only additions: the three admin-only lists.
pub const ADMIN_TYPES: &[&str] = &[TYPE_PROVIDER, TYPE_WEBHOOK, TYPE_SOURCE];

pub fn router() -> Router<AppState> {
    Router::new().route("/search", get(search))
}

#[derive(Debug, Deserialize)]
struct SearchQuery {
    q: Option<String>,
    /// Comma-separated subset of types (default: everything allowed).
    types: Option<String>,
}

/// The types this caller may search, in display order.
fn allowed_types(is_admin: bool) -> Vec<&'static str> {
    let mut types = STAFF_TYPES.to_vec();
    if is_admin {
        types.extend_from_slice(ADMIN_TYPES);
    }
    types
}

async fn search(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SearchQuery>,
) -> AppResult<Json<Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let term = q.q.as_deref().unwrap_or("").trim().to_string();
    if term.chars().count() < MIN_QUERY_LEN {
        return Err(AppError::bad_request("q must be at least 2 characters"));
    }

    let requested: Vec<&'static str> = match q.types.as_deref() {
        Some(list) => allowed_types(actor.role_enum() == Role::Admin)
            .into_iter()
            .filter(|t| list.split(',').any(|r| r.trim() == *t))
            .collect(),
        None => allowed_types(actor.role_enum() == Role::Admin),
    };
    let pattern = like_pattern(&term);

    let mut results = Vec::new();
    for t in &requested {
        let hits = match *t {
            TYPE_USER => search_users(&state.pool, &pattern).await?,
            TYPE_GROUP => search_groups(&state.pool, &pattern).await?,
            TYPE_CLIENT => search_clients(&state.pool, &pattern).await?,
            TYPE_DEVICE => search_devices(&state.pool, &pattern).await?,
            TYPE_CONSENT => search_consents(&state.pool, &pattern).await?,
            TYPE_AUDIT => search_audit(&state.pool, &pattern, actor.role_enum()).await?,
            TYPE_PROVIDER => search_providers(&state.pool, &pattern).await?,
            TYPE_WEBHOOK => search_webhooks(&state.pool, &pattern).await?,
            TYPE_SOURCE => search_sources(&state.pool, &pattern).await?,
            _ => Vec::new(),
        };
        results.extend(hits);
    }

    Ok(Json(json!({
        // The types actually searched — the UI renders its scope chips from
        // this list, so the user always sees what their search covers.
        "searched": requested,
        "results": results,
    })))
}

async fn search_users(pool: &sqlx::PgPool, pattern: &str) -> AppResult<Vec<Value>> {
    let rows: Vec<(uuid::Uuid, String, String)> = sqlx::query_as(
        "SELECT id, email, COALESCE(display_name, '') FROM users \
         WHERE email ILIKE $1 OR COALESCE(username, '') ILIKE $1 OR display_name ILIKE $1 \
         ORDER BY email LIMIT $2",
    )
    .bind(pattern)
    .bind(LIMIT_PER_TYPE)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, email, display_name)| {
            json!({ "type": TYPE_USER, "id": id, "label": email, "sub": display_name })
        })
        .collect())
}

async fn search_groups(pool: &sqlx::PgPool, pattern: &str) -> AppResult<Vec<Value>> {
    let rows: Vec<(uuid::Uuid, String)> = sqlx::query_as(
        "SELECT id, display_name FROM scim_groups \
         WHERE deleted_at IS NULL AND display_name ILIKE $1 \
         ORDER BY display_name LIMIT $2",
    )
    .bind(pattern)
    .bind(LIMIT_PER_TYPE)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, display_name)| {
            json!({ "type": TYPE_GROUP, "id": id, "label": display_name, "sub": "" })
        })
        .collect())
}

async fn search_clients(pool: &sqlx::PgPool, pattern: &str) -> AppResult<Vec<Value>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT client_id, COALESCE(NULLIF(client_name, ''), client_id) FROM client_apps \
         WHERE client_id ILIKE $1 OR client_name ILIKE $1 \
         ORDER BY 2 LIMIT $2",
    )
    .bind(pattern)
    .bind(LIMIT_PER_TYPE)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(client_id, name)| {
            json!({ "type": TYPE_CLIENT, "id": client_id, "label": name, "sub": client_id })
        })
        .collect())
}

async fn search_devices(pool: &sqlx::PgPool, pattern: &str) -> AppResult<Vec<Value>> {
    let rows: Vec<(uuid::Uuid, String, String, String)> = sqlx::query_as(
        "SELECT d.id, COALESCE(NULLIF(c.client_name, ''), d.client_id), \
                COALESCE(u.email, ''), d.status \
         FROM device_codes d \
         JOIN client_apps c ON c.client_id = d.client_id \
         LEFT JOIN users u ON u.id = d.user_id \
         WHERE d.client_id ILIKE $1 OR c.client_name ILIKE $1 OR COALESCE(u.email, '') ILIKE $1 \
         ORDER BY d.created_at DESC LIMIT $2",
    )
    .bind(pattern)
    .bind(LIMIT_PER_TYPE)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, client_name, email, status)| {
            let mut sub = email;
            if !sub.is_empty() {
                sub.push_str(" · ");
            }
            sub.push_str(&status);
            json!({ "type": TYPE_DEVICE, "id": id, "label": client_name, "sub": sub })
        })
        .collect())
}

async fn search_consents(pool: &sqlx::PgPool, pattern: &str) -> AppResult<Vec<Value>> {
    let rows: Vec<(uuid::Uuid, String, String)> = sqlx::query_as(
        "SELECT o.user_id, u.email, COALESCE(NULLIF(c.client_name, ''), c.client_id) \
         FROM oauth_consents o \
         JOIN users u ON u.id = o.user_id \
         JOIN client_apps c ON c.client_id = o.client_id \
         WHERE u.email ILIKE $1 OR c.client_id ILIKE $1 OR c.client_name ILIKE $1 \
         ORDER BY o.granted_at DESC LIMIT $2",
    )
    .bind(pattern)
    .bind(LIMIT_PER_TYPE)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(user_id, email, client_name)| {
            json!({ "type": TYPE_CONSENT, "id": user_id, "label": email, "sub": client_name })
        })
        .collect())
}

/// Audit hits mirror the audit page's own `q` columns and its manager
/// restriction: a manager's search must not surface rows their audit view
/// would not list.
async fn search_audit(pool: &sqlx::PgPool, pattern: &str, role: Role) -> AppResult<Vec<Value>> {
    let rows: Vec<(uuid::Uuid, String, String, String)> = sqlx::query_as(
        "SELECT id, COALESCE(actor_email, ''), action, resource_type FROM audit_logs \
         WHERE (actor_email ILIKE $1 OR action ILIKE $1 OR resource_type ILIKE $1 \
                OR COALESCE(resource_id, '') ILIKE $1 OR COALESCE(ip, '') ILIKE $1) \
           AND ($2::text[] IS NULL OR action = ANY($2)) \
         ORDER BY created_at DESC LIMIT $3",
    )
    .bind(pattern)
    .bind((role == Role::Manager).then(|| {
        crate::audit::MANAGER_ACTIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<String>>()
    }))
    .bind(LIMIT_PER_TYPE)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, actor_email, action, resource_type)| {
            let sub = [actor_email, resource_type]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            json!({
                "type": TYPE_AUDIT,
                "id": id,
                "label": action,
                "sub": sub,
            })
        })
        .collect())
}

async fn search_providers(pool: &sqlx::PgPool, pattern: &str) -> AppResult<Vec<Value>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT code, display_name, provider_type FROM upstream_providers \
         WHERE code ILIKE $1 OR display_name ILIKE $1 OR provider_type ILIKE $1 \
         ORDER BY display_name LIMIT $2",
    )
    .bind(pattern)
    .bind(LIMIT_PER_TYPE)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(code, display_name, provider_type)| {
            json!({
                "type": TYPE_PROVIDER,
                "id": code,
                "label": display_name,
                "sub": format!("{code} · {provider_type}"),
            })
        })
        .collect())
}

async fn search_webhooks(pool: &sqlx::PgPool, pattern: &str) -> AppResult<Vec<Value>> {
    let rows: Vec<(uuid::Uuid, String, String)> = sqlx::query_as(
        "SELECT id, url, kind FROM webhooks \
         WHERE url ILIKE $1 OR kind ILIKE $1 \
         ORDER BY created_at DESC LIMIT $2",
    )
    .bind(pattern)
    .bind(LIMIT_PER_TYPE)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, url, kind)| json!({ "type": TYPE_WEBHOOK, "id": id, "label": url, "sub": kind }))
        .collect())
}

async fn search_sources(pool: &sqlx::PgPool, pattern: &str) -> AppResult<Vec<Value>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT code, COALESCE(NULLIF(name, ''), code), kind FROM directory_sources \
         WHERE code ILIKE $1 OR name ILIKE $1 \
         ORDER BY 2 LIMIT $2",
    )
    .bind(pattern)
    .bind(LIMIT_PER_TYPE)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(code, name, kind)| {
            json!({ "type": TYPE_SOURCE, "id": code, "label": name, "sub": kind })
        })
        .collect())
}
