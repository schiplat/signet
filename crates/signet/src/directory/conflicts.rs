//! Directory sync conflicts as open problems, and the admin decisions that
//! close them (docs/directory-sync.md §6.4).
//!
//! The sync never guesses whether two records are one person, so a collision
//! is handed to an administrator. Three operations move an entry between
//! three states:
//!
//! | State | Meaning | Decisions |
//! |---|---|---|
//! | conflicting | nothing was written; the sync is waiting | link, separate account, ignore |
//! | linked | the directory manages the account | unlink |
//! | ignored | skipped, never reported again | stop ignoring |
//!
//! None of them writes account data. Each records only state the planner
//! already reads — a link row, an ignore row, a username exception — and the
//! next run, scheduled or manual, applies it under the existing rules.
//!
//! Everything here is `admin`-only, like the rest of [`super::api`]: a link
//! hands an account to a directory.

use crate::audit::AuditEvent;
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::models::User;
use crate::roles::require_admin_role;
use crate::state::AppState;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashMap;
use uuid::Uuid;

pub const AUDIT_LINK: &str = "directory.link";
pub const AUDIT_UNLINK: &str = "directory.unlink";
pub const AUDIT_SEPARATE: &str = "directory.separate_account";
pub const AUDIT_KEEP_USERNAME: &str = "directory.username_unmanaged";
pub const AUDIT_RESUME_USERNAME: &str = "directory.username_managed";
pub const AUDIT_IGNORE: &str = "directory.ignore";
pub const AUDIT_UNIGNORE: &str = "directory.unignore";
pub const AUDIT_UNDO: &str = "directory.conflict.decision_undone";

const CONFLICT_COLS: &str = concat!(
    "c.id, c.source_id, s.code AS source, s.kind AS source_kind, ",
    "c.external_id, c.external_dn, c.kind, c.field, c.value, c.owner_user_id, ",
    "c.entry_email, c.entry_username, c.entry_display_name, c.status, c.action, ",
    "c.first_seen_at, c.last_seen_at"
);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/directory/conflicts", get(list_conflicts))
        .route("/admin/directory/conflicts/ignored", get(list_ignored))
        .route("/admin/directory/conflicts/ignored/{id}", delete(unignore))
        .route("/admin/directory/conflicts/{id}/link", post(link))
        .route("/admin/directory/conflicts/{id}/separate", post(separate))
        .route(
            "/admin/directory/conflicts/{id}/keep-username",
            post(keep_username),
        )
        .route("/admin/directory/conflicts/{id}/undo", post(undo))
        .route("/admin/directory/conflicts/{id}/ignore", post(ignore))
        .route(
            "/admin/directory/users/{user_id}/links/{code}",
            delete(unlink).post(resume_username),
        )
}

/// Open problems across every source, published for alerting.
///
/// A count of rows, not a sum over runs: the counter of conflicts *found*
/// keeps growing while one problem sits unsolved, which makes it useless as an
/// alert condition. This is zero exactly when nothing is waiting.
pub async fn refresh_open_gauge(pool: &PgPool) {
    match sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM directory_conflicts WHERE status = 'open'",
    )
    .fetch_one(pool)
    .await
    {
        Ok(open) => crate::metrics::set_directory_conflicts_open(open),
        // Left at its last value on purpose: reporting zero would read as
        // "all clear" on the strength of a failed query.
        Err(e) => tracing::warn!(error = %e, "could not count open directory conflicts"),
    }
}

// ── Rows and views ────────────────────────────────────────────────────────

#[derive(Debug, sqlx::FromRow)]
struct ConflictRow {
    id: Uuid,
    source_id: Uuid,
    source: String,
    source_kind: String,
    external_id: String,
    external_dn: Option<String>,
    kind: String,
    field: String,
    value: String,
    owner_user_id: Option<Uuid>,
    entry_email: String,
    entry_username: Option<String>,
    entry_display_name: String,
    status: String,
    action: Option<String>,
    first_seen_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
}

/// The account that holds the colliding value.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct OwnerView {
    pub id: Uuid,
    pub email: String,
    pub username: Option<String>,
    pub display_name: String,
    pub role: String,
    pub status: String,
    /// Directory sources already linking this account, highest precedence
    /// first. Empty for a purely local account.
    #[sqlx(default)]
    pub directory_sources: Vec<String>,
}

/// Why each decision is closed. `None` means it is open.
///
/// The listing shows it and every handler asks again before acting, so a
/// decision the screen offers is one the server will take.
#[derive(Debug, Serialize)]
pub struct Options {
    pub link: Option<String>,
    pub separate: Option<String>,
    pub keep_username: Option<String>,
    pub ignore: Option<String>,
}

/// One open problem, shaped for the review screen: what the directory sent,
/// which account is in the way, and which decisions are open.
#[derive(Debug, Serialize)]
pub struct ConflictView {
    pub id: Uuid,
    pub source: String,
    /// `ldap` or `http_json`. Linking to an LDAP source changes how the
    /// account signs in, which the screen has to say.
    pub source_kind: String,
    pub external_id: String,
    pub external_dn: Option<String>,
    pub kind: String,
    pub field: String,
    pub value: String,
    pub entry_email: String,
    pub entry_username: Option<String>,
    pub entry_display_name: String,
    pub status: String,
    pub action: Option<String>,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    /// `None` once the account that held the value was deleted.
    pub owner: Option<OwnerView>,
    pub options: Options,
}

#[derive(Debug, Serialize)]
pub struct ConflictList {
    pub conflicts: Vec<ConflictView>,
    pub ignored_count: i64,
}

#[derive(Debug, sqlx::FromRow, Serialize)]
pub struct IgnoredView {
    pub id: Uuid,
    pub source: String,
    pub external_id: String,
    pub external_dn: Option<String>,
    pub entry_email: String,
    pub entry_username: Option<String>,
    pub entry_display_name: String,
    pub ignored_by_email: Option<String>,
    pub ignored_at: DateTime<Utc>,
}

// ── Listing ───────────────────────────────────────────────────────────────

async fn all_conflicts(pool: &PgPool) -> AppResult<Vec<ConflictRow>> {
    sqlx::query_as::<_, ConflictRow>(&format!(
        "SELECT {CONFLICT_COLS} FROM directory_conflicts c \
         JOIN directory_sources s ON s.id = c.source_id \
         ORDER BY c.first_seen_at DESC, c.external_id"
    ))
    .fetch_all(pool)
    .await
    .map_err(Into::into)
}

async fn conflict_by_id(state: &AppState, id: Uuid) -> AppResult<ConflictRow> {
    sqlx::query_as::<_, ConflictRow>(&format!(
        "SELECT {CONFLICT_COLS} FROM directory_conflicts c \
         JOIN directory_sources s ON s.id = c.source_id WHERE c.id = $1"
    ))
    .bind(id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("directory conflict not found"))
}

async fn list_conflicts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<ConflictList>> {
    require_admin(&state, &headers).await?;
    let rows = all_conflicts(&state.pool).await?;
    let owner_ids: Vec<Uuid> = rows.iter().filter_map(|r| r.owner_user_id).collect();
    let owners = load_owners(&state.pool, &owner_ids).await?;

    let conflicts = rows
        .into_iter()
        .map(|row| {
            let owner = row.owner_user_id.and_then(|id| owners.get(&id).cloned());
            let options = options_for(&row, owner.as_ref());
            ConflictView {
                id: row.id,
                source: row.source,
                source_kind: row.source_kind,
                external_id: row.external_id,
                external_dn: row.external_dn,
                kind: row.kind,
                field: row.field,
                value: row.value,
                entry_email: row.entry_email,
                entry_username: row.entry_username,
                entry_display_name: row.entry_display_name,
                status: row.status,
                action: row.action,
                first_seen_at: row.first_seen_at,
                last_seen_at: row.last_seen_at,
                owner,
                options,
            }
        })
        .collect();

    let ignored_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM directory_ignored_entries")
        .fetch_one(&state.pool)
        .await?;
    Ok(Json(ConflictList {
        conflicts,
        ignored_count,
    }))
}

/// The accounts behind a set of conflicts, each with the directory sources
/// that already link it.
async fn load_owners(pool: &PgPool, ids: &[Uuid]) -> AppResult<HashMap<Uuid, OwnerView>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut owners: HashMap<Uuid, OwnerView> = sqlx::query_as::<_, OwnerView>(
        "SELECT id, email, username, display_name, role, status FROM users WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|o| (o.id, o))
    .collect();

    // Same precedence order as `directory::managing_source`, for the whole
    // set at once.
    let links: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT e.user_id, s.code FROM directory_entries e \
         JOIN directory_sources s ON s.id = e.source_id \
         WHERE e.user_id = ANY($1) ORDER BY e.user_id, s.priority ASC, s.code ASC",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?;
    for (user_id, code) in links {
        if let Some(owner) = owners.get_mut(&user_id) {
            owner.directory_sources.push(code);
        }
    }
    Ok(owners)
}

async fn list_ignored(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<IgnoredView>>> {
    require_admin(&state, &headers).await?;
    let rows: Vec<IgnoredView> = sqlx::query_as(
        "SELECT i.id, s.code AS source, i.external_id, i.external_dn, i.entry_email, \
         i.entry_username, i.entry_display_name, u.email AS ignored_by_email, i.ignored_at \
         FROM directory_ignored_entries i \
         JOIN directory_sources s ON s.id = i.source_id \
         LEFT JOIN users u ON u.id = i.ignored_by \
         ORDER BY i.ignored_at DESC, i.external_id",
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
}

// ── Decisions ─────────────────────────────────────────────────────────────

/// Why each decision is closed, or `None` where it is open.
///
/// Pure, and the single statement of the rules: a directory may not take over
/// an account it did not create, two accounts cannot share an email, and an
/// ignored entry cannot be one that is already linked.
fn options_for(row: &ConflictRow, owner: Option<&OwnerView>) -> Options {
    if row.status == "pending" {
        return Options::refused(
            "A decision is already waiting for the next sync. Undo it to choose another.",
        );
    }
    let mut options = Options {
        link: None,
        separate: None,
        keep_username: None,
        ignore: None,
    };
    let new_entry = row.kind == "new_entry";
    let on_username = row.field == "username";

    if row.kind == "linked_change" {
        options.ignore = Some(
            "This entry is linked to an account and cannot be ignored. Unlink the account \
             if the entry should not be synced."
                .into(),
        );
    }

    options.link = match (new_entry, owner) {
        (false, _) => Some(
            "Only an entry that collides with an existing account can be linked. Nothing is \
             linked yet: this entry and another one carry the same value."
                .into(),
        ),
        (true, None) => Some(
            "The account that holds this value no longer exists. Sync again to refresh the \
             conflict."
                .into(),
        ),
        (true, Some(owner)) if owner.role != "member" => Some(
            "Administrators and managers cannot be handed to a directory: it did not create \
             them."
                .into(),
        ),
        (true, Some(_)) => None,
    };

    options.separate = match (new_entry, on_username) {
        (true, true) => None,
        (true, false) => Some(
            "Two accounts cannot share an email address. Rename or disable the existing \
             account, then sync again."
                .into(),
        ),
        (false, _) => Some("Only a new entry can be created as a separate account.".into()),
    };

    options.keep_username = match (row.kind == "linked_change", on_username) {
        (true, true) => None,
        _ => Some(
            "Only a linked account whose new username is taken can keep its current one.".into(),
        ),
    };
    options
}

impl Options {
    fn refused(reason: &str) -> Self {
        let reason = reason.to_string();
        Self {
            link: Some(reason.clone()),
            separate: Some(reason.clone()),
            keep_username: Some(reason.clone()),
            ignore: Some(reason),
        }
    }
}

/// The conflict, provided the named decision is open on it.
async fn decidable(
    state: &AppState,
    id: Uuid,
    refusal: fn(&Options) -> Option<String>,
) -> AppResult<ConflictRow> {
    let row = conflict_by_id(state, id).await?;
    let owner = match row.owner_user_id {
        Some(owner_id) => {
            let owners = load_owners(&state.pool, &[owner_id]).await?;
            owners.get(&owner_id).cloned()
        }
        None => None,
    };
    match refusal(&options_for(&row, owner.as_ref())) {
        Some(reason) => Err(AppError::conflict(reason)),
        None => Ok(row),
    }
}

/// Records the decision; the next run confirms it and the row goes away.
async fn mark_pending<'c, E>(executor: E, id: Uuid, action: &str, actor: Uuid) -> AppResult<()>
where
    E: sqlx::PgExecutor<'c>,
{
    sqlx::query(
        "UPDATE directory_conflicts SET status = 'pending', action = $2, action_by = $3, \
         action_at = NOW() WHERE id = $1",
    )
    .bind(id)
    .bind(action)
    .bind(actor)
    .execute(executor)
    .await?;
    Ok(())
}

/// Same person: the entry is linked to the account that holds the value.
///
/// The link is the whole operation. From the next run the entry is an ordinary
/// linked one, so the managed values are compared and written as for any
/// other. For an LDAP source the account also starts signing in with the
/// directory password straight away, because that is what a link with a DN
/// means (`directory::auth`).
async fn link(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = require_admin(&state, &headers).await?;
    let row = decidable(&state, id, |o| o.link.clone()).await?;
    let owner = row.owner_user_id.expect("refused when the owner is gone");

    let mut tx = state.pool.begin().await?;
    let linked = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO directory_entries (id, source_id, external_id, external_dn, user_id) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (source_id, external_id) DO NOTHING RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(row.source_id)
    .bind(&row.external_id)
    .bind(&row.external_dn)
    .bind(owner)
    .fetch_optional(&mut *tx)
    .await?;
    if linked.is_none() {
        return Err(AppError::conflict(
            "this entry is already linked; sync again to refresh the conflict",
        ));
    }
    mark_pending(&mut *tx, row.id, "link", actor.id).await?;
    tx.commit().await?;

    record(
        &state,
        &actor,
        &headers,
        audit_ip,
        AUDIT_LINK,
        json!({
            "source": row.source,
            "external_id": row.external_id,
            "user_id": owner,
            "conflict_id": row.id,
        }),
    )
    .await;
    Ok(Json(
        json!({ "id": row.id, "status": "pending", "action": "link" }),
    ))
}

/// Not the same person, and the value they share is the username: the next
/// run creates an account for the entry without one.
async fn separate(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = require_admin(&state, &headers).await?;
    let row = decidable(&state, id, |o| o.separate.clone()).await?;
    mark_pending(&state.pool, row.id, "separate", actor.id).await?;
    record(
        &state,
        &actor,
        &headers,
        audit_ip,
        AUDIT_SEPARATE,
        json!({
            "source": row.source,
            "external_id": row.external_id,
            "entry_email": row.entry_email,
            "conflict_id": row.id,
        }),
    )
    .await;
    Ok(Json(
        json!({ "id": row.id, "status": "pending", "action": "separate" }),
    ))
}

/// A linked account keeps its own username: the directory's new one is taken.
async fn keep_username(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = require_admin(&state, &headers).await?;
    let row = decidable(&state, id, |o| o.keep_username.clone()).await?;
    let updated = sqlx::query(
        "UPDATE directory_entries SET skip_username = TRUE \
         WHERE source_id = $1 AND external_id = $2",
    )
    .bind(row.source_id)
    .bind(&row.external_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(AppError::conflict(
            "the entry is no longer linked; sync again to refresh the conflict",
        ));
    }
    mark_pending(&state.pool, row.id, "keep_username", actor.id).await?;
    record(
        &state,
        &actor,
        &headers,
        audit_ip,
        AUDIT_KEEP_USERNAME,
        json!({ "source": row.source, "external_id": row.external_id, "conflict_id": row.id }),
    )
    .await;
    Ok(Json(
        json!({ "id": row.id, "status": "pending", "action": "keep_username" }),
    ))
}

/// Withdraws a decision before the run that would confirm it.
///
/// A link is taken back out; a username exception is switched off. "Separate"
/// left nothing behind to undo.
async fn undo(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = require_admin(&state, &headers).await?;
    let row = conflict_by_id(&state, id).await?;
    if row.status != "pending" {
        return Err(AppError::conflict(
            "this conflict has no decision waiting; nothing to undo",
        ));
    }
    let action = row.action.clone().unwrap_or_default();

    let mut tx = state.pool.begin().await?;
    match action.as_str() {
        "link" => {
            sqlx::query("DELETE FROM directory_entries WHERE source_id = $1 AND external_id = $2")
                .bind(row.source_id)
                .bind(&row.external_id)
                .execute(&mut *tx)
                .await?;
        }
        "keep_username" => {
            sqlx::query(
                "UPDATE directory_entries SET skip_username = FALSE \
                 WHERE source_id = $1 AND external_id = $2",
            )
            .bind(row.source_id)
            .bind(&row.external_id)
            .execute(&mut *tx)
            .await?;
        }
        _ => {}
    }
    sqlx::query(
        "UPDATE directory_conflicts SET status = 'open', action = NULL, action_by = NULL, \
         action_at = NULL WHERE id = $1",
    )
    .bind(row.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    record(
        &state,
        &actor,
        &headers,
        audit_ip,
        AUDIT_UNDO,
        json!({
            "source": row.source,
            "external_id": row.external_id,
            "action": action,
            "conflict_id": row.id,
        }),
    )
    .await;
    Ok(Json(json!({ "id": row.id, "status": "open" })))
}

/// Not someone to sync at all. Skipped from the next run, and never reported.
async fn ignore(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = require_admin(&state, &headers).await?;
    let row = decidable(&state, id, |o| o.ignore.clone()).await?;

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO directory_ignored_entries \
            (id, source_id, external_id, external_dn, entry_email, entry_username, \
             entry_display_name, ignored_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (source_id, external_id) DO UPDATE \
            SET ignored_by = EXCLUDED.ignored_by, ignored_at = NOW()",
    )
    .bind(Uuid::new_v4())
    .bind(row.source_id)
    .bind(&row.external_id)
    .bind(&row.external_dn)
    .bind(&row.entry_email)
    .bind(&row.entry_username)
    .bind(&row.entry_display_name)
    .bind(actor.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM directory_conflicts WHERE id = $1")
        .bind(row.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    record(
        &state,
        &actor,
        &headers,
        audit_ip,
        AUDIT_IGNORE,
        json!({ "source": row.source, "external_id": row.external_id }),
    )
    .await;
    refresh_open_gauge(&state.pool).await;
    Ok(Json(json!({ "id": row.id, "status": "ignored" })))
}

async fn unignore(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    let actor = require_admin(&state, &headers).await?;
    let removed = sqlx::query_as::<_, (String, String, String)>(
        "DELETE FROM directory_ignored_entries i USING directory_sources s \
         WHERE s.id = i.source_id AND i.id = $1 \
         RETURNING s.code, i.external_id, i.entry_email",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("ignored directory entry not found"))?;
    record(
        &state,
        &actor,
        &headers,
        audit_ip,
        AUDIT_UNIGNORE,
        json!({ "source": removed.0, "external_id": removed.1, "email": removed.2 }),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// The directory stops managing the account. The account keeps the values the
/// sync last wrote; they become locally editable.
///
/// The entry is unlinked again, so unless a higher-precedence source manages
/// the account the next run reports it as a new conflict — which is the point:
/// unlinking undoes a wrong link, it does not wave a conflict through.
async fn unlink(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path((user_id, code)): Path<(Uuid, String)>,
) -> AppResult<Json<Value>> {
    let actor = require_admin(&state, &headers).await?;
    let source = super::source::get_by_code(&state.pool, &code).await?;
    let removed = sqlx::query_as::<_, (String, bool)>(
        "DELETE FROM directory_entries WHERE user_id = $1 AND source_id = $2 \
         RETURNING external_id, skip_username",
    )
    .bind(user_id)
    .bind(source.id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("this account is not linked to that directory source"))?;
    // A `directory_disabled` claim held only by this link has no authority
    // left behind it (migration 026).
    crate::authority::release_dead_authority_claims(&state.pool).await?;

    record(
        &state,
        &actor,
        &headers,
        audit_ip,
        AUDIT_UNLINK,
        json!({
            "source": code,
            "user_id": user_id,
            "external_id": removed.0,
            "skip_username": removed.1,
        }),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// Ends the username exception: the directory's username is written again from
/// the next run. If it is still taken by then, the conflict comes back.
async fn resume_username(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path((user_id, code)): Path<(Uuid, String)>,
) -> AppResult<Json<Value>> {
    let actor = require_admin(&state, &headers).await?;
    let source = super::source::get_by_code(&state.pool, &code).await?;
    let external_id = sqlx::query_scalar::<_, String>(
        "UPDATE directory_entries SET skip_username = FALSE \
         WHERE user_id = $1 AND source_id = $2 RETURNING external_id",
    )
    .bind(user_id)
    .bind(source.id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("this account is not linked to that directory source"))?;
    record(
        &state,
        &actor,
        &headers,
        audit_ip,
        AUDIT_RESUME_USERNAME,
        json!({ "source": code, "user_id": user_id, "external_id": external_id }),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

// ── Shared plumbing ───────────────────────────────────────────────────────

async fn require_admin(state: &AppState, headers: &HeaderMap) -> AppResult<User> {
    let actor = crate::auth::current_user(state, headers).await?;
    require_admin_role(&actor)?;
    Ok(actor)
}

async fn record(
    state: &AppState,
    actor: &User,
    headers: &HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    action: &'static str,
    detail: Value,
) {
    crate::audit::record(
        state,
        AuditEvent {
            actor: Some(actor.clone()),
            action,
            resource_type: "directory_entry",
            resource_id: detail
                .get("external_id")
                .and_then(Value::as_str)
                .map(str::to_string),
            detail,
            ip: crate::http::extract::audit_ip(audit_ip),
            user_agent: crate::http::extract::user_agent(headers),
            client_id: None,
        },
    )
    .await;
}
