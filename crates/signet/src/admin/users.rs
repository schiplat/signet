use super::{
    disable_users, guard_last_admin, like_pattern, normalize_phone, phone_exists,
    require_admin_user, require_staff_user, set_user_access, UserAccess,
};
use crate::audit::{record, AuditEvent};
use crate::auth::password::{
    hash_password_offloaded, record_password_history, set_user_password, validate_password_strength,
};
use crate::crypto::util::{random_token, sha256_hex};
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::models::{
    insert_user, normalize_username, status_from_flags, user_by_id, NewUser, PublicUser, User,
    USER_COLS,
};
use crate::roles::Role;
use crate::state::AppState;
use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/users", get(list_users).post(create_user))
        .route("/admin/users/email-check", get(check_email))
        .route("/admin/users/username-check", get(check_username))
        .route("/admin/users/phone-check", get(check_phone))
        .route("/admin/users/batch-disable", post(batch_disable_users))
        .route("/admin/users/{id}", put(update_user).delete(delete_user))
        .route("/admin/users/{id}/disable", post(disable_user))
        .route("/admin/users/{id}/enable", post(enable_user))
        .route(
            "/admin/users/{id}/password-reset",
            post(trigger_password_reset),
        )
        .route(
            "/admin/users/{id}/sessions/revoke",
            post(revoke_user_sessions),
        )
        .route("/admin/users/{id}/sessions", get(get_user_sessions))
        .route(
            "/admin/users/{id}/sessions/{sid}",
            delete(revoke_user_session),
        )
        .route("/admin/users/{id}/apps", get(list_user_apps))
        .route("/admin/users/{id}/identities", get(get_user_identities))
        .route(
            "/admin/users/{id}/identities/{provider_code}",
            delete(force_unlink_identity),
        )
        .route(
            "/admin/users/{id}/apps/{client_id}",
            delete(revoke_user_app),
        )
}

/// Page size for the users list when the client does not ask for one.
///
/// The dashboard's own selector offers 10/20/50/100 and starts at 20.
const USERS_PAGE_DEFAULT: i64 = 20;

/// Ceiling on `limit`.
///
/// The point of the paging is that this endpoint cannot be made to read the
/// whole table, and a client asking for `limit=1000000` would undo that. The
/// dashboard never asks for more than its largest option.
const USERS_PAGE_MAX: i64 = 200;

/// The columns the search box matches, as SQL.
///
/// The dashboard used to filter this in the browser over the full list, so this
/// has to cover the same ground or a search would start missing rows it used to
/// find: the three name fields, the two state columns, the creation source, and
/// the SSO identities behind the `sso` column.
///
/// `$1` is the pattern, or NULL for "no search".
const USER_SEARCH_SQL: &str = r#"
    ($1::text IS NULL
     OR u.email ILIKE $1
     OR COALESCE(u.username, '') ILIKE $1
     OR u.display_name ILIKE $1
     OR u.status ILIKE $1
     OR u.role ILIKE $1
     OR COALESCE(u.provisioned_via, '') ILIKE $1
     OR EXISTS (
         SELECT 1 FROM user_identities ui
         JOIN upstream_providers p ON p.code = ui.provider_code
         WHERE ui.user_id = u.id
           AND (p.display_name ILIKE $1
                OR ui.provider_code ILIKE $1
                OR p.provider_type ILIKE $1)
     ))
"#;

/// The sortable columns, as SQL.
///
/// A whitelist, not interpolation: the value is concatenated into the statement
/// text, and the client's choice of column is not something to take on trust.
/// An unknown key sorts by `created_at`, which is what the dashboard did when
/// its `getValue` had no case for the key.
fn user_sort_column(key: &str) -> &'static str {
    match key {
        "email" => "u.email",
        "display_name" => "u.display_name",
        "role" => "u.role",
        "status" => "u.status",
        _ => "u.created_at",
    }
}

#[derive(Debug, Deserialize)]
struct ListUsersQuery {
    q: Option<String>,
    sort: Option<String>,
    dir: Option<String>,
    /// Restrict to one group (`uuid`) or to users in no group (`ungrouped`).
    /// Absent means every user.
    #[serde(default)]
    group_id: Option<String>,
    /// Expand a group to its whole subtree (departments); ignored for
    /// `ungrouped` and when no group is selected.
    #[serde(default)]
    include_descendants: bool,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

/// Resolves the dashboard's group filter into ids.
///
/// `include_descendants` walks the adjacency list once per request and returns
/// the subtree as an array, which the list query then matches with `&&` — the
/// GIN index answers that, whereas a per-row recursive join would not.
pub(super) async fn resolve_group_filter(
    state: &AppState,
    group_id: Option<&str>,
    include_descendants: bool,
) -> AppResult<(Option<Vec<Uuid>>, bool)> {
    let Some(raw) = group_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, false));
    };
    if raw == "ungrouped" {
        return Ok((None, true));
    }
    let id: Uuid = raw
        .parse()
        .map_err(|_| AppError::bad_request("invalid group_id"))?;
    let ids = if include_descendants {
        sqlx::query_scalar::<_, Uuid>(
            r#"
            WITH RECURSIVE sub AS (
                SELECT id FROM scim_groups WHERE id = $1 AND deleted_at IS NULL
                UNION ALL
                SELECT g.id FROM scim_groups g
                JOIN sub ON g.parent_id = sub.id
                WHERE g.deleted_at IS NULL
            )
            SELECT id FROM sub
            "#,
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await?
    } else {
        vec![id]
    };
    Ok((Some(ids), false))
}

#[derive(Debug, serde::Serialize)]
struct AdminUserList {
    users: Vec<AdminUserListItem>,
    /// Rows matching the search, not rows in this page.
    total: i64,
    limit: i64,
    offset: i64,
}

async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListUsersQuery>,
) -> AppResult<Json<AdminUserList>> {
    require_staff_user(&state, &headers).await?;

    let limit = q
        .limit
        .unwrap_or(USERS_PAGE_DEFAULT)
        .clamp(1, USERS_PAGE_MAX);
    let offset = q.offset.unwrap_or(0).max(0);
    let column = user_sort_column(q.sort.as_deref().unwrap_or("created_at"));
    let direction = if q.dir.as_deref() == Some("asc") {
        "ASC"
    } else {
        "DESC"
    };
    let pattern =
        q.q.as_deref()
            .map(str::trim)
            .filter(|needle| !needle.is_empty())
            .map(like_pattern);
    let (group_ids, ungrouped) =
        resolve_group_filter(&state, q.group_id.as_deref(), q.include_descendants).await?;

    // `u.id` breaks ties. Without it the order of rows sharing a sort key is
    // whatever the plan happens to produce, which differs between the page
    // queries — a directory import stamps hundreds of users with the same
    // `created_at`, and those are exactly the rows a page boundary can drop or
    // repeat.
    let page_sql = format!(
        "SELECT {USER_COLS} FROM users u \
         WHERE {USER_SEARCH_SQL} \
           AND ($2::uuid[] IS NULL OR u.groups && $2::uuid[] OR u.directory_groups && $2::uuid[]) \
           AND (NOT $3 OR (cardinality(u.groups) = 0 AND cardinality(u.directory_groups) = 0)) \
         ORDER BY {column} {direction}, u.id ASC LIMIT $4 OFFSET $5"
    );
    let count_sql = format!(
        "SELECT COUNT(*) FROM users u \
         WHERE {USER_SEARCH_SQL} \
           AND ($2::uuid[] IS NULL OR u.groups && $2::uuid[] OR u.directory_groups && $2::uuid[]) \
           AND (NOT $3 OR (cardinality(u.groups) = 0 AND cardinality(u.directory_groups) = 0))"
    );

    let (users, total) = tokio::try_join!(
        sqlx::query_as::<_, User>(&page_sql)
            .bind(&pattern)
            .bind(&group_ids)
            .bind(ungrouped)
            .bind(limit)
            .bind(offset)
            .fetch_all(&state.pool),
        sqlx::query_scalar::<_, i64>(&count_sql)
            .bind(&pattern)
            .bind(&group_ids)
            .bind(ungrouped)
            .fetch_one(&state.pool),
    )?;

    #[derive(sqlx::FromRow)]
    struct IdentRow {
        user_id: Uuid,
        provider_code: String,
        display_name: String,
        provider_type: String,
    }

    // Scoped to the page. Both of these used to read every row of their table on
    // every request — a full scan of `user_identities` and a sort of the whole
    // `directory_entries` link table — to decorate two dozen users.
    let ids: Vec<Uuid> = users.iter().map(|u| u.id).collect();

    let idents = sqlx::query_as::<_, IdentRow>(
        r#"
        SELECT ui.user_id, ui.provider_code, p.display_name, p.provider_type
        FROM user_identities ui
        JOIN upstream_providers p ON p.code = ui.provider_code
        WHERE ui.user_id = ANY($1::uuid[])
        ORDER BY ui.linked_at ASC
        "#,
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await?;

    #[derive(sqlx::FromRow)]
    struct ManagedRow {
        user_id: Uuid,
        code: String,
        skip_username: bool,
    }

    // Same precedence order as `directory::managing_source`, batched for the
    // whole page rather than one query per row.
    let managed = sqlx::query_as::<_, ManagedRow>(
        r#"
        SELECT e.user_id, s.code, e.skip_username
        FROM directory_entries e
        JOIN directory_sources s ON s.id = e.source_id
        WHERE e.user_id = ANY($1::uuid[])
        ORDER BY s.priority ASC, s.code ASC
        "#,
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await?;

    let mut by_user: std::collections::HashMap<Uuid, Vec<SsoIdentityBrief>> =
        std::collections::HashMap::new();
    for row in idents {
        by_user
            .entry(row.user_id)
            .or_default()
            .push(SsoIdentityBrief {
                provider_code: row.provider_code,
                display_name: row.display_name,
                provider_type: row.provider_type,
            });
    }

    let mut managed_by_user: std::collections::HashMap<Uuid, Vec<String>> =
        std::collections::HashMap::new();
    // Decided by the first row seen for a user, which the ordering above makes
    // the highest-precedence link — the one that owns the attributes.
    let mut username_unmanaged: std::collections::HashMap<Uuid, bool> =
        std::collections::HashMap::new();
    for row in managed {
        managed_by_user
            .entry(row.user_id)
            .or_default()
            .push(row.code);
        username_unmanaged
            .entry(row.user_id)
            .or_insert(row.skip_username);
    }

    #[derive(sqlx::FromRow)]
    struct AppRow {
        user_id: Uuid,
        client_id: String,
        client_name: String,
        enabled: bool,
    }
    // Page-scoped like the two decorations above: the consents join answers
    // "which platforms can this user sign into" for the whole page in one
    // query. A disabled platform still lists - the grant exists, the platform
    // just refuses sign-in.
    let apps = sqlx::query_as::<_, AppRow>(
        r#"
        SELECT o.user_id, c.client_id, c.client_name, c.enabled
        FROM oauth_consents o
        JOIN client_apps c ON c.client_id = o.client_id
        WHERE o.user_id = ANY($1::uuid[])
        ORDER BY c.client_name ASC, c.client_id ASC
        "#,
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await?;

    // Page-scoped session counts: one grouped query for the whole page.
    let session_counts: std::collections::HashMap<Uuid, i64> = sqlx::query_as(
        "SELECT user_id, COUNT(*) FROM sessions \
         WHERE user_id = ANY($1::uuid[]) AND expires_at > NOW() \
         GROUP BY user_id",
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await?
    .into_iter()
    .collect();

    let mut apps_by_user: std::collections::HashMap<Uuid, Vec<UserAppBrief>> =
        std::collections::HashMap::new();
    for row in apps {
        apps_by_user
            .entry(row.user_id)
            .or_default()
            .push(UserAppBrief {
                client_id: row.client_id,
                client_name: row.client_name,
                enabled: row.enabled,
            });
    }

    let users = users
        .into_iter()
        .map(|u| {
            let has_password = !u.password_hash.is_empty();
            let sso_identities = by_user.remove(&u.id).unwrap_or_default();
            let directory_sources = managed_by_user.remove(&u.id).unwrap_or_default();
            let directory_username_unmanaged = username_unmanaged.remove(&u.id).unwrap_or(false);
            let apps = apps_by_user.remove(&u.id).unwrap_or_default();
            let scim_managed = u.scim_managed;
            let active_sessions = *session_counts.get(&u.id).unwrap_or(&0);
            AdminUserListItem {
                user: PublicUser::from(u),
                has_password,
                sso_identities,
                directory_sources,
                directory_username_unmanaged,
                apps,
                scim_managed,
                active_sessions,
            }
        })
        .collect();
    Ok(Json(AdminUserList {
        users,
        total,
        limit,
        offset,
    }))
}

#[derive(Debug, serde::Serialize)]
struct SsoIdentityBrief {
    provider_code: String,
    display_name: String,
    provider_type: String,
}

/// One granted platform in the Directory row: the id is the stable key, the
/// name may be empty for clients that predate self-service registration (the
/// dashboard falls back to the id for display), and `enabled` distinguishes
/// "granted but the platform is off" from a live grant.
#[derive(Debug, serde::Serialize)]
struct UserAppBrief {
    client_id: String,
    client_name: String,
    enabled: bool,
}

#[derive(Debug, serde::Serialize)]
struct AdminUserListItem {
    #[serde(flatten)]
    user: PublicUser,
    has_password: bool,
    sso_identities: Vec<SsoIdentityBrief>,
    /// Directory sources owning this user's managed attributes, highest
    /// precedence first. Empty = not directory-managed, i.e. locally editable.
    directory_sources: Vec<String>,
    /// True when the owning link carries the username exception: the directory
    /// manages the account, but the username is the local admin's to set.
    directory_username_unmanaged: bool,
    /// The platforms this user can sign into: one entry per granted consent.
    /// A disabled platform still lists - the grant exists, sign-in is refused.
    apps: Vec<UserAppBrief>,
    /// True when the SCIM client owns this user's managed attributes. A separate
    /// field from `directory_sources` rather than another entry in it, because a
    /// source code is operator-chosen and `"scim"` is a valid code — one list
    /// could not tell them apart.
    scim_managed: bool,
    /// Live sessions for this account (the count only; the sessions themselves
    /// belong to the person — admins act per user via the sessions dialog).
    active_sessions: i64,
}

#[derive(Debug, Deserialize)]
struct EmailCheckQuery {
    email: String,
}

async fn check_email(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EmailCheckQuery>,
) -> AppResult<Json<serde_json::Value>> {
    require_staff_user(&state, &headers).await?;
    let email = q.email.trim().to_lowercase();
    let exists = if email.is_empty() {
        false
    } else {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&state.pool)
            .await?;
        n > 0
    };
    Ok(Json(json!({ "exists": exists })))
}

#[derive(Debug, Deserialize)]
struct UsernameCheckQuery {
    username: String,
}

async fn check_username(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<UsernameCheckQuery>,
) -> AppResult<Json<serde_json::Value>> {
    require_staff_user(&state, &headers).await?;
    let username = q.username.trim().to_lowercase();
    let exists = if username.is_empty() {
        false
    } else {
        let n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = $1 OR email = $1")
                .bind(&username)
                .fetch_one(&state.pool)
                .await?;
        n > 0
    };
    Ok(Json(json!({ "exists": exists })))
}

#[derive(Debug, Deserialize)]
struct PhoneCheckQuery {
    phone: String,
    exclude_id: Option<Uuid>,
}

async fn check_phone(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PhoneCheckQuery>,
) -> AppResult<Json<serde_json::Value>> {
    require_staff_user(&state, &headers).await?;
    let phone = q.phone.trim().to_string();
    let exists = if phone.is_empty() {
        false
    } else {
        phone_exists(&state.pool, &phone, q.exclude_id).await?
    };
    Ok(Json(json!({ "exists": exists })))
}

#[derive(Debug, Deserialize)]
struct CreateUserBody {
    email: String,
    /// The first-password rule: a password supplied here is set by SOMEONE
    /// ELSE, so it is a temporary credential — the account is forced to change
    /// it at first login regardless of `must_change_password`. Omitted (the
    /// default) creates a passwordless account and mints a one-time link the
    /// member sets their own password through; nothing is forced afterwards.
    password: Option<String>,
    username: Option<String>,
    display_name: Option<String>,
    role: Option<String>,
    groups: Option<Vec<String>>,
    phone: Option<String>,
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<CreateUserBody>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    let email = body.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::bad_request("invalid email"));
    }
    // Before the uniqueness checks: an address outside the allowlist is not a
    // duplicate problem, and reporting it as one would send the caller looking
    // for an account that does not exist.
    crate::admission::ensure_provision_allowed(
        &state,
        &email,
        crate::admission::via::ADMIN,
        crate::http::extract::user_agent(&headers),
        ip.as_deref(),
    )
    .await?;
    let email_exists: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1 OR username = $1")
            .bind(&email)
            .fetch_one(&state.pool)
            .await?;
    if email_exists > 0 {
        return Err(AppError::bad_request("email already exists"));
    }

    let username = normalize_username(body.username.as_deref());
    if let Some(u) = &username {
        let username_exists: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = $1 OR email = $1")
                .bind(u)
                .fetch_one(&state.pool)
                .await?;
        if username_exists > 0 {
            return Err(AppError::bad_request("username already exists"));
        }
    }
    // The first-password rule (validated when present; absence is the
    // link-provisioned default — see the password assembly below).
    if let Some(password) = body.password.as_deref().filter(|p| !p.is_empty()) {
        validate_password_strength(password, state.rt().password_min_length)
            .map_err(|e| AppError::bad_request(e.to_string()))?;
    }

    let role = Role::parse(body.role.as_deref().unwrap_or("member"))?;
    if !actor.can_assign_role(role) {
        return Err(AppError::forbidden("cannot assign this role"));
    }

    let display_name = body
        .display_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("user").to_string());
    let id = Uuid::new_v4();
    let sub = id.to_string();
    // The first-password rule. A password the caller supplied is someone
    // else's credential: temporary by definition, so the forced change is not
    // an option the body can turn off. No password: a passwordless account
    // whose first password comes from a one-time link — owner-set, so nothing
    // is forced afterwards (and `must_change_password` on a passwordless
    // account would be a trap: it cannot sign in to change anything).
    let supplied_password = body.password.as_deref().filter(|p| !p.is_empty());
    let password_hash = match supplied_password {
        Some(p) => hash_password_offloaded(p).await?,
        None => String::new(),
    };
    let groups = body.groups.unwrap_or_default();
    crate::groups::refuse_upstream_group_names(&state.pool, &groups).await?;
    let phone = normalize_phone(body.phone)?;
    if let Some(p) = &phone {
        if phone_exists(&state.pool, p, None).await? {
            return Err(AppError::bad_request("phone already exists"));
        }
    }

    let mut new_user = NewUser::new(id, &sub, &email, &display_name, &password_hash);
    new_user.role = role.as_str();
    new_user.username = username.as_deref();
    new_user.groups = &groups;
    new_user.phone = phone.as_deref();
    new_user.must_change_password = supplied_password.is_some();

    insert_user(&state.pool, &new_user)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.constraint() == Some("users_email_key") => {
                AppError::bad_request("email already exists")
            }
            sqlx::Error::Database(db) if db.constraint() == Some("users_phone_key") => {
                AppError::bad_request("phone already exists")
            }
            other => AppError::from(other),
        })?;
    // Read back separately: the INSERT's RETURNING evaluates against its
    // statement-start snapshot and cannot resolve brand-new group names that
    // signet_group_ids just created — the response would show empty groups for
    // a first-ever name while the row is correct.
    let user = user_by_id(&state.pool, id).await?;

    if supplied_password.is_some() {
        record_password_history(&state.pool, user.id, &user.password_hash).await?;
    }

    // The passwordless arm mints the member's setup link, exactly like the CLI
    // recovery path: mailed when the relay is configured, carried in the
    // response for the acting administrator when it is not. The token is never
    // logged or audited.
    let mut password_setup_link = None;
    let mut setup_link_notified = false;
    if supplied_password.is_none() {
        let token = random_token(32);
        sqlx::query("DELETE FROM password_reset_tokens WHERE user_id = $1")
            .bind(id)
            .execute(&state.pool)
            .await?;
        sqlx::query(
            "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::new_v4())
        .bind(id)
        .bind(sha256_hex(&token))
        .bind(chrono::Utc::now() + chrono::Duration::minutes(30))
        .execute(&state.pool)
        .await?;
        let link = format!("{}/reset-password?token={token}", state.public_base());
        let configured = crate::email::configured(&state).await;
        if configured {
            crate::outbox::enqueue_email(
                &state,
                &user.email,
                "Set your Signet password",
                &format!(
                    "An account was created for you at {base}.\n\n\
                     Use this link to set your password:\n\n{link}\n\n\
                     The link expires in 30 minutes and can be used once.",
                    base = state.public_base()
                ),
                state.config.dev_log_links,
            )
            .await
            .map_err(|_| {
                AppError::upstream("the setup email could not be queued; try again later")
            })?;
            setup_link_notified = true;
        } else {
            password_setup_link = Some(link);
        }
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "user.create",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({
                "email": user.email,
                "role": user.role,
                "password": if supplied_password.is_some() { "temporary, forced change" } else { "one-time link" },
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(serde_json::json!({
        "user": PublicUser::from(user),
        "password_setup_link": password_setup_link,
        "setup_link_notified": setup_link_notified,
    })))
}

#[derive(Debug, Deserialize)]
struct UpdateUserBody {
    email: Option<String>,
    username: Option<String>,
    display_name: Option<String>,
    role: Option<String>,
    password: Option<String>,
    status: Option<String>,
    mfa_required: Option<bool>,
    must_change_password: Option<bool>,
    groups: Option<Vec<String>>,
    phone: Option<String>,
}

async fn update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateUserBody>,
) -> AppResult<Json<PublicUser>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }

    // The founder account is the deployment's birth record: it cannot be
    // demoted to a lesser role (deletion is refused in `delete_user`). It CAN
    // be disabled — disabling is the one complete kill switch, and the
    // last-administrator guard still demands another active admin for it.
    if is_founder(&state.pool, id).await? && body.role.as_deref().is_some_and(|r| r != "admin") {
        return Err(AppError::forbidden(
            "the founder account cannot be demoted; it can be disabled instead",
        ));
    }

    // Administrators cannot take over another administrator's credential or
    // move their login identity: a directly set password is impersonation, and
    // a changed email or username silently relocates the account. The
    // credential path is the one-time link
    // (`POST /admin/users/{id}/password-reset`) — the owner sets their own
    // password — and the login identity changes through the owner's own
    // verified-email flow. Re-sending the stored value is not a write.
    if target.role == "admin" {
        if body.password.as_deref().is_some_and(|p| !p.is_empty()) {
            return Err(AppError::forbidden(
                "administrators cannot set another administrator's password; \
                 trigger a reset instead (POST /admin/users/{id}/password-reset)",
            ));
        }
        if body
            .email
            .as_deref()
            .map(|e| e.trim().to_lowercase())
            .is_some_and(|e| !e.is_empty() && e != target.email)
        {
            return Err(AppError::forbidden(
                "an administrator's login email is not editable here; the owner \
                 changes it through their own account menu",
            ));
        }
        if body
            .username
            .as_ref()
            .map(|u| normalize_username(Some(u.as_str())))
            .is_some_and(|u| u.as_deref() != target.username.as_deref())
        {
            return Err(AppError::forbidden(
                "an administrator's username is not editable here; the owner \
                 changes it through their own account menu",
            ));
        }
    }

    // Directory-owned attributes are read-only locally (§5). Checked here —
    // before any side effect such as password history or session revocation —
    // and against the *normalized* incoming value, so re-sending the current
    // value is not treated as a write.
    if let Some(authority) = crate::authority::managing_authority(&state.pool, id).await? {
        let attempts = [
            (
                "email",
                body.email
                    .as_deref()
                    .map(|e| e.trim().to_lowercase())
                    .is_some_and(|e| e != target.email),
            ),
            (
                "username",
                body.username.as_ref().is_some_and(|_| {
                    normalize_username(body.username.as_deref()) != target.username
                }),
            ),
            (
                "display_name",
                body.display_name
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|d| !d.is_empty() && d != target.display_name),
            ),
        ];
        for (field, changed) in attempts {
            if !changed {
                continue;
            }
            // The username exception on the owning link leaves the username to
            // the local admin — that is what it is for.
            if field == "username"
                && crate::authority::username_locally_owned(&state.pool, id).await?
            {
                continue;
            }
            if let Some(msg) = authority.write_error(field) {
                audit_managed_write_blocked(
                    &state,
                    &headers,
                    &actor,
                    id,
                    &authority,
                    field,
                    ip.clone(),
                )
                .await;
                return Err(AppError::forbidden(msg));
            }
        }
    }

    let email = if let Some(e) = body.email {
        let e = e.trim().to_lowercase();
        if e.is_empty() || !e.contains('@') {
            return Err(AppError::bad_request("invalid email"));
        }
        e
    } else {
        target.email.clone()
    };

    if email != target.email {
        // Moving an account onto a domain the allowlist excludes is the same act
        // as creating one there, and has to be refused the same way — otherwise
        // the list could be walked around with one `PUT` on an existing account,
        // which is the shape of a hole rather than of a policy.
        crate::admission::ensure_provision_allowed(
            &state,
            &email,
            crate::admission::via::ADMIN,
            crate::http::extract::user_agent(&headers),
            ip.as_deref(),
        )
        .await?;
        let email_exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE (email = $1 OR username = $1) AND id <> $2",
        )
        .bind(&email)
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
        if email_exists > 0 {
            return Err(AppError::bad_request("email already exists"));
        }
    }

    let username = if body.username.is_some() {
        normalize_username(body.username.as_deref())
    } else {
        target.username.clone()
    };
    if let Some(u) = &username {
        if target.username.as_deref() != Some(u.as_str()) {
            let username_exists: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM users WHERE (username = $1 OR email = $1) AND id <> $2",
            )
            .bind(u)
            .bind(id)
            .fetch_one(&state.pool)
            .await?;
            if username_exists > 0 {
                return Err(AppError::bad_request("username already exists"));
            }
        }
    }

    let display_name = body
        .display_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| target.display_name.clone());

    let role = if let Some(r) = body.role {
        let role = Role::parse(&r)?;
        if !actor.can_assign_role(role) {
            return Err(AppError::forbidden("cannot assign this role"));
        }
        // Managers cannot demote/promote involving admins (already blocked by can_mutate)
        role.as_str().to_string()
    } else {
        target.role.clone()
    };

    // One parse feeds the local intent, so an explicit `status` in the body
    // states it and an absent one leaves it as the target already has it.
    let requested_access = match body.status.as_deref() {
        None => None,
        Some("active") => Some(UserAccess::Enabled),
        Some("disabled") => Some(UserAccess::Disabled),
        Some(_) => return Err(AppError::bad_request("invalid status")),
    };
    let local_disabled = requested_access.map_or(target.local_disabled, UserAccess::local_disabled);
    // The state this request leaves behind: the admin states its own intent, the
    // upstream flags are untouched, and `status` is the answer from all three.
    // Used for the guards below; the UPDATE derives the same value in SQL.
    let status = status_from_flags(
        local_disabled,
        target.directory_disabled,
        target.scim_disabled,
    );

    if status == "disabled" && actor.id == id {
        return Err(AppError::bad_request("cannot disable yourself"));
    }

    // The last-admin guard runs *before* any side effect (password history,
    // session revocation) so a refused request leaves nothing half-applied.
    // Demoting or disabling an admin can empty the active admin set and re-arm
    // the public `/setup`, so the guard transaction below must still be held
    // when the UPDATE at the bottom commits.
    let mut admin_guard = None;
    if target.role == "admin" && (role != "admin" || status == "disabled") {
        admin_guard = Some(guard_last_admin(&state.pool, &[id]).await?);
    }

    let mfa_required = body.mfa_required.unwrap_or(target.mfa_required);
    // The first-password rule on updates, too: a password an administrator
    // writes for a member is someone else's credential — the member changes it
    // at first login, whatever the body asks for. (Administrator targets never
    // reach this point with a password at all: refused above.)
    let must_change_password = if body.password.as_deref().is_some_and(|p| !p.is_empty()) {
        true
    } else {
        body.must_change_password
            .unwrap_or(target.must_change_password)
    };
    let groups = body.groups.clone().unwrap_or_else(|| target.groups.clone());
    crate::groups::refuse_upstream_group_names(&state.pool, &groups).await?;
    let phone = if body.phone.is_some() {
        normalize_phone(body.phone)?
    } else {
        target.phone.clone()
    };
    if let Some(p) = &phone {
        if target.phone.as_deref() != Some(p.as_str())
            && phone_exists(&state.pool, p, Some(id)).await?
        {
            return Err(AppError::bad_request("phone already exists"));
        }
    }

    // `local_disabled` was derived above from the same parse as `status`.

    // If a new password is provided, validate strength + history before persisting.
    if let Some(pw) = body.password.as_deref() {
        if !pw.is_empty() {
            set_user_password(
                &state.pool,
                id,
                pw,
                state.rt().password_min_length,
                state.rt().password_history_size,
            )
            .await?;
            // An admin-set password retires everything the old one authorized:
            // the usual reason to reach for it is "this account is compromised",
            // so the attacker's live session and any delegated refresh token
            // must die with the old credential, not at the next login.
            crate::auth::session::revoke_all_sessions_notifying(&state, id).await?;
            crate::oidc::revoke_refresh_tokens_for_user(&state.pool, id).await?;
        }
    }

    // Recorded in the audit detail below: a password write is the one part of
    // this endpoint whose effect is invisible in the returned user row.
    let password_reset = body.password.as_deref().is_some_and(|p| !p.is_empty());

    // Built as a query first so the one statement can run on either executor:
    // the plain pool, or the last-admin guard's transaction. The UPDATE must
    // NOT read the row back in its own RETURNING: `signet_group_ids` creates
    // group rows for names it has never seen, and a statement's RETURNING
    // evaluates against the statement-start snapshot, so brand-new names would
    // resolve to nothing there (stored correctly, reported as empty). The read
    // happens in the statement below, whose snapshot sees the write.
    let update_sql = r#"
        UPDATE users
        SET email = $2, display_name = $3, role = $4,
            mfa_required = $5, must_change_password = $6, groups = signet_group_ids($7), phone = $8,
            username = $9, local_disabled = $10,
            status = CASE WHEN $10 OR directory_disabled OR scim_disabled
                          THEN 'disabled' ELSE 'active' END,
            updated_at = NOW()
        WHERE id = $1
        "#;
    let query = sqlx::query(update_sql)
        .bind(id)
        .bind(&email)
        .bind(&display_name)
        .bind(&role)
        .bind(mfa_required)
        .bind(must_change_password)
        .bind(groups)
        .bind(phone)
        .bind(&username)
        .bind(local_disabled);
    let rows = match admin_guard.as_mut() {
        Some(tx) => query.execute(&mut **tx).await,
        None => query.execute(&state.pool).await,
    }
    .map_err(|e| match e {
        sqlx::Error::Database(db) if db.constraint() == Some("users_email_key") => {
            AppError::bad_request("email already exists")
        }
        sqlx::Error::Database(db) if db.constraint() == Some("users_phone_key") => {
            AppError::bad_request("phone already exists")
        }
        sqlx::Error::Database(db) if db.constraint() == Some("users_username_key") => {
            AppError::bad_request("username already exists")
        }
        other => AppError::from(other),
    })?;
    if rows.rows_affected() == 0 {
        return Err(AppError::not_found("user not found"));
    }
    // Read the row back on the same executor the write ran on: until the
    // guard's transaction commits, the pool cannot see the new row at all.
    let user = match admin_guard.as_mut() {
        Some(tx) => crate::models::user_by_id_on(&mut **tx, id).await,
        None => crate::models::user_by_id_on(&state.pool, id).await,
    }
    .map_err(AppError::from)?;
    if let Some(tx) = admin_guard {
        tx.commit().await?;
    }

    if status == "disabled" {
        crate::auth::session::revoke_all_sessions_notifying(&state, id).await?;
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "user.update",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            // Before/after, plus whether a new password was set: the trail has
            // to distinguish "renamed the display name" from "took the account
            // over", which the old shape (result only) could not.
            detail: json!({
                "password_reset": password_reset,
                "before": {
                    "email": target.email,
                    "role": target.role,
                    "status": target.status,
                    "display_name": target.display_name,
                    "mfa_required": target.mfa_required,
                    "must_change_password": target.must_change_password,
                },
                "after": {
                    "email": user.email,
                    "role": user.role,
                    "status": user.status,
                    "display_name": user.display_name,
                    "mfa_required": user.mfa_required,
                    "must_change_password": user.must_change_password,
                },
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(PublicUser::from(user)))
}

async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if actor.id == id {
        return Err(AppError::bad_request("cannot delete yourself"));
    }
    let target = user_by_id(&state.pool, id).await?;
    // The founder is the deployment's birth record: it survives every
    // administrator change so the instance can always be identified. Disabling
    // it stays possible (the last-admin guard still applies) — that is the one
    // complete kill switch, and it is reversible.
    if is_founder(&state.pool, id).await? {
        return Err(AppError::forbidden(
            "the founder account cannot be deleted; disable it instead",
        ));
    }
    // Upstream deletions only disable (D3) and the same rule holds locally, so a
    // managed user is never hard-deleted — use the local disable intent instead.
    if let Some(authority) = crate::authority::managing_authority(&state.pool, id).await? {
        audit_managed_write_blocked(&state, &headers, &actor, id, &authority, "delete", ip).await;
        return Err(AppError::forbidden(authority.delete_error()));
    }
    // Deleting an admin can empty the active admin set and re-arm the public
    // `/setup`; the guard transaction must still be held when the DELETE
    // commits (see `guard_last_admin`).
    let mut admin_guard = None;
    if target.role == "admin" {
        admin_guard = Some(guard_last_admin(&state.pool, &[id]).await?);
    }
    // The back-channel targets must be collected BEFORE the delete: it
    // cascades the consents, so afterwards there is nothing left to query and
    // the relying parties would never learn the subject is gone.
    let backchannel_targets = crate::oidc::backchannel_targets(&state.pool, id).await;
    let query = sqlx::query("DELETE FROM users WHERE id = $1").bind(id);
    let res = match admin_guard.as_mut() {
        Some(tx) => query.execute(&mut **tx).await?,
        None => query.execute(&state.pool).await?,
    };
    if let Some(tx) = admin_guard {
        tx.commit().await?;
    }
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("user not found".into()));
    }
    if !backchannel_targets.is_empty() {
        let state = state.clone();
        let sub = target.sub.clone();
        tokio::spawn(async move {
            crate::oidc::fire_backchannel_logout_for_targets(&state, &sub, backchannel_targets)
                .await;
        });
    }
    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "user.delete",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({ "email": target.email, "role": target.role }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "user_delete",
        Some(id),
        Some(actor.id),
        crate::notify::events::admin_action(
            "Account deleted",
            &actor.email,
            &[
                ("Account", target.email.clone()),
                ("Role", target.role.clone()),
            ],
        ),
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// Triggers a one-time password-reset link for an account: the credential
/// path for administrators, whose passwords `PUT /admin/users/{id}` refuses to
/// set (a directly set password is impersonation; a link means the owner sets
/// their own).
///
/// With SMTP configured the link is mailed and nothing sensitive is returned.
/// Without one, the link comes back in the response — the caller is an
/// authenticated administrator, and the alternative is a recovery path that
/// does nothing on exactly the deployments that need it. The token is
/// single-use, 30 minutes, stored hashed; a repeat call invalidates the
/// previous link. Managed accounts are refused: their credential belongs to
/// the upstream.
async fn trigger_password_reset(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;

    if let Some(source) = crate::directory::enabled_managing_source(&state.pool, id).await? {
        return Err(AppError::bad_request(format!(
            "this account is managed by directory source {source}; its credential belongs to the directory"
        )));
    }
    if target.scim_managed {
        return Err(AppError::bad_request(
            "this account is managed by SCIM; its credential belongs to the upstream",
        ));
    }

    let token = random_token(32);
    // A repeat request invalidates the previous link, exactly like the public
    // reset path: an old link that someone intercepted stops working.
    sqlx::query("DELETE FROM password_reset_tokens WHERE user_id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?;
    sqlx::query(
        "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(id)
    .bind(sha256_hex(&token))
    .bind(chrono::Utc::now() + chrono::Duration::minutes(30))
    .execute(&state.pool)
    .await?;
    let link = format!("{}/reset-password?token={token}", state.public_base());

    let configured = crate::email::configured(&state).await;
    if configured {
        crate::outbox::enqueue_email(
            &state,
            &target.email,
            "Signet password reset",
            &format!(
                "A password reset was triggered for your account ({}) by an administrator.\n\n\
                 Use this link to set a new password:\n\n{link}\n\n\
                 The link expires in 30 minutes and can be used once.",
                target.email
            ),
            state.config.dev_log_links,
        )
        .await
        .map_err(|_| AppError::upstream("the reset email could not be queued; try again later"))?;
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "user.password_reset_triggered",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({
                "via": "admin",
                "email": target.email,
                "notified": configured,
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "notified": configured,
        // Only present without SMTP: the acting administrator is the delivery
        // channel of last resort. With SMTP configured the link exists solely
        // in the target's mailbox and must never echo back here.
        "link": (!configured).then_some(link),
    })))
}

/// True when `id` is the instance's founder account (migration `046`).
async fn is_founder(pool: &sqlx::PgPool, id: Uuid) -> AppResult<bool> {
    let row: Option<(bool,)> = sqlx::query_as("SELECT is_founder FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|(flag,)| flag).unwrap_or(false))
}

async fn disable_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<PublicUser>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if actor.id == id {
        return Err(AppError::bad_request("cannot disable yourself"));
    }
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }
    let user = set_user_access(&state, id, UserAccess::Disabled).await?;
    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "user.disable",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "email": user.email }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    // The suspended person learns first; the other administrators learn too,
    // because a suspension nobody ordered is an incident either way.
    crate::notify::dispatch(
        &state,
        "account_disabled",
        Some(user.id),
        Some(actor.id),
        crate::notify::events::account_disabled(&user.email),
    )
    .await;
    crate::notify::dispatch(
        &state,
        "account_disabled_admin",
        Some(user.id),
        Some(actor.id),
        crate::notify::events::admin_action(
            "Account suspended",
            &actor.email,
            &[("Account", user.email.clone())],
        ),
    )
    .await;
    Ok(Json(PublicUser::from(user)))
}

async fn enable_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<PublicUser>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }
    let user = set_user_access(&state, id, UserAccess::Enabled).await?;
    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "user.enable",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "email": user.email }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "account_enabled",
        Some(user.id),
        Some(actor.id),
        crate::notify::events::account_enabled(&user.email),
    )
    .await;
    crate::notify::dispatch(
        &state,
        "account_enabled_admin",
        Some(user.id),
        Some(actor.id),
        crate::notify::events::admin_action(
            "Account restored",
            &actor.email,
            &[("Account", user.email.clone())],
        ),
    )
    .await;
    Ok(Json(PublicUser::from(user)))
}

#[derive(Debug, Deserialize)]
struct BatchDisableBody {
    ids: Vec<Uuid>,
}

async fn batch_disable_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<BatchDisableBody>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if body.ids.is_empty() {
        return Err(AppError::bad_request("ids required"));
    }
    if body.ids.contains(&actor.id) {
        return Err(AppError::bad_request("cannot disable yourself"));
    }

    // Which of the ids exist and which the actor may touch, in one query. The
    // per-user version was a `user_by_id` each, and a `set_user_access` and a
    // session delete after that.
    let targets: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, role FROM users WHERE id = ANY($1::uuid[])")
            .bind(&body.ids)
            .fetch_all(&state.pool)
            .await?;

    let allowed: Vec<Uuid> = targets
        .into_iter()
        .filter(|(_, role)| actor.can_mutate_role(role))
        .map(|(id, _)| id)
        .collect();

    // Read back rather than counted: a user deleted between the two statements
    // is not disabled, which is what the loop's `NotFound` arm did too.
    let disabled = disable_users(&state, &allowed).await?;

    // The single-user endpoint records one event per disable; this one recorded
    // none at all, so a bulk disable left no trace of who was affected.
    let events: Vec<AuditEvent> = disabled
        .iter()
        .map(|(id, email)| AuditEvent {
            actor: Some(actor.clone()),
            action: "user.disable",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({ "email": email, "bulk": true }),
            ip: ip.clone(),
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        })
        .collect();
    let count = events.len() as i64;
    // Addresses are collected before the events move into the recorder: the
    // digest needs them, and the audit rows carry the same list in `detail`.
    let emails: Vec<String> = disabled.iter().map(|(_, email)| email.clone()).collect();
    crate::audit::record_many(&state, events).await;

    // The suspended person is told, one message each, exactly like the
    // single-user endpoint: "administrators hear once, the affected person
    // always" is the split, and a bulk action does not change the second half.
    for (id, email) in &disabled {
        crate::notify::dispatch(
            &state,
            "account_disabled",
            Some(*id),
            Some(actor.id),
            crate::notify::events::account_disabled(email),
        )
        .await;
    }

    // The administrators hear once: one message per administrator, not one per
    // account. A bulk disable of two hundred people is one incident, and two
    // hundred mails would be the fastest way to make every later alert
    // ignorable. The name list in the digest is capped: a five-thousand-row
    // import is exactly when nobody reads a five-thousand-line mail, and the
    // audit log holds the full list.
    if !emails.is_empty() {
        const MAX_NAMES: usize = 50;
        let mut list = String::new();
        for email in emails.iter().take(MAX_NAMES) {
            list.push_str(email);
            list.push('\n');
        }
        if emails.len() > MAX_NAMES {
            list.push_str(&format!(
                "… and {} more (the audit log has the full list)\n",
                emails.len() - MAX_NAMES
            ));
        }
        let digest = format!(
            "{} account{} suspended in one action.\n\n{}\n\
             If you did not expect this, review the administrators and the audit log immediately.",
            count,
            if count == 1 { " was" } else { "s were" },
            list,
        );
        for r in crate::notify::admin_peers(&state, &actor).await {
            if let Err(e) = sqlx::query(
                "INSERT INTO user_notifications (id, user_id, alert_key, subject, body) \
                 VALUES ($1, $2, 'account_disabled_admin', $3, $4)",
            )
            .bind(Uuid::new_v4())
            .bind(r.user_id)
            .bind("Signet: accounts suspended in bulk")
            .bind(&digest)
            .execute(&state.pool)
            .await
            {
                tracing::warn!(error = %e, "bulk-disable in-app digest insert failed");
            }
            if let Err(e) = crate::outbox::enqueue_email(
                &state,
                &r.email,
                "Signet: accounts suspended in bulk",
                &digest,
                true,
            )
            .await
            {
                tracing::warn!(error = %e, "bulk-disable digest enqueue failed");
            }
        }
    }

    Ok(Json(serde_json::json!({ "disabled": count })))
}

/// All third-party identities linked to a user, for the admin detail view.
async fn get_user_identities(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    // Both calls guard: staff-only, and the user must exist.
    require_staff_user(&state, &headers).await?;
    user_by_id(&state.pool, id).await?;
    let rows: Vec<(
        String,
        String,
        Option<String>,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT ui.provider_code, p.display_name, ui.email, ui.linked_at \
         FROM user_identities ui \
         JOIN upstream_providers p ON p.code = ui.provider_code \
         WHERE ui.user_id = $1 ORDER BY ui.linked_at",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|(code, name, email, at)| {
            json!({
                "provider_code": code,
                "provider_name": name,
                "email": email,
                "linked_at": at.to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(json!({ "identities": items })))
}

/// Admin force-unlink: removes a third-party identity from a user's account.
///
/// The same guard as the self-service unlink applies — the user must keep at
/// least one login method afterwards — and the owner hears about it (the
/// identity_unlink alert is mandatory, so a hijacker cannot hide the removal
/// and the owner learns either way).
async fn force_unlink_identity(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path((id, provider_code)): Path<(Uuid, String)>,
) -> AppResult<Json<Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }

    // Lockout guard, mirrored from the self-service unlink: the account must
    // keep a usable password or another identity.
    let has_password = !target.password_hash.is_empty();
    let linked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_identities WHERE user_id = $1")
        .bind(target.id)
        .fetch_one(&state.pool)
        .await?;
    if !has_password && linked <= 1 {
        return Err(AppError::bad_request("cannot unlink the last login method"));
    }

    let deleted =
        sqlx::query("DELETE FROM user_identities WHERE user_id = $1 AND provider_code = $2")
            .bind(target.id)
            .bind(&provider_code)
            .execute(&state.pool)
            .await?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::not_found("identity not linked"));
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "auth.identity.unlink",
            resource_type: "user",
            resource_id: Some(target.id.to_string()),
            detail: json!({ "provider": provider_code, "via": "admin" }),
            ip: ip.clone(),
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    // The owner hears (mandatory alert): their login surface changed by an
    // administrator's hand.
    crate::notify::dispatch(
        &state,
        "identity_unlink",
        Some(target.id),
        Some(actor.id),
        crate::notify::events::identity_unlinked(&target.email, &provider_code),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

/// The platforms this user can sign into: one row per granted consent, joined
/// with the client so a disabled platform stays visible (the grant exists, the
/// platform just refuses sign-in). Backs the Directory row's count badge and
/// its detail dialog.
async fn list_user_apps(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    require_staff_user(&state, &headers).await?;
    user_by_id(&state.pool, id).await?;
    Ok(Json(
        json!({ "apps": user_app_rows(&state.pool, id).await? }),
    ))
}

/// One user's consents joined with their client, newest grant first, shaped
/// for the dashboard dialog.
async fn user_app_rows(pool: &PgPool, user_id: Uuid) -> AppResult<Vec<serde_json::Value>> {
    let rows: Vec<(String, String, bool, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        r#"
        SELECT c.client_id, c.client_name, c.enabled, o.scopes, o.granted_at
        FROM oauth_consents o
        JOIN client_apps c ON c.client_id = o.client_id
        WHERE o.user_id = $1
        ORDER BY o.granted_at DESC, c.client_id ASC
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(client_id, client_name, enabled, scopes, granted_at)| {
            json!({
                "client_id": client_id,
                "client_name": client_name,
                "enabled": enabled,
                "scopes": scopes.split_whitespace().collect::<Vec<_>>(),
                "granted_at": granted_at,
            })
        })
        .collect())
}

/// Withdraws one platform's grant on an administrator's judgement: the consent
/// goes, and the platform's outstanding refresh tokens for this user are
/// revoked, so a withdrawn app cannot keep acting for them. The same two
/// effects the self-service revoke applies - driven from the Directory for a
/// leaver or an abused grant the user cannot see.
async fn revoke_user_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path((id, client_id)): Path<(Uuid, String)>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    user_by_id(&state.pool, id).await?;
    let client_name: String =
        sqlx::query_scalar("SELECT client_name FROM client_apps WHERE client_id = $1")
            .bind(&client_id)
            .fetch_optional(&state.pool)
            .await?
            .unwrap_or_default();

    let mut tx = state.pool.begin().await?;
    let deleted = sqlx::query("DELETE FROM oauth_consents WHERE user_id = $1 AND client_id = $2")
        .bind(id)
        .bind(&client_id)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::NotFound("consent not found".into()));
    }
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = NOW() \
         WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL",
    )
    .bind(id)
    .bind(&client_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "oauth.consent_revoke",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({
                "client_id": client_id,
                "client_name": client_name,
                "via": "admin",
            }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: Some(client_id.clone()),
        },
    )
    .await;

    // The refreshed list is the response, so the dialog updates in one round
    // trip and a stale row cannot be revoked twice against a closed consent.
    Ok(Json(
        json!({ "apps": user_app_rows(&state.pool, id).await? }),
    ))
}

async fn revoke_user_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }
    let revoked = crate::auth::session::revoke_all_sessions_notifying(&state, id).await?;
    let actor_id = actor.id;
    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "user.sessions_revoked",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({ "email": target.email, "revoked": revoked }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    if revoked > 0 {
        // The account hears which of its standing sessions were just ended;
        // the alert is on by default (same class as identity unlink).
        crate::notify::dispatch(
            &state,
            "sessions_revoked",
            Some(id),
            Some(actor_id),
            crate::notify::events::sessions_revoked(&target.email, revoked as usize),
        )
        .await;
    }
    Ok(Json(json!({ "revoked": revoked })))
}

/// The target user's live sessions: the list behind the Directory row's
/// Sessions badge. One row per signed-in device — the platform the dashboard
/// parses from the user agent, the sign-in and last-seen times, the client IP.
async fn get_user_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> AppResult<Json<Value>> {
    require_staff_user(&state, &headers).await?;
    user_by_id(&state.pool, id).await?;
    type SessionRow = (
        Uuid,
        Option<String>,
        Option<String>,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    );
    let rows: Vec<SessionRow> = sqlx::query_as(
        "SELECT id, ip, user_agent, created_at, last_seen_at, expires_at \
         FROM sessions WHERE user_id = $1 \
         ORDER BY last_seen_at DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    let sessions: Vec<Value> = rows
        .iter()
        .map(
            |(sid, ip, user_agent, created_at, last_seen_at, expires_at)| {
                // The platform columns the panel renders come from the same
                // parser the audit rows use, so the Directory panel and the
                // audit log name a device identically.
                let (browser, os) = user_agent
                    .as_deref()
                    .map(crate::http::user_agent::parse)
                    .unwrap_or((None, None));
                json!({
                    "id": sid,
                    "ip": ip,
                    "user_agent": user_agent,
                    "browser": browser,
                    "os": os,
                    "created_at": created_at.to_rfc3339(),
                    "last_seen_at": last_seen_at.to_rfc3339(),
                    "expires_at": expires_at.to_rfc3339(),
                })
            },
        )
        .collect();
    Ok(Json(json!({ "sessions": sessions })))
}

/// Signs out one of the target user's sessions (one device). Deliberately the
/// self-service semantics: no back-channel logout — kicking a single device is
/// not an account-wide sign-out, so the RP notification that ends *every* RP
/// session of the subject stays reserved for the account-wide funnel; the
/// session's access token is short-lived and introspection-aware.
async fn revoke_user_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path((id, sid)): Path<(Uuid, Uuid)>,
) -> AppResult<Json<Value>> {
    let actor = require_staff_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let target = user_by_id(&state.pool, id).await?;
    if !actor.can_mutate_user(&target) {
        return Err(AppError::forbidden("cannot modify this user"));
    }
    let removed = crate::auth::session::revoke_session_by_id(&state.pool, id, sid).await?;
    if !removed {
        return Err(AppError::NotFound("session not found".into()));
    }
    let actor_id = actor.id;
    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "user.session_revoked",
            resource_type: "user",
            resource_id: Some(id.to_string()),
            detail: json!({ "email": target.email, "session_id": sid.to_string() }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    // The account hears that one of its signed-in devices was just signed out.
    crate::notify::dispatch(
        &state,
        "session_revoked",
        Some(id),
        Some(actor_id),
        crate::notify::events::session_revoked(&target.email),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// Records a refused local write to a directory-owned attribute.
///
/// The refusal itself is visible in the API response; the audit entry keeps the
/// attempt on record even though nothing changed.
async fn audit_managed_write_blocked(
    state: &AppState,
    headers: &HeaderMap,
    actor: &User,
    user_id: Uuid,
    authority: &crate::authority::Authority,
    field: &str,
    ip: Option<String>,
) {
    record(
        state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: crate::directory::AUDIT_MANAGED_WRITE_BLOCKED,
            resource_type: "user",
            resource_id: Some(user_id.to_string()),
            detail: json!({ "source": authority.code(), "field": field }),
            ip,
            user_agent: crate::http::extract::user_agent(headers),
            client_id: None,
        },
    )
    .await;
}
