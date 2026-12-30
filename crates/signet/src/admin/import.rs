use super::users::resolve_group_filter;
use super::{
    guard_last_admin, normalize_phone, phone_exists, require_admin_user, require_staff_user,
};
use crate::audit::{record, AuditEvent};
use crate::auth::password::{hash_password_offloaded, validate_password_strength};
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::models::normalize_username;
use crate::roles::Role;
use crate::state::AppState;
use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::SocketAddr;
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/users/import", post(import_users))
        .route("/admin/users/export", get(export_users))
}

// ── Bulk import / export ─────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct ImportUserRow {
    email: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    groups: Option<Vec<String>>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ImportUsersBody {
    users: Vec<ImportUserRow>,
    /// When true, rows whose email already exists get their profile fields
    /// updated instead of being skipped. Passwords are never updated by import.
    #[serde(default)]
    update: bool,
    /// When true, validate every row and report what *would* happen without
    /// writing anything. The response carries the same created/updated/skipped/
    /// errors shape as a real run, so the operator can review before committing.
    #[serde(default)]
    dry_run: bool,
}

/// One import row's update, on whichever executor its guard dictates.
/// One import row's update. `Option` fields are the row's contract: absent
/// means "keep what is stored", not "reset to the default" — an import whose
/// rows only carry `display_name` must not silently blank groups, phones and
/// roles (that was a mass-demotion-and-data-loss path). The role still applies
/// when the row carries it: imports are the supported way to promote in bulk.
async fn apply_import_update<'c, E>(
    executor: E,
    id: Uuid,
    display_name: Option<&str>,
    role: Option<&str>,
    groups: Option<&[String]>,
    phone: Option<&str>,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error>
where
    E: sqlx::PgExecutor<'c>,
{
    sqlx::query(
        r#"
        UPDATE users SET
            display_name = COALESCE($2, display_name),
            role = COALESCE($3, role),
            groups = signet_group_ids($4),
            phone = COALESCE($5, phone),
            updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(id)
    .bind(display_name)
    .bind(role)
    .bind(groups)
    .bind(phone)
    .execute(executor)
    .await
}

/// Bulk-creates (and optionally updates) users from a JSON array.
///
/// Per-row errors do not abort the batch — a 300-row import should not die on
/// row 297 — but every failure is reported with its index so the operator can
/// fix and re-submit just those rows. Rows are attempted in order and a unique
/// violation from a concurrent write surfaces as that row's error.
///
/// With `dry_run` the handler runs every validation gate and classifies each
/// row exactly as a real run would, but performs no writes: no user rows and
/// no audit events. In-batch duplicates are tracked locally, since a dry run
/// cannot see an earlier row's insert in the database the way a real run does.
/// One already-present account as the import-update branch sees it: the
/// columns a row may merge over.
#[derive(Debug, sqlx::FromRow)]
struct ImportExisting {
    id: Uuid,
    role: String,
    display_name: String,
    groups: Option<Vec<String>>,
    phone: Option<String>,
}

impl ImportExisting {
    fn parts(self) -> (Uuid, String, String, Option<Vec<String>>, Option<String>) {
        (
            self.id,
            self.role,
            self.display_name,
            self.groups,
            self.phone,
        )
    }
}

async fn import_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    ConnectInfo(_addr): ConnectInfo<SocketAddr>,
    Json(body): Json<ImportUsersBody>,
) -> AppResult<Json<Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    if body.users.is_empty() {
        return Err(AppError::bad_request("users array is empty"));
    }
    if body.users.len() > 1000 {
        return Err(AppError::bad_request(
            "at most 1000 rows per import; split the file",
        ));
    }

    let mut created: Vec<String> = Vec::new();
    let mut per_row_events: Vec<crate::audit::AuditEvent> = Vec::new();
    let mut updated: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    // Only populated under dry_run: rows the batch itself would create, so a
    // later duplicate row is classified against them like a real run would be.
    let mut seen_emails = HashSet::new();
    let mut seen_usernames = HashSet::new();
    let mut seen_phones = HashSet::new();

    for (idx, row) in body.users.into_iter().enumerate() {
        // Row-local capture so a per-row failure names the row, not the batch.
        let email = row.email.trim().to_lowercase();
        if email.is_empty() || !email.contains('@') {
            errors.push(json!({ "row": idx, "email": email, "error": "invalid email" }));
            continue;
        }
        // The row's role is optional: create-mode defaults to member, while
        // update-mode keeps the account's current role (an import whose rows
        // carry no role must never silently demote anyone).
        let requested_role = match row.role.as_deref() {
            None => None,
            Some(r) => match Role::parse(r) {
                Ok(r) => Some(r),
                Err(e) => {
                    errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
                    continue;
                }
            },
        };

        // Under dry_run the seen-set stands in for the database: an earlier
        // row's insert is not observable there, so a duplicate is reported as
        // "already present" exactly as the real run's SELECT would find it.
        // The placeholder id is never bound — dry_run skips every write.
        let already_touched = body.dry_run && !seen_emails.insert(email.clone());
        let existing: Option<ImportExisting> = if already_touched {
            Some(ImportExisting {
                id: Uuid::nil(),
                role: String::new(),
                display_name: String::new(),
                groups: None,
                phone: None,
            })
        } else {
            sqlx::query_as(
                "SELECT id, role, display_name, \
                 signet_group_names(groups) AS groups, \
                 phone FROM users WHERE email = $1 OR username = $1",
            )
            .bind(&email)
            .fetch_optional(&state.pool)
            .await?
        };

        if let Some(existing) = existing {
            let (id, existing_role, existing_display, existing_groups, existing_phone) =
                existing.parts();
            if !body.update {
                skipped.push(email);
                continue;
            }
            // Update-only profile fields; role honored, passwords untouched.
            // An omitted field keeps what is stored: an import whose rows only
            // carry display_name must not blank groups, phones and roles.
            let role = requested_role
                .unwrap_or_else(|| Role::parse(&existing_role).unwrap_or(Role::Member));
            if !actor.can_assign_role(role) {
                errors.push(
                    json!({ "row": idx, "email": email, "error": "cannot assign this role" }),
                );
                continue;
            }
            let display_name = row
                .display_name
                .clone()
                .unwrap_or_else(|| existing_display.clone());
            let groups = row
                .groups
                .clone()
                .unwrap_or_else(|| existing_groups.unwrap_or_default());
            crate::groups::refuse_upstream_group_names(&state.pool, &groups).await?;
            let phone = match row.phone.clone() {
                Some(p) => normalize_phone(Some(p))?,
                None => existing_phone.clone(),
            };
            // `/setup` re-arms when the last active administrator goes, so a
            // row that would demote the only one is refused — the same answer
            // the admin API gives, reported as this row's error. A dry run
            // answers too: the guard's transaction is only ever rolled back.
            let demotes_admin = existing_role == "admin" && role.as_str() != "admin";
            let guard = if demotes_admin {
                match guard_last_admin(&state.pool, &[id]).await {
                    Ok(tx) => Some(tx),
                    Err(e) => {
                        errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
                        continue;
                    }
                }
            } else {
                None
            };
            if body.dry_run {
                updated.push(email);
                continue;
            }
            let result = match guard {
                Some(mut tx) => match apply_import_update(
                    &mut *tx,
                    id,
                    Some(&display_name),
                    Some(role.as_str()),
                    Some(&groups),
                    phone.as_deref(),
                )
                .await
                {
                    Ok(_) => tx.commit().await.map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                },
                None => apply_import_update(
                    &state.pool,
                    id,
                    Some(&display_name),
                    Some(role.as_str()),
                    Some(&groups),
                    phone.as_deref(),
                )
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            };
            match result {
                Ok(()) => {
                    per_row_events.push(crate::audit::AuditEvent {
                        actor: Some(actor.clone()),
                        action: "user.update",
                        resource_type: "user",
                        resource_id: Some(id.to_string()),
                        detail: json!({ "via": "import", "email": email }),
                        ip: ip.clone(),
                        user_agent: crate::http::extract::user_agent(&headers),
                        client_id: None,
                    });
                    updated.push(email);
                }
                Err(error) => {
                    errors.push(json!({ "row": idx, "email": email, "error": error }));
                }
            }
            continue;
        }

        // New row: same validation gates the single-create handler applies.
        if body.dry_run {
            // The shared admission helper audits every blocked attempt; a
            // preview is not an attempt, so apply the same domain rule
            // without the audit write.
            let domains =
                crate::admission::allowed_domains(&state.pool, &state.config.allowed_email_domains)
                    .await?;
            if !crate::admission::allows(&domains, &email) {
                let msg = match crate::admission::domain_of(&email) {
                    Some(domain) => format!("the {domain} email domain is not allowed"),
                    None => "this email domain is not allowed".to_string(),
                };
                errors.push(json!({ "row": idx, "email": email, "error": msg }));
                continue;
            }
        } else if let Err(e) = crate::admission::ensure_provision_allowed(
            &state,
            &email,
            crate::admission::via::ADMIN,
            crate::http::extract::user_agent(&headers),
            ip.as_deref(),
        )
        .await
        {
            errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
            continue;
        }
        let password_hash = match row.password.as_deref() {
            Some(pw) if !pw.is_empty() => {
                match validate_password_strength(pw, state.rt().password_min_length) {
                    // dry_run never stores the hash, so skip the expensive
                    // argon2 pass; strength is what the preview reports on.
                    Ok(()) if body.dry_run => String::new(),
                    Ok(()) => hash_password_offloaded(pw).await?,
                    Err(e) => {
                        errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
                        continue;
                    }
                }
            }
            // No password: the account starts passwordless (SSO/reset only),
            // exactly like a JIT-provisioned member.
            _ => String::new(),
        };
        let username = normalize_username(row.username.as_deref());
        if let Some(u) = &username {
            let username_exists: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = $1 OR email = $1")
                    .bind(u)
                    .fetch_one(&state.pool)
                    .await?;
            if username_exists > 0 || (body.dry_run && !seen_usernames.insert(u.clone())) {
                errors.push(
                    json!({ "row": idx, "email": email, "error": "username already exists" }),
                );
                continue;
            }
        }
        let phone_check = match normalize_phone(row.phone.clone()) {
            Ok(p) => p,
            Err(e) => {
                errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
                continue;
            }
        };
        if let Some(p) = &phone_check {
            if phone_exists(&state.pool, p, None).await?
                || (body.dry_run && !seen_phones.insert(p.clone()))
            {
                errors.push(json!({ "row": idx, "email": email, "error": "phone already exists" }));
                continue;
            }
        }
        let display_name = row
            .display_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| email.split('@').next().unwrap_or("user").to_string());
        let id = Uuid::new_v4();
        let role = requested_role.unwrap_or(Role::Member);
        if !actor.can_assign_role(role) {
            errors.push(json!({ "row": idx, "email": email, "error": "cannot assign this role" }));
            continue;
        }
        let sub = id.to_string();
        let groups = row.groups.clone().unwrap_or_default();
        crate::groups::refuse_upstream_group_names(&state.pool, &groups).await?;
        let phone = match normalize_phone(row.phone.clone()) {
            Ok(p) => p,
            Err(e) => {
                errors.push(json!({ "row": idx, "email": email, "error": e.to_string() }));
                continue;
            }
        };
        let mut new_user =
            crate::models::NewUser::new(id, &sub, &email, &display_name, &password_hash);
        new_user.role = role.as_str();
        new_user.username = username.as_deref();
        new_user.phone = phone.as_deref();
        new_user.groups = &groups;
        // The first-password rule: a password the import carries was written by
        // whoever prepared the file, so the member changes it at first login.
        // A passwordless row starts like a link-provisioned account — nothing
        // to change until a credential exists.
        new_user.must_change_password = !password_hash.is_empty();
        if body.dry_run {
            created.push(email);
            continue;
        }
        match crate::models::insert_user(&state.pool, &new_user).await {
            // Per-row user.create events: the aggregate import event records
            // the batch, but the audit trail's promise is one traceable event
            // per account.
            Ok(()) => {
                per_row_events.push(crate::audit::AuditEvent {
                    actor: Some(actor.clone()),
                    action: "user.create",
                    resource_type: "user",
                    resource_id: Some(new_user.id.to_string()),
                    detail: json!({ "via": "import", "email": email }),
                    ip: ip.clone(),
                    user_agent: crate::http::extract::user_agent(&headers),
                    client_id: None,
                });
                created.push(email);
            }
            Err(e) => {
                let msg = match &e {
                    sqlx::Error::Database(db) if db.constraint() == Some("users_email_key") => {
                        "email already exists".to_string()
                    }
                    sqlx::Error::Database(db) if db.constraint() == Some("users_username_key") => {
                        "username already exists".to_string()
                    }
                    other => other.to_string(),
                };
                errors.push(json!({ "row": idx, "email": email, "error": msg }));
            }
        }
    }

    if !body.dry_run {
        crate::audit::record_many(&state, per_row_events).await;

        record(
            &state,
            AuditEvent {
                actor: Some(actor),
                action: "user.import",
                resource_type: "user",
                resource_id: None,
                detail: json!({
                    "created": created.len(),
                    "updated": updated.len(),
                    "skipped": skipped.len(),
                    "errors": errors.len(),
                }),
                ip,
                user_agent: crate::http::extract::user_agent(&headers),
                client_id: None,
            },
        )
        .await;
    }

    Ok(Json(json!({
        "dry_run": body.dry_run,
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "errors": errors,
    })))
}

#[derive(Debug, Deserialize)]
struct ExportUsersQuery {
    group_id: Option<String>,
    #[serde(default)]
    include_descendants: bool,
}

/// CSV export of the user directory (same shape the list API returns).
///
/// Formula-neutralizing like the audit export: user-chosen fields (emails,
/// names, groups) land in spreadsheet cells unescaped otherwise.
async fn export_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ExportUsersQuery>,
) -> AppResult<axum::response::Response> {
    require_staff_user(&state, &headers).await?;
    let (group_ids, ungrouped) =
        resolve_group_filter(&state, q.group_id.as_deref(), q.include_descendants).await?;
    #[derive(sqlx::FromRow)]
    struct ExportRow {
        email: String,
        username: Option<String>,
        display_name: String,
        role: String,
        status: String,
        groups: Vec<String>,
        phone: Option<String>,
    }
    let rows: Vec<ExportRow> = sqlx::query_as(
        "SELECT email, username, display_name, role, status, \
                signet_group_names(groups) AS groups, phone FROM users u \
         WHERE ($1::uuid[] IS NULL OR u.groups && $1::uuid[] OR u.directory_groups && $1::uuid[]) \
           AND (NOT $2 OR (cardinality(u.groups) = 0 AND cardinality(u.directory_groups) = 0)) \
         ORDER BY u.created_at",
    )
    .bind(&group_ids)
    .bind(ungrouped)
    .fetch_all(&state.pool)
    .await?;

    let mut out = String::from("email,username,display_name,role,status,groups,phone\n");
    for ExportRow {
        email,
        username,
        display_name,
        role,
        status,
        groups,
        phone,
    } in rows
    {
        let groups = groups.join(" ");
        out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            crate::audit::csv_cell(&email),
            crate::audit::csv_cell(username.as_deref().unwrap_or_default()),
            crate::audit::csv_cell(&display_name),
            crate::audit::csv_cell(&role),
            crate::audit::csv_cell(&status),
            crate::audit::csv_cell(&groups),
            crate::audit::csv_cell(phone.as_deref().unwrap_or_default()),
        ));
    }

    let mut response = axum::response::Response::builder()
        .status(axum::http::StatusCode::OK)
        .body(axum::body::Body::from(out))
        .expect("static CSV response parts");
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    response.headers_mut().insert(
        axum::http::header::CONTENT_DISPOSITION,
        axum::http::HeaderValue::from_static("attachment; filename=\"users.csv\""),
    );
    Ok(response)
}
