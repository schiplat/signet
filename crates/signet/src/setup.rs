use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use uuid::Uuid;

use crate::audit::{record, AuditEvent};
use crate::auth::password::{
    hash_password_offloaded, record_password_history, validate_password_strength,
};
use crate::auth::session::{create_session, session_cookie};
use crate::bootstrap::admin_exists;
use crate::error::{AppError, AppResult};
use crate::http::extract::{client_ip, user_agent};
use crate::models::{insert_user, NewUser, PublicUser};
use crate::state::AppState;

/// Advisory lock key serializing concurrent first-run setups (hex for "Signet").
///
/// `pub(crate)` because the admin-side last-admin guard
/// ([`crate::admin::guard_last_admin`]) must hold the *same* lock: `/setup`
/// re-arms the moment no active admin exists, so an admin demotion, disable or
/// deletion has to be serialized against the setup probe as well as against
/// other admin-lifecycle writes.
pub(crate) const SETUP_LOCK_KEY: i64 = 0x5369_676E_6574;

/// Takes the setup advisory lock on `executor` (expected to be a transaction,
/// so the lock is held until that transaction commits or rolls back).
pub(crate) async fn lock_setup<'c, E>(executor: E) -> Result<(), sqlx::Error>
where
    E: sqlx::PgExecutor<'c>,
{
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SETUP_LOCK_KEY)
        .execute(executor)
        .await
        .map(|_| ())
}

/// The accounts in `ids` that a batch disable must leave active, because
/// taking them down would empty the admin set — which re-arms `/setup`.
///
/// Takes the setup advisory lock, so the answer holds until `tx` commits. When
/// every active administrator is in `ids`, exactly one is held back — the
/// longest-standing account — so the rest of the batch can still proceed.
pub async fn last_admin_holdback(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ids: &[Uuid],
) -> Result<Vec<Uuid>, sqlx::Error> {
    lock_setup(&mut **tx).await?;
    let targeted: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM users \
         WHERE id = ANY($1) AND role = 'admin' AND status = 'active' \
         ORDER BY created_at, id",
    )
    .bind(ids)
    .fetch_all(&mut **tx)
    .await?;
    if targeted.is_empty() {
        return Ok(Vec::new());
    }
    let others: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users \
         WHERE role = 'admin' AND status = 'active' AND id <> ALL($1)",
    )
    .bind(&targeted)
    .fetch_one(&mut **tx)
    .await?;
    Ok(if others == 0 {
        targeted[..1].to_vec()
    } else {
        Vec::new()
    })
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/setup/status", get(setup_status))
        .route("/setup", post(setup_admin))
}

#[derive(Debug, Deserialize)]
struct SetupBody {
    email: String,
    password: String,
    display_name: Option<String>,
}

/// Public probe: whether the instance still needs a first admin.
async fn setup_status(State(state): State<AppState>) -> AppResult<Json<serde_json::Value>> {
    let needs_setup = !admin_exists(&state.pool).await?;
    Ok(Json(json!({ "needs_setup": needs_setup })))
}

/// Creates the first admin and signs them in. Rejects once an admin exists.
async fn setup_admin(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(body): Json<SetupBody>,
) -> AppResult<impl IntoResponse> {
    let email = body.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::bad_request("invalid email"));
    }
    validate_password_strength(&body.password, state.rt().password_min_length)
        .map_err(|e| AppError::bad_request(e.to_string()))?;

    let ip = client_ip(&headers, Some(addr));
    let user_agent = user_agent(&headers);

    let display_name = body
        .display_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("admin").to_string());

    let id = Uuid::new_v4();
    let sub = id.to_string();
    let password_hash = hash_password_offloaded(&body.password).await?;

    // Serialize concurrent setups and re-check inside the lock so only one
    // admin can be created even under a race.
    let mut tx = state.pool.begin().await?;
    lock_setup(&mut *tx).await?;

    if admin_exists(&mut *tx).await? {
        return Err(AppError::conflict("already configured"));
    }

    let mut new_user = NewUser::new(id, &sub, &email, &display_name, &password_hash);
    // The bootstrap admin is the one account created with the admin role.
    new_user.role = "admin";
    insert_user(&mut *tx, &new_user)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.constraint() == Some("users_email_key") => {
                AppError::bad_request("email already exists")
            }
            other => AppError::from(other),
        })?;
    // Read back inside the transaction: the insert's own RETURNING could not
    // resolve brand-new group names against its statement snapshot (this
    // account has none, but the read-back is the one shape every creator
    // shares — see models::insert_user).
    let user = crate::models::user_by_id_on(&mut *tx, id)
        .await
        .map_err(AppError::from)?;

    tx.commit().await?;

    record_password_history(&state.pool, user.id, &user.password_hash).await?;

    let token = create_session(
        &state.pool,
        user.id,
        state.rt().session_ttl_hours,
        ip.as_deref(),
        user_agent.as_deref(),
    )
    .await?;
    let jar = jar.add(session_cookie(
        &token,
        state.cookie_secure(),
        state.rt().session_ttl_hours,
    ));

    record(
        &state,
        AuditEvent {
            actor: Some(user.clone()),
            action: "setup.complete",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "email": user.email }),
            ip,
            user_agent,
            client_id: None,
        },
    )
    .await;

    tracing::info!(email = %user.email, "first-run admin created via setup");
    Ok((
        jar,
        Json(json!({ "status": "ok", "user": PublicUser::from(user) })),
    ))
}
