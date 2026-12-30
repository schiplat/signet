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

use crate::audit::{record_in_tx, AuditEvent};
use crate::auth::password::{
    hash_password_offloaded, record_password_history, validate_password_strength,
};
use crate::auth::session::{create_session, session_cookie};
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
///
/// Checked against the schema at compile time (`query!`): this lock is the
/// serialization point for setup and every last-admin write, and the macro
/// turns a drift between this code and migration `046`'s marker table into a
/// build failure instead of a first-boot surprise.
pub(crate) async fn lock_setup<'c, E>(executor: E) -> Result<(), sqlx::Error>
where
    E: sqlx::PgExecutor<'c>,
{
    sqlx::query!("SELECT pg_advisory_xact_lock($1)", SETUP_LOCK_KEY)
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
    let targeted: Vec<Uuid> = sqlx::query_scalar!(
        "SELECT id FROM users \
         WHERE id = ANY($1) AND role = 'admin' AND status = 'active' \
         ORDER BY created_at, id",
        ids
    )
    .fetch_all(&mut **tx)
    .await?;
    if targeted.is_empty() {
        return Ok(Vec::new());
    }
    // The `!` override: Postgres reports expression nullability generically
    // (DESCRIBE cannot know COALESCE never returns NULL), so without it the
    // macro surfaces `Option<i64>` for a count that never is.
    let others: i64 = sqlx::query_scalar!(
        "SELECT COALESCE(COUNT(*), 0) AS \"count!\" FROM users \
         WHERE role = 'admin' AND status = 'active' AND id <> ALL($1)",
        &targeted
    )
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
    let needs_setup = !initialised(&state.pool).await?;
    Ok(Json(json!({ "needs_setup": needs_setup })))
}

/// Whether the instance has been initialised - `/setup` has run, once.
///
/// Backed by the `instance_setup` marker (migration `046`), not by the admin
/// count: "the last administrator disappeared" is a recovery problem
/// (`signet admin create`), never a re-run of setup. A database with no marker
/// row is treated as uninitialised, which only exists before the first boot.
pub(crate) async fn initialised<'c, E>(executor: E) -> AppResult<bool>
where
    E: sqlx::PgExecutor<'c>,
{
    let row = sqlx::query!("SELECT initialised FROM instance_setup WHERE id = TRUE")
        .fetch_optional(executor)
        .await?;
    Ok(row.map(|r| r.initialised).unwrap_or(false))
}

/// Creates the first admin and signs them in. Opens exactly once per instance.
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
    // admin can be created even under a race. The gate is the instance
    // marker, not the admin count: `/setup` opens exactly once per instance,
    // and a deployment that later loses every administrator recovers through
    // `signet admin create`, never by re-running setup.
    let mut tx = state.pool.begin().await?;
    lock_setup(&mut *tx).await?;

    if initialised(&mut *tx).await? {
        return Err(AppError::conflict(
            "this instance is already initialised; /setup opens exactly once. \
             To recover a lost administrator, use `signet admin create`.",
        ));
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

    // The founder pin, the marker, and the setup audit row all land in the
    // SAME transaction as the account: a crash between "account exists" and
    // "instance is marked" must not leave either half. The audit row is the
    // founder's identification of record (the migration's backfill keys off
    // it), so it is written transactionally here, not best-effort after the
    // commit like the ordinary audit path.
    sqlx::query!("UPDATE users SET is_founder = TRUE WHERE id = $1", id)
        .execute(&mut *tx)
        .await?;
    sqlx::query!(
        "UPDATE instance_setup \
         SET initialised = TRUE, founder_user_id = $1, initialised_at = NOW() \
         WHERE id = TRUE",
        id
    )
    .execute(&mut *tx)
    .await?;
    record_in_tx(
        &mut tx,
        AuditEvent {
            actor: Some(user.clone()),
            action: "setup.complete",
            resource_type: "user",
            resource_id: Some(user.id.to_string()),
            detail: json!({ "email": user.email, "founder": true }),
            ip: ip.clone(),
            user_agent: user_agent.clone(),
            client_id: None,
        },
    )
    .await?;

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
        Some(state.cookie_domain_str().as_str()),
    ));

    // The founder is the only administrator, so the control-plane audience
    // resolves to nobody: tell the actor. This is the exception the `Actor`
    // audience exists for.
    crate::notify::dispatch(
        &state,
        "setup_complete",
        Some(user.id),
        Some(user.id),
        crate::notify::composer::Email::new(
            "Signet: instance initialised",
            crate::notify::catalog::Audience::Actor,
        )
        .lead("This instance is now initialised and your administrator account is active.")
        .fact("Administrator", &user.email)
        .fact("When", crate::notify::composer::now_line())
        .advice(
            "Add a second administrator from the Dashboard so recovery does not depend on one              mailbox, and review Settings -> Security alerts.",
        ),
    )
    .await;

    tracing::info!(email = %user.email, "first-run admin created via setup; instance initialised");
    Ok((
        jar,
        Json(json!({ "status": "ok", "user": PublicUser::from(user) })),
    ))
}
