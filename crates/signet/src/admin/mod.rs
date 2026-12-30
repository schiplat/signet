//! The admin HTTP surface. Each domain owns its routes in a submodule
//! (`clients`, `identity`, `import`, `integrations`, `stats`, `tokens`,
//! `users`) and exposes a `router()` that [`router`] merges in.
//!
//! What stays here is the plumbing the submodules and the rest of the crate
//! reach for by path: principal resolution and the `require_*` role gates,
//! the last-administrator write guard (SCIM and `/setup` hold it too), the
//! escaped-`ILIKE` pattern the global search shares with the users list,
//! phone normalization, and the `UserAccess` model that makes a status write
//! and its `local_disabled` intent one operation.

mod clients;
pub mod identity;
mod import;
mod integrations;
mod stats;
mod tokens;
mod users;

use crate::auth::current_user;
use crate::error::{AppError, AppResult};
use crate::models::{User, USER_COLS};
use crate::roles::{require_admin_role, require_staff};
use crate::state::AppState;
use axum::http::HeaderMap;
use axum::Router;
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(stats::router())
        .merge(users::router())
        .merge(import::router())
        .merge(integrations::router())
        .merge(identity::router())
        .merge(tokens::router())
        .merge(clients::router())
}

/// Resolves the request's principal: a session cookie for browsers, or an
/// `Authorization: Bearer` admin API token for automation. Both paths apply
/// the same gates — owner active, not in must-change-password — and the
/// `require_*` role checks on top stay unchanged, so a token's power is
/// always exactly its owner's current role. A presented-but-invalid bearer
/// fails the request rather than falling back to the cookie channel.
async fn resolve_principal(state: &AppState, headers: &HeaderMap) -> AppResult<User> {
    if let Some(token) = crate::auth::session::bearer_token(headers) {
        let user = crate::auth::session::user_from_api_token(&state.pool, token)
            .await?
            .ok_or_else(|| AppError::unauthorized("invalid or expired API token"))?;
        if user.must_change_password {
            return Err(AppError::forbidden("password change required"));
        }
        return Ok(user);
    }
    current_user(state, headers).await
}

pub(crate) async fn require_staff_user(state: &AppState, headers: &HeaderMap) -> AppResult<User> {
    let user = resolve_principal(state, headers).await?;
    require_staff(&user)?;
    Ok(user)
}

pub(crate) async fn require_admin_user(state: &AppState, headers: &HeaderMap) -> AppResult<User> {
    let user = resolve_principal(state, headers).await?;
    require_admin_role(&user)?;
    Ok(user)
}

/// Wraps `needle` in `%` for `ILIKE`, escaping the wildcards it contains.
///
/// The browser filtered with `String.prototype.includes`, so a search for `a_b`
/// matched those three literal characters. Passing it to `ILIKE` unescaped would
/// read `_` as "any single character" and return rows the operator did not ask
/// for — the same query meaning two different things before and after the move
/// to the server. Shared with the global search, which must not match less
/// than the list page it jumps to.
pub(crate) fn like_pattern(needle: &str) -> String {
    let escaped = needle
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// Returns true when a non-null `phone` already belongs to another user.
pub(crate) async fn phone_exists(
    pool: &sqlx::PgPool,
    phone: &str,
    exclude_id: Option<Uuid>,
) -> AppResult<bool> {
    let n: i64 = match exclude_id {
        Some(id) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE phone = $1 AND id <> $2")
                .bind(phone)
                .bind(id)
                .fetch_one(pool)
                .await?
        }
        None => {
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE phone = $1")
                .bind(phone)
                .fetch_one(pool)
                .await?
        }
    };
    Ok(n > 0)
}

pub(crate) fn normalize_phone(raw: Option<String>) -> AppResult<Option<String>> {
    let Some(raw) = raw else { return Ok(None) };
    let t = raw.trim().to_string();
    if t.is_empty() {
        return Ok(None);
    }
    let valid = t
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | ' ' | '(' | ')'));
    if !valid || t.len() < 6 || t.len() > 20 {
        return Err(AppError::bad_request("invalid phone number"));
    }
    Ok(Some(t))
}

/// The transactional guard for every admin-API write that can shrink the active
/// admin set: demotion and disable in [`update_user`], disable in
/// [`set_user_access`] and [`disable_users`], delete in [`delete_user`].
///
/// `/setup` re-arms the moment no active `admin` row exists, and it accepts an
/// unauthenticated body — that is its job on first boot — so an instance whose
/// admin set reaches zero is takeover-able by anyone who can reach the API.
/// The count below therefore runs inside the same transaction as the write it
/// guards, under the setup advisory lock (`setup::lock_setup`): two admins
/// demoting — or disabling, or deleting — each other concurrently must not both
/// see "another admin remains", and the transition must not interleave with
/// `/setup`'s own `admin_exists` re-check.
///
/// Returns the transaction the caller must run its write on and commit.
/// Dropping it on an error path releases the lock and rolls the transaction
/// back, which is what every refusal wants.
///
/// `pub(crate)` because the guard is not the admin API's alone: SCIM writes
/// disable accounts too, and a push that took down the last administrator
/// would open `/setup` exactly as an admin-API demotion would.
pub(crate) async fn guard_last_admin<'a>(
    pool: &'a sqlx::PgPool,
    leaving: &[Uuid],
) -> AppResult<sqlx::Transaction<'a, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    crate::setup::lock_setup(&mut *tx).await?;
    let others: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users \
         WHERE role = 'admin' AND status = 'active' AND id <> ALL($1)",
    )
    .bind(leaving)
    .fetch_one(&mut *tx)
    .await?;
    if others == 0 {
        return Err(AppError::bad_request(
            "this change would leave no active administrator; promote another admin first",
        ));
    }
    Ok(tx)
}

/// The two states an admin can put an account in.
///
/// A single value rather than a `status` string plus a `local_disabled` bool,
/// because those two are not independent: an explicit local change must record
/// the disable intent, or the next directory sync sees the account as simply
/// "upstream active" and silently re-enables it (migration `024`).
///
/// The value states the *local* intent only. It no longer implies a `status`:
/// since migration `026` an account is disabled when any authority says so, so
/// the admin's enable cannot release a claim the directory or the IdP still
/// holds. `status` is derived from all three flags, never set from here.
///
/// Deliberately not used by SCIM: deactivating a user upstream is not a local
/// admin's disable intent, so SCIM must not set `local_disabled`. Keeping this
/// in the admin module rather than a general entity layer is what stops it
/// being picked up for that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAccess {
    Enabled,
    Disabled,
}

impl UserAccess {
    /// The `users.local_disabled` value: the local intent that must survive the
    /// next sync.
    pub fn local_disabled(self) -> bool {
        matches!(self, Self::Disabled)
    }
}

/// Puts an account into a local access state and revokes its sessions if that
/// state is disabled.
///
/// Writes only `local_disabled` — the admin's own intent — and re-derives
/// `status` from it plus the upstream flags. A local enable therefore cannot
/// release an account the directory or the IdP is still holding disabled, which
/// is the point: no authority can override another (migration `026`).
///
/// One operation instead of a status write plus a paired flag, so the
/// `status`/`local_disabled` pairing cannot be got wrong, and so disabling
/// cannot leave live sessions behind: a disabled account is already refused by
/// `user_from_session_token`'s status filter, but the rows should not linger.
///
/// `Exposed for tests` — `crates/signet/tests/user_access.rs` pins the pairing
/// and the revocation, which no HTTP-level test would reach.
pub async fn set_user_access(state: &AppState, id: Uuid, access: UserAccess) -> AppResult<User> {
    // Disabling an admin can empty the active admin set and re-arm the public
    // `/setup`, so the guard transaction must still be held when the UPDATE
    // commits (see `guard_last_admin`). An enable only ever grows the set, so
    // it skips the guard — and the extra role read with it.
    let mut admin_guard = None;
    if access == UserAccess::Disabled {
        let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.pool)
            .await?;
        if role.as_deref() == Some("admin") {
            admin_guard = Some(guard_last_admin(&state.pool, &[id]).await?);
        }
    }

    let update_sql = format!(
        r#"
        UPDATE users SET
            local_disabled = $2,
            status = CASE WHEN $2 OR directory_disabled OR scim_disabled
                          THEN 'disabled' ELSE 'active' END,
            updated_at = NOW()
        WHERE id = $1
        RETURNING {USER_COLS}
        "#
    );
    let query = sqlx::query_as::<_, User>(&update_sql)
        .bind(id)
        .bind(access.local_disabled());
    let user = match admin_guard.as_mut() {
        Some(tx) => query.fetch_optional(&mut **tx).await,
        None => query.fetch_optional(&state.pool).await,
    }?
    .ok_or_else(|| AppError::not_found("user not found"))?;

    if let Some(tx) = admin_guard {
        tx.commit().await?;
    }
    if access == UserAccess::Disabled {
        crate::auth::session::revoke_all_sessions_notifying(state, id).await?;
        // Same retirement rule as the password events: a disabled account's
        // delegated refresh tokens must not survive into a later re-enable.
        crate::oidc::revoke_refresh_tokens_for_user(&state.pool, id).await?;
    }
    Ok(user)
}

/// Disables every existing user in `ids` in one statement, returning the
/// `(id, email)` of the rows that changed.
///
/// The batch sibling of [`set_user_access`] for [`UserAccess::Disabled`]. That
/// path is two statements per user plus a session delete, so the "disable
/// selected" button on the users list was 3+N round trips for N accounts.
///
/// `status = 'disabled'` is written literally rather than derived from the
/// three flags the way [`set_user_access`] does it, because `local_disabled`
/// is being set: the migration `026` CHECK makes 'disabled' the only status
/// consistent with that, so a row written here cannot disagree with a row
/// written there.
pub async fn disable_users(state: &AppState, ids: &[Uuid]) -> AppResult<Vec<(Uuid, String)>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    // Only a batch that removes an admin can empty the active admin set, so the
    // roles decide whether the guarded (setup-serialized) path is needed at all.
    let targets: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, role FROM users WHERE id = ANY($1)")
            .bind(ids)
            .fetch_all(&state.pool)
            .await?;
    let mut admin_guard = None;
    if targets.iter().any(|(_, role)| role == "admin") {
        admin_guard = Some(guard_last_admin(&state.pool, ids).await?);
    }

    let query = sqlx::query_as::<_, (Uuid, String)>(
        "UPDATE users SET local_disabled = TRUE, status = 'disabled', updated_at = NOW() \
         WHERE id = ANY($1::uuid[]) \
         RETURNING id, email",
    )
    .bind(ids);
    let disabled = match admin_guard.as_mut() {
        Some(tx) => query.fetch_all(&mut **tx).await?,
        None => query.fetch_all(&state.pool).await?,
    };
    if let Some(tx) = admin_guard {
        tx.commit().await?;
    }
    let ids: Vec<Uuid> = disabled.iter().map(|(id, _)| *id).collect();
    // The same funnel the single-user disable uses: sessions revoked and the
    // subjects that lost one told via back-channel logout, so a bulk disable
    // is not a slower path to an RP session that outlives its account.
    crate::auth::session::revoke_sessions_for_notifying(state, &ids).await?;
    // Retire delegated refresh tokens along with the sessions, so a batch
    // disable cannot leave OAuth clients minting tokens for frozen accounts.
    for id in &ids {
        crate::oidc::revoke_refresh_tokens_for_user(&state.pool, *id).await?;
    }
    Ok(disabled)
}
