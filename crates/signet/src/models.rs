use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

pub const USER_COLS: &str = "id, sub, email, username, display_name, password_hash, status, role, \
    mfa_required, must_change_password, totp_enabled, totp_secret, \
    totp_fail_count, totp_fail_until, \
    signet_group_names(groups) AS groups, phone, \
    provisioned_via, local_disabled, directory_disabled, scim_disabled, scim_managed, \
    signet_group_names(directory_groups) AS directory_groups, \
    created_at, updated_at, external_id, email_verified";

/// The rule that turns the three disable flags into `status`, as SQL.
///
/// Each authority records its own intent — `local_disabled` for an admin,
/// `directory_disabled` for "absent from a live directory source",
/// `scim_disabled` for the IdP's `active: false` — and `status` is only ever the
/// answer derived from them. No authority writes `status` on its own; that is
/// what let the sync and SCIM silently undo each other.
///
/// Column-referencing, so an `UPDATE` that sets one flag re-derives `status`
/// from the row's other two without a second query. An `UPDATE` that *changes* a
/// flag cannot use it verbatim — `SET` expressions read the old row, so the new
/// value has to be substituted for that flag by hand. Inserts have no row to
/// reference and use [`status_from_flags`] instead; all three spellings are kept
/// honest by migration `026`'s `users_status_matches_flags` CHECK, which rejects
/// any row where the stored `status` disagrees with the flags, and by
/// `tests/disable_flags.rs`, which walks every flag combination through both the
/// Rust helper and the database.
pub const STATUS_FROM_FLAGS: &str =
    "CASE WHEN local_disabled OR directory_disabled OR scim_disabled \
     THEN 'disabled' ELSE 'active' END";

/// The same rule as [`STATUS_FROM_FLAGS`], for a row that does not exist yet.
pub fn status_from_flags(
    local_disabled: bool,
    directory_disabled: bool,
    scim_disabled: bool,
) -> &'static str {
    if local_disabled || directory_disabled || scim_disabled {
        "disabled"
    } else {
        "active"
    }
}

/// [`USER_COLS`] qualified with a table alias, for queries that join `users`
/// with another table.
///
/// A bare list cannot be used there: `sessions`, `oauth_authorization_codes` and
/// friends also have `id`/`created_at`, so an unqualified `SELECT id` is
/// ambiguous. Aliasing must go through this function rather than a second
/// hand-written list — a copy of the column list is exactly what silently
/// breaks the moment a column is added to `User` (the row then fails to map
/// with `no column found for name: ...`, which surfaces as a 500).
pub fn user_cols_with(alias: &str) -> String {
    // The two group columns are expressions (`signet_group_names(...) AS ...`),
    // not plain columns: the alias has to go inside the function call while the
    // output name stays the bare column name `User` maps by.
    USER_COLS
        .split(',')
        .map(|col| {
            let col = col.trim();
            if col.starts_with("signet_group_names(groups)") {
                format!("signet_group_names({alias}.groups) AS groups")
            } else if col.starts_with("signet_group_names(directory_groups)") {
                format!("signet_group_names({alias}.directory_groups) AS directory_groups")
            } else {
                format!("{alias}.{col}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Normalizes a username for storage and lookup: trimmed, lowercased, and
/// mapped to `None` when empty so email-only accounts keep a NULL username.
pub fn normalize_username(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .map(str::to_lowercase)
        .filter(|s| !s.is_empty())
}

/// The value of the OIDC `groups` claim: locally-managed groups plus
/// directory-sourced ones.
///
/// The two live in separate columns on purpose (docs/directory-sync.md §6.5), so
/// that a sync replacing `directory_groups` cannot clobber a group an admin
/// assigned by hand. Clients only ever see one list, so the claim is their union.
///
/// Deduplicated and sorted: the claim is emitted on every token and userinfo
/// response, and a client that diffs it (many do, to drive authorization) must
/// not see spurious changes when the underlying `TEXT[]` order differs — which it
/// does, since Postgres does not preserve array order through an `UPDATE`.
pub fn effective_groups(groups: &[String], directory_groups: &[String]) -> Vec<String> {
    let mut out: Vec<String> = groups
        .iter()
        .chain(directory_groups.iter())
        .map(|g| g.trim())
        .filter(|g| !g.is_empty())
        .map(str::to_string)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Resolves one per-client extra claim.
///
/// A JSON string of the form `"$email"` / `"$username"` / `"$display_name"` /
/// `"$phone"` / `"$sub"` resolves per user (the five attributes that exist on
/// every account); anything else is taken literally. Non-string values pass
/// through untouched. `None` when the referenced attribute is absent — a claim
/// that cannot be resolved is dropped rather than emitted as the literal
/// placeholder.
pub fn resolve_claim_value(
    raw: &serde_json::Value,
    user: Option<&User>,
) -> Option<serde_json::Value> {
    // Numbers and booleans pass through as literals; only strings can be
    // `$field` placeholders.
    let Some(text) = raw.as_str() else {
        return Some(raw.clone());
    };
    let resolved = match text {
        "$sub" => Some(user?.sub.clone()),
        "$email" => Some(user?.email.clone()),
        "$username" => user?.username.clone(),
        "$display_name" => Some(user?.display_name.clone()),
        "$phone" => user?.phone.clone(),
        other => {
            if other.starts_with('$') {
                // Unknown placeholder: refusing silently would emit tokens
                // missing a claim the RP was promised; refusing loudly stops
                // the sign-in where the operator can see it.
                return None;
            }
            return Some(raw.clone());
        }
    }?;
    Some(serde_json::Value::String(resolved))
}

/// Claim names a client's `extra_claims` can never set.
///
/// Every token states things the issuer alone decides: who it is for (`sub`,
/// `aud`), how long it lives (`exp`, `iat`, `auth_time`), what kind of
/// credential it is (`token_use`), what it grants (`scope`) and — through the
/// standard OIDC identity claims — who the user is (`email`, `groups`, …).
/// Extra claims merge in *after* those are computed, so a same-named entry used
/// to replace the issuer's value: an account that can edit clients could mint
/// a correctly signed token for any subject or any audience, one that never
/// expires, or one that publishes identity data the user never consented to.
/// A client-defined claim may add to a token, never restate it.
pub const RESERVED_CLAIM_NAMES: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "azp",
    "exp",
    "iat",
    "nbf",
    "auth_time",
    "nonce",
    "at_hash",
    "c_hash",
    "jti",
    "sid",
    "token_use",
    "scope",
    "email",
    "email_verified",
    "name",
    "preferred_username",
    "groups",
    "phone_number",
    "phone_number_verified",
];

/// True when the issuer sets `name` itself — see [`RESERVED_CLAIM_NAMES`].
pub fn is_reserved_claim(name: &str) -> bool {
    RESERVED_CLAIM_NAMES.contains(&name)
}

/// Merges a client's `extra_claims` into a token's claim object.
///
/// For user tokens every `$field` resolves against that user; for
/// client-credentials tokens (no user) only literal values survive. A claim
/// whose placeholder cannot be resolved aborts the mint — see
/// [`resolve_claim_value`]. Reserved names are skipped rather than merged:
/// saving a client refuses them, and this second line keeps a value stored
/// before that rule existed from ever reaching a token.
pub fn merge_extra_claims(
    claims: &mut serde_json::Map<String, serde_json::Value>,
    extra: Option<&serde_json::Value>,
    user: Option<&User>,
) -> anyhow::Result<()> {
    let Some(extra) = extra.and_then(|v| v.as_object()) else {
        return Ok(());
    };
    for (name, raw) in extra {
        if is_reserved_claim(name) {
            continue;
        }
        match resolve_claim_value(raw, user) {
            Some(value) => {
                claims.insert(name.clone(), value);
            }
            None if raw.as_str().is_some_and(|s| s.starts_with('$')) => {
                anyhow::bail!("extra claim `{name}` references an unavailable attribute");
            }
            None => anyhow::bail!("extra claim `{name}` must be a string or a $placeholder"),
        }
    }
    Ok(())
}

/// Loads a single user by id.
///
/// Exposed for the directory sync engine, which resolves an audit actor from a
/// stored id rather than from an HTTP request.
pub async fn user_by_id(pool: &sqlx::PgPool, id: Uuid) -> crate::error::AppResult<User> {
    sqlx::query_as::<_, User>(&format!("SELECT {USER_COLS} FROM users WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| crate::error::AppError::not_found("user not found"))
}

/// [`user_by_id`] over any executor, so a write-then-read pair can stay inside
/// the transaction its write ran on — a pool read would not see the
/// transaction's uncommitted row. The id is expected to exist (the callers
/// write it in the statement just before); a missing row is a
/// [`sqlx::Error::RowNotFound`].
pub async fn user_by_id_on<'c, E>(executor: E, id: Uuid) -> Result<User, sqlx::Error>
where
    E: sqlx::PgExecutor<'c>,
{
    sqlx::query_as::<_, User>(&format!("SELECT {USER_COLS} FROM users WHERE id = $1"))
        .bind(id)
        .fetch_one(executor)
        .await
}

/// Loads a user by id, requiring `status = 'active'`.
///
/// Deliberately a second function rather than a flag on [`user_by_id`]. The
/// status filter is a security boundary: a disabled account must not be handed
/// to anything that mints credentials or accepts one. Keeping it in the name
/// means a call site cannot pick the wrong behaviour by accident, and a
/// reviewer can see which guarantee is in force without opening this file.
///
/// The 401 vs 404 split is the other half of that boundary. [`user_by_id`]
/// reports "not found" because its callers are admin paths that must
/// distinguish a missing row; this one reports "inactive" because its callers
/// are authentication paths, where the caller already proved it knows the id
/// and the only useful thing left to say is that the account is not usable.
pub async fn active_user_by_id(pool: &sqlx::PgPool, id: Uuid) -> crate::error::AppResult<User> {
    sqlx::query_as::<_, User>(&format!(
        "SELECT {USER_COLS} FROM users WHERE id = $1 AND status = 'active'"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| crate::error::AppError::unauthorized("user inactive"))
}

/// The columns a creation path may set on a new `users` row.
///
/// The write-side counterpart of [`USER_COLS`]. `INSERT INTO users` was written
/// out by hand on every creation path, each with its own column list. Because
/// the statement is a string, a column added later without a database default
/// failed at *runtime*, once per path — the same drift `USER_COLS` exists to
/// prevent on the read side.
///
/// The field list is exactly what the local/admin/SCIM paths set, deliberately
/// not every column. Columns only the directory sync writes
/// (`directory_groups`, `mfa_required`) keep relying on their schema defaults:
/// naming them here would put the default in two places, and the schema would
/// stop being the source of truth.
pub struct NewUser<'a> {
    /// Required columns: `NOT NULL` with no default, so every caller must say.
    pub id: Uuid,
    pub sub: &'a str,
    pub email: &'a str,
    pub display_name: &'a str,
    pub password_hash: &'a str,

    /// Defaulted here because the INSERT names the column, so the database
    /// default is never reached. Values mirror the schema: `role` is `'member'`
    /// (migration `002`), `groups` is `'{}'` (`006`), `must_change_password` is
    /// `FALSE` (`016`).
    pub role: &'a str,
    pub username: Option<&'a str>,
    pub phone: Option<&'a str>,
    pub groups: &'a [String],
    pub external_id: Option<&'a str>,
    pub must_change_password: bool,

    /// The IdP asked for the account to start disabled (SCIM's `active: false`).
    ///
    /// The creation paths used to set `status` itself, which is the thing that
    /// let an authority's intent be overwritten by whoever ran next. They now
    /// state their intent as a flag and `insert_user` derives `status` from the
    /// flags, so an insert cannot ask for a combination the schema rejects.
    pub scim_disabled: bool,

    /// The SCIM client is provisioning this account, so it owns the attributes
    /// it manages (migration `027`). Set by every SCIM write, not just creation:
    /// an IdP that pushes an existing local account takes it over.
    pub scim_managed: bool,

    /// How the account was first created, when the creating path wants to record
    /// it (`'scim'`, `'sso_jit'`). `None` leaves the column NULL, which is what
    /// the local/admin paths want — and what migration `021` documents as the
    /// meaning of NULL for accounts that predate it.
    ///
    /// A *first-create* fact, so nothing updates it later; an IdP that takes over
    /// an existing account sets [`Self::scim_managed`] instead.
    pub provisioned_via: Option<&'a str>,
}

impl<'a> NewUser<'a> {
    /// A new account with the defaults above; callers override what they set.
    ///
    /// Borrows the required values rather than taking them, so a caller that
    /// still needs the email for its audit entry does not have to clone it.
    /// `password_hash` may be empty: the SSO JIT and sync paths create accounts
    /// with no local password, and `''` is what they store.
    pub fn new(
        id: Uuid,
        sub: &'a str,
        email: &'a str,
        display_name: &'a str,
        password_hash: &'a str,
    ) -> Self {
        Self {
            id,
            sub,
            email,
            display_name,
            password_hash,
            role: "member",
            username: None,
            phone: None,
            groups: &[],
            external_id: None,
            must_change_password: false,
            scim_disabled: false,
            scim_managed: false,
            provisioned_via: None,
        }
    }
}

/// Inserts a new user and returns the stored row.
///
/// Returns the raw [`sqlx::Error`] rather than an `AppResult` on purpose: a
/// unique violation has to be described differently per surface, and folding
/// the mapping in here would force one vocabulary on all of them. SCIM answers
/// `userName already exists` in SCIM's own spelling, the admin API answers
/// `username already exists`, and the sync engine answers 409 with re-run
/// advice. Each caller keeps its `map_err`, and this function owns only what
/// they genuinely share — the column list and the defaults.
///
/// Generic over the executor so the bootstrap path can pass its transaction
/// (`&mut *tx`) exactly as it passes a pool. The executor is consumed by the
/// INSERT, so the caller reads the row back with [`user_by_id`] /
/// [`user_by_id_on`] on the same executor — deliberately NOT via this
/// statement's RETURNING: `signet_group_ids` creates rows for names it has
/// never seen, and a RETURNING clause evaluates against the statement-start
/// snapshot, so a brand-new group name would resolve to nothing there (the
/// row stores the ids correctly; only the same-statement read is blind).
/// Regression test: `tests/user_insert.rs`, the round-trip with unique names.
pub async fn insert_user<'e, E>(executor: E, new: &NewUser<'_>) -> Result<(), sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query(
        r#"
        INSERT INTO users (id, sub, email, username, display_name, password_hash, status, role,
                           groups, phone, external_id, must_change_password, scim_disabled,
                           scim_managed, provisioned_via, created_at, updated_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, signet_group_ids($9), $10, $11, $12, $13, $14,
                $15, NOW(), NOW())
        "#,
    )
    .bind(new.id)
    .bind(new.sub)
    .bind(new.email)
    .bind(new.username)
    .bind(new.display_name)
    .bind(new.password_hash)
    // Derived, never taken from the caller: the only flag a creation path can
    // set is SCIM's, and the other two start clear because a brand new row has
    // no admin intent and no directory claim yet.
    .bind(status_from_flags(false, false, new.scim_disabled))
    .bind(new.role)
    .bind(new.groups)
    .bind(new.phone)
    .bind(new.external_id)
    .bind(new.must_change_password)
    .bind(new.scim_disabled)
    .bind(new.scim_managed)
    .bind(new.provisioned_via)
    .execute(executor)
    .await
    .map(|_| ())
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    pub sub: String,
    pub email: String,
    pub username: Option<String>,
    pub display_name: String,
    pub password_hash: String,
    pub status: String,
    pub role: String,
    pub mfa_required: bool,
    pub must_change_password: bool,
    /// Whether the current address was verified through the email-change flow
    /// (or was vouched for at creation: admin, SCIM, verified upstream).
    pub email_verified: bool,
    pub totp_enabled: bool,
    pub totp_secret: Option<String>,
    /// Accumulated wrong TOTP codes across challenges, and the lockout that
    /// starts when the account-level budget is spent (migration `047`).
    pub totp_fail_count: i32,
    pub totp_fail_until: Option<DateTime<Utc>>,
    pub groups: Vec<String>,
    pub phone: Option<String>,
    /// How the account was first created (`sso_jit`, …). `None` = local/admin/SCIM/legacy.
    pub provisioned_via: Option<String>,
    /// Local disable intent, kept separate from the upstream status so the next
    /// directory sync cannot silently re-enable an account an admin disabled.
    /// Only an explicit admin enable clears it (migration `024`).
    pub local_disabled: bool,
    /// "Absent from a live directory source": the sync's disable intent, held
    /// separately so a SCIM `active: true` cannot release it (migration `026`).
    pub directory_disabled: bool,
    /// The IdP's `active: false`, held separately so a directory re-sync cannot
    /// release it (migration `026`).
    pub scim_disabled: bool,
    /// True when the SCIM client owns this user's managed attributes
    /// (migration `027`). The counterpart of a `directory_entries` link: SCIM has
    /// no link table, so the flag is what the ownership guards read. Cleared when
    /// the SCIM authority is retired — see
    /// [`crate::authority::release_dead_authority_claims`].
    pub scim_managed: bool,
    /// Groups sourced from the directory, kept apart from the locally-managed
    /// `groups` column so sync replaces only its own membership.
    pub directory_groups: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The upstream identifier: SCIM's `externalId`, or the LDAP directory entry
    /// a sync provisioned this account from. Unique when set, and nullable
    /// because local, admin and JIT-created accounts have no upstream.
    ///
    pub external_id: Option<String>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClientApp {
    pub id: Uuid,
    pub client_id: String,
    pub client_secret_hash: String,
    /// `confidential` authenticates with its secret at the token endpoint;
    /// `public` authenticates as "none" and relies on mandatory PKCE (RFC
    /// 8252). The sentinel secret hash a public client carries is never
    /// verified.
    pub client_type: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    /// Static or `$field`-resolved claims merged into every token this client
    /// receives. `None`/`{}` = no extra claims. See `resolve_claim_value`.
    pub extra_claims: Option<serde_json::Value>,
    /// OIDC Back-Channel Logout endpoint; `None` = no logout notification.
    pub backchannel_logout_uri: Option<String>,
    /// Deprecated and unenforced: every client must use PKCE S256 at
    /// authorize/token (the column is kept for schema stability only, and is
    /// no longer exposed by the admin API or the dashboard).
    pub pkce_required: bool,
    pub scopes: Vec<String>,
    pub enabled: bool,
    pub ip_allowlist_enabled: bool,
    pub allowed_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicUser {
    pub id: Uuid,
    pub sub: String,
    pub email: String,
    pub username: Option<String>,
    pub display_name: String,
    pub status: String,
    pub role: String,
    /// Convenience flag; true when role == "admin".
    pub is_admin: bool,
    pub mfa_required: bool,
    pub must_change_password: bool,
    /// Whether the current address is verified (email-change flow or vouched
    /// for at creation).
    pub email_verified: bool,
    pub totp_enabled: bool,
    /// True when the account holds a local password: the passkey-enrollment
    /// step-up and the self password change both depend on this.
    pub has_password: bool,
    pub groups: Vec<String>,
    pub phone: Option<String>,
    /// First-create source (`sso_jit`, …). `None` for local/admin/SCIM/legacy.
    pub provisioned_via: Option<String>,
    /// The local admin's disable intent. One of the three authorities that can
    /// hold an account down; see [`PublicUser::disabled_by`].
    pub local_disabled: bool,
    /// Every authority currently holding this account down, as `local`,
    /// `directory` or `scim`. Empty when the account is active.
    ///
    /// A list rather than one reason, because there is often not one reason: two
    /// authorities can hold the same account at once, and the admin's Unfreeze
    /// releases only the local one. A single field would have to pick a winner
    /// and would then hide the claim that is still holding.
    pub disabled_by: Vec<&'static str>,
    /// Whether a local Unfreeze would take effect.
    ///
    /// Computed here because the rule is a policy, not a rendering choice: an
    /// enable that an upstream claim overrides returns `200` and changes nothing
    /// an operator can see, so the dashboard has to know before offering the
    /// button. Server-side so the two cannot drift apart.
    pub can_enable: bool,
    /// Groups sourced from the directory (read-only locally).
    pub directory_groups: Vec<String>,
    pub created_at: DateTime<Utc>,
}

impl User {
    /// The authorities holding this account down, in the order an operator reads
    /// them: the local admin first, then the upstreams.
    pub fn disabled_by(&self) -> Vec<&'static str> {
        let mut by = Vec::new();
        if self.local_disabled {
            by.push("local");
        }
        if self.directory_disabled {
            by.push("directory");
        }
        if self.scim_disabled {
            by.push("scim");
        }
        by
    }

    /// Whether releasing the local claim would actually bring the account back.
    ///
    /// An upstream claim outranks it ([migration `026`]), and only the upstream
    /// can release its own — so a disabled account with a live upstream claim is
    /// not the admin's to enable.
    pub fn can_be_enabled_locally(&self) -> bool {
        self.local_disabled && !self.directory_disabled && !self.scim_disabled
    }
}

impl From<User> for PublicUser {
    fn from(u: User) -> Self {
        let is_admin = u.role == "admin";
        // Derived before the fields are moved out of `u`.
        let disabled_by = u.disabled_by();
        let can_enable = u.can_be_enabled_locally();
        Self {
            id: u.id,
            sub: u.sub,
            email: u.email,
            username: u.username,
            display_name: u.display_name,
            status: u.status,
            role: u.role,
            is_admin,
            mfa_required: u.mfa_required,
            must_change_password: u.must_change_password,
            email_verified: u.email_verified,
            totp_enabled: u.totp_enabled,
            has_password: !u.password_hash.is_empty(),
            groups: u.groups,
            phone: u.phone,
            provisioned_via: u.provisioned_via,
            disabled_by,
            can_enable,
            local_disabled: u.local_disabled,
            directory_groups: u.directory_groups,
            created_at: u.created_at,
        }
    }
}
