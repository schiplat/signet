//! Recovery and command-line operations.
//!
//! Three things live here, all decided in the admin/recovery model: the CLI
//! identity that every command-line audit row carries, the audit helper the
//! CLI-only operations (`keys rotate` / `keys prune`, `admin create`) write
//! through, and `signet admin create` — the one recovery path for a
//! deployment that has lost every administrator.
//!
//! The design this implements is settled: `/setup` opens exactly once per
//! instance, so a lost administrator is recovered by CREATING a new one, not
//! by re-running setup. The new account has no usable password; its first
//! password is set by its owner through a one-time link this command prints.
//! The link is the credential, so it goes to stdout (an operator-run terminal)
//! and nowhere else: not to logs, not to audit rows, not to the database in
//! plaintext.

use crate::admission;
use crate::audit::AuditEvent;
use crate::crypto::util::{random_token, sha256_hex};
use crate::models::{insert_user, NewUser};
use anyhow::{bail, Result};
use chrono::{Duration, Utc};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

/// The identity audit rows carry for operations that ran from a terminal.
///
/// `users` has no row for the operator at a shell — they signed in nowhere —
/// so the three actor columns are filled with the synthetic identity below
/// instead of staying NULL (which rendered as "—" in the audit view and made a
/// command-line change look like it happened to no one). The id stays NULL on
/// purpose: there is no account to point at.
pub fn cli_actor() -> crate::models::User {
    crate::models::User {
        id: Uuid::nil(),
        sub: String::new(),
        email: "cli".to_string(),
        username: None,
        display_name: "CLI".to_string(),
        password_hash: String::new(),
        status: "active".to_string(),
        role: "cli".to_string(),
        mfa_required: false,
        must_change_password: false,
        email_verified: true,
        totp_enabled: false,
        totp_secret: None,
        totp_fail_count: 0,
        totp_fail_until: None,
        groups: Vec::new(),
        phone: None,
        provisioned_via: None,
        local_disabled: false,
        directory_disabled: false,
        scim_disabled: false,
        scim_managed: false,
        directory_groups: Vec::new(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        external_id: None,
    }
}

/// Writes one audit row for a CLI operation, attributed to [`cli_actor`].
///
/// Used by the paths that run outside the HTTP server and therefore have no
/// `AppState` to hand to the ordinary recorder: key rotation and pruning. The
/// connection is the CLI's own; there is no webhook fan-out to drive.
///
/// Column list copied from `audit::write`; keep the two in step — except the
/// `detail` cast, spelled `$8::text::jsonb` here so the `query!` macro sees a
/// TEXT parameter (the value is the JSON text; the server casts it) instead of
/// requiring the sqlx `json` feature's `Value` encoding.
pub async fn audit_cli(
    pool: &PgPool,
    action: &'static str,
    detail: serde_json::Value,
) -> Result<()> {
    sqlx::query!(
        r#"
        INSERT INTO audit_logs (
            id, actor_user_id, actor_email, actor_role,
            action, resource_type, resource_id, detail, ip,
            user_agent, browser, os, client_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text::jsonb, $9, $10, $11, $12, $13)
        "#,
        Uuid::new_v4(),
        None::<Uuid>,
        "cli",
        "cli",
        action,
        "instance",
        None::<String>,
        detail.to_string(),
        None::<String>,
        None::<String>,
        None::<String>,
        None::<String>,
        None::<String>,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// `signet admin create <email>`: create a new administrator for an
/// initialised instance that has lost its old ones.
///
/// Returns the one-time link. The account is created with no password — its
/// first password is set by whoever owns the mailbox, through the link, within
/// 30 minutes; the link is single-use and a repeat call re-issues it. The
/// audit row lands in the same transaction as the account, attributed to the
/// CLI.
pub async fn admin_create(
    cfg: &crate::config::Config,
    pool: &PgPool,
    email: &str,
) -> Result<String> {
    let email = email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        bail!("usage: signet admin create <email>");
    }

    // A database this command refuses to touch is one that never ran setup:
    // its first administrator comes from `/setup` on first sign-in, which is
    // the one flow that writes the founder pin and the instance marker.
    if !crate::setup::initialised(pool).await? {
        bail!(
            "this instance has never been initialised; open {base} in a browser once — \
             /setup creates the first administrator there",
            base = cfg.public_base()
        );
    }

    // The new administrator has to be able to sign in afterwards: an address
    // outside the sign-in allowlist would be created locked out.
    let domains = admission::allowed_domains(pool, &cfg.allowed_email_domains).await?;
    if !admission::allows(&domains, &email) {
        bail!(
            "{email} is outside the sign-in allowlist; add its domain to the \
             allowlist (Settings → Email domains) or pick another address"
        );
    }

    let taken = sqlx::query!(
        "SELECT id FROM users WHERE email = $1 OR username = $1",
        email
    )
    .fetch_optional(pool)
    .await?;
    let existing = if let Some(rec) = taken {
        // COALESCE makes a NULL password_hash (a passwordless account) mean
        // "no password yet"; the `!` override is what keeps the macro from
        // wrapping it in Option — the runtime comparison this replaced would
        // have errored outright on that NULL instead.
        let has_password = sqlx::query!(
            "SELECT COALESCE(password_hash <> '', FALSE) AS \"has_password!\" \
             FROM users WHERE id = $1",
            rec.id
        )
        .fetch_one(pool)
        .await?;
        if has_password.has_password {
            bail!("{email} already has an account");
        }
        // An account an earlier invocation created whose link was never used:
        // re-issue rather than fail — the decided rule is that an expired
        // unused link gets a fresh one. The old link dies with the mint below.
        Some(rec.id)
    } else {
        None
    };

    let id = existing.unwrap_or_else(Uuid::new_v4);
    if existing.is_none() {
        let sub = id.to_string();
        let mut new_user = NewUser::new(id, &sub, &email, "Administrator", "");
        new_user.role = "admin";

        let mut tx = pool.begin().await?;
        insert_user(&mut *tx, &new_user)
            .await
            .map_err(|e| anyhow::anyhow!("creating the account failed: {e}"))?;
        crate::audit::record_in_tx(
            &mut tx,
            AuditEvent {
                actor: Some(cli_actor()),
                action: "admin.create",
                resource_type: "user",
                resource_id: Some(id.to_string()),
                detail: json!({ "email": email, "via": "cli" }),
                ip: None,
                user_agent: None,
                client_id: None,
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("writing the audit row failed: {e}"))?;
        tx.commit().await?;

        // The other administrators learn a new one exists. Not routed through
        // the request path's `dispatch` because the command has no AppState;
        // the switches and recipients are the same, and the relay is the one
        // the instance already has.
        match crate::crypto::encryption::load_or_generate_key(&cfg.encryption_key_path) {
            Ok(key) => {
                let encryptor = crate::crypto::encryption::Encryptor::new(&key);
                crate::notify::dispatch_cli(
                    pool,
                    &encryptor,
                    "admin_create",
                    "cli",
                    crate::notify::events::admin_action(
                        "Administrator created from the command line",
                        "the command line",
                        &[("Administrator", email.clone())],
                    ),
                )
                .await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not open the encryption key; admin.create alert skipped");
            }
        }
    }

    // The one-time link. The account has no usable password until it is used:
    // this is route (1) of the first-password rule — the owner sets their own
    // password, so no forced change is stacked on top.
    let token = random_token(32);
    sqlx::query!("DELETE FROM password_reset_tokens WHERE user_id = $1", id)
        .execute(pool)
        .await?;
    sqlx::query!(
        "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) \
         VALUES ($1, $2, $3, $4)",
        Uuid::new_v4(),
        id,
        sha256_hex(&token),
        Utc::now() + Duration::minutes(30)
    )
    .execute(pool)
    .await?;

    Ok(format!(
        "{base}/reset-password?token={token}",
        base = cfg.public_base()
    ))
}
