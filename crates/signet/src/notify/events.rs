//! Ready-made alert bodies for the account's own credential surface.
//!
//! Each function is the complete message for one event: the caller supplies
//! the few facts it has and the subject/lead/advice stay in one place. They
//! exist so the audit sites stay two lines long instead of growing a `format!`
//! each, which is how the previous five hand-written mails drifted apart.

use crate::notify::catalog::Audience;
use crate::notify::composer::{now_line, Email};

/// A second factor was added (TOTP or passkey).
pub fn mfa_enrolled(account: &str, method: &str) -> Email {
    Email::new(
        format!("A second factor was added to {account}"),
        Audience::Account,
    )
    .lead("A second factor was just added to your account.")
    .fact("Account", account)
    .fact("Method", method)
    .fact("When", now_line())
    .advice(
        "If this was not you, remove it immediately, change your password, and review active \
         sessions.",
    )
}

/// A second factor was removed.
pub fn mfa_disabled(account: &str, method: &str) -> Email {
    Email::new(
        format!("A second factor was removed from {account}"),
        Audience::Account,
    )
    .lead("A second factor was just removed from your account.")
    .fact("Account", account)
    .fact("Method", method)
    .fact("When", now_line())
    .advice("If this was not you, re-enable it and change your password at once.")
}

/// An administrator reset the account's MFA.
pub fn mfa_reset_by_admin(account: &str, actor: &str) -> Email {
    Email::new(
        format!("Your MFA settings were reset ({account})"),
        Audience::Account,
    )
    .lead("An administrator cleared the second-factor settings of your account.")
    .fact("Account", account)
    .fact("Administrator", actor)
    .fact("When", now_line())
    .advice(
        "If you did not ask for this, contact your administrator: a reset is how a takeover \
         starts when someone else holds admin rights.",
    )
}

/// Recovery codes were regenerated.
pub fn recovery_regenerated(account: &str) -> Email {
    Email::new(
        format!("Recovery codes regenerated ({account})"),
        Audience::Account,
    )
    .lead("The recovery codes of your account were regenerated; the previous ones no longer work.")
    .fact("Account", account)
    .fact("When", now_line())
    .advice("If this was not you, change your password and review active sessions immediately.")
}

/// A recovery code was used to sign in.
pub fn recovery_used(account: &str, ip: Option<&str>) -> Email {
    let email = Email::new(
        format!("A recovery code was used ({account})"),
        Audience::Account,
    )
    .lead(
        "A recovery code was just used to sign in to your account - the usual second factor was \
         not available.",
    )
    .fact("Account", account)
    .fact("When", now_line())
    .advice(
        "If this was not you, someone else has your recovery codes: change your password, \
         regenerate them, and review active sessions.",
    );
    match ip {
        Some(ip) => email.fact("IP", ip),
        None => email,
    }
}

/// A personal access token was issued.
pub fn api_token_created(account: &str, token_name: &str, expires: &str) -> Email {
    Email::new(
        format!("An API token was created ({account})"),
        Audience::Account,
    )
    .lead(
        "A personal access token was issued for your account. It carries your current \
         permissions until it expires or is revoked.",
    )
    .fact("Account", account)
    .fact("Token", token_name)
    .fact("Expires", expires)
    .fact("When", now_line())
    .advice("If this was not you, revoke it in Settings -> API tokens and change your password.")
}

/// The account was suspended or restored by an administrator.
pub fn account_disabled(account: &str) -> Email {
    Email::new(
        format!("Your account was suspended ({account})"),
        Audience::Account,
    )
    .lead("An administrator suspended your account; sign-in no longer succeeds.")
    .fact("Account", account)
    .fact("When", now_line())
    .advice("Contact your administrator if you need it restored.")
}

pub fn account_enabled(account: &str) -> Email {
    Email::new(
        format!("Your account was restored ({account})"),
        Audience::Account,
    )
    .lead("An administrator restored your account; sign-in works again.")
    .fact("Account", account)
    .fact("When", now_line())
    .advice("If you did not ask for this, review your active sessions.")
}

/// Control-plane notices: what an administrator changed.
pub fn admin_action(label: &str, actor: &str, facts: &[(&str, String)]) -> Email {
    let mut email = Email::new(format!("Signet: {label}"), Audience::AdminsExceptActor)
        .lead(format!("{label} - performed by {actor}."))
        .fact("Administrator", actor);
    for (key, value) in facts {
        email = email.fact(*key, value.clone());
    }
    email.fact("When", now_line()).advice(
        "If you did not expect this, review the administrators and the audit log immediately.",
    )
}

/// One-line control-plane notice for a settings change, when the caller has
/// the audit detail at hand and no better facts to give.
pub fn settings_changed(label: &str, actor: &str, detail: &serde_json::Value) -> Email {
    admin_action(label, actor, &[("Change", detail.to_string())])
}

/// The directory suspended the account (sync no longer lists it).
pub fn directory_suspended(account: &str, source: &str, reason: &str) -> Email {
    Email::new(
        format!("Your account was suspended ({account})"),
        Audience::Account,
    )
    .lead(
        "Your account was suspended automatically: the directory no longer lists it, so the \
         periodic sync suspended it.",
    )
    .fact("Account", account)
    .fact("Directory", source)
    .fact("Reason", reason)
    .fact("When", now_line())
    .advice(
        "Data and history are kept. If you should still be listed, contact your administrator - \
         restoration happens through the directory, not here.",
    )
}

/// A third-party sign-in identity was linked to the account.
pub fn identity_linked(account: &str, provider: &str) -> Email {
    Email::new(
        format!("A sign-in identity was linked to {account}"),
        Audience::Account,
    )
    .lead("A third-party sign-in identity was just linked to your account.")
    .fact("Account", account)
    .fact("Provider", provider)
    .fact("When", now_line())
    .advice(
        "That identity can now sign in as you. If this was not you, remove it and change your \
         password immediately.",
    )
}

/// A third-party sign-in identity was removed from the account.
pub fn identity_unlinked(account: &str, provider: &str) -> Email {
    Email::new(
        format!("A sign-in identity was unlinked from {account}"),
        Audience::Account,
    )
    .lead("A third-party sign-in identity was removed from your account.")
    .fact("Account", account)
    .fact("Provider", provider)
    .fact("When", now_line())
    .advice(
        "That identity can no longer sign in as you. If this was not you, check your active \
         sessions and contact your administrator.",
    )
}

/// Every session of the account was signed out by an administrator.
pub fn sessions_revoked(account: &str, revoked: usize) -> Email {
    Email::new(
        format!("Your sessions were signed out ({account})"),
        Audience::Account,
    )
    .lead("An administrator signed the account out of every session.")
    .fact("Account", account)
    .fact("Sessions", revoked.to_string())
    .fact("When", now_line())
    .advice("Sign in again to continue. If this was not you, contact your administrator.")
}

/// One session (one signed-in device) was signed out by an administrator.
pub fn session_revoked(account: &str) -> Email {
    Email::new(
        format!("A session was signed out ({account})"),
        Audience::Account,
    )
    .lead("An administrator signed out one of the account's sessions (one signed-in device).")
    .fact("Account", account)
    .fact("When", now_line())
    .advice(
        "That device must sign in again. If this was not you, change your password and check \
         your active sessions.",
    )
}

/// One digest for the conflicts a sync run newly opened.
pub fn sync_conflicts(source: &str, run_lines: &[String]) -> Email {
    let mut email = Email::new(
        format!("Signet: {source} sync opened new conflicts"),
        Audience::AdminsExceptActor,
    )
    .lead(format!(
        "The {source} directory sync opened {} new conflict{} that need a decision. Nothing was \
         written; the entries are held.",
        run_lines.len(),
        if run_lines.len() == 1 { "" } else { "s" },
    ))
    .fact("Source", source);
    for line in run_lines {
        email = email.fact("Conflict", line.clone());
    }
    email
        .fact("When", now_line())
        .advice("Decide on the Directory sync page; the entries stay held until then.")
}
