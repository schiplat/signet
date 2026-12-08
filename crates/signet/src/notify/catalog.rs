//! The security-alert catalogue: which audit actions result in an email, to
//! whom, and whether the switch starts on.
//!
//! One table, one place to look. The Settings API serves this catalogue and the
//! dashboard renders a switch per row, so adding an alert event is a change
//! here — never a change to the settings page or its API types.
//!
//! Two rules keep the table honest:
//!
//! * Every audit action in the product is classified **somewhere**: either in
//!   this catalogue (it notifies) or in [`SILENT_ACTIONS`] (deliberately not).
//!   A test asserts the two lists cover the product's action set, so a new
//!   audit event cannot be added without deciding whether it alerts.
//! * Flow email — reset links, signup verification, address confirmation — is
//!   not in here at all. Those are part of a flow and cannot be switched off;
//!   only notifications *about* an event live in the catalogue.

/// Who receives the alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    /// The account the event concerns (its current address).
    Account,
    /// Every other active administrator — the operator who performed the
    /// action is excluded, so a routine admin action does not mail its author.
    AdminsExceptActor,
    /// The acting account itself. Only for events nobody else can see:
    /// `setup.complete` has no peers to tell.
    Actor,
}

impl Audience {
    pub fn as_str(self) -> &'static str {
        match self {
            Audience::Account => "account",
            Audience::AdminsExceptActor => "admins",
            Audience::Actor => "actor",
        }
    }
}

/// One alert: the audit action that triggers it, who hears about it, and what
/// the switch reads on a fresh install.
pub struct AlertSpec {
    /// Stable key: the `app_settings` key is `alerts.<key>`.
    pub key: &'static str,
    /// The audit action this alert follows.
    pub action: &'static str,
    pub audience: Audience,
    /// `true` for events where silence is itself the hazard (a credential
    /// changed and nobody was told).
    pub default_on: bool,
    /// What the settings page shows.
    pub label: &'static str,
    /// One line under the label.
    pub description: &'static str,
    /// Shown without expanding the advanced section: the events a person
    /// checks first. Everything else is folded away, not removed.
    pub prominent: bool,
}

const fn account(
    key: &'static str,
    action: &'static str,
    default_on: bool,
    prominent: bool,
    label: &'static str,
    description: &'static str,
) -> AlertSpec {
    AlertSpec {
        key,
        action,
        audience: Audience::Account,
        default_on,
        prominent,
        label,
        description,
    }
}

const fn admins(
    key: &'static str,
    action: &'static str,
    prominent: bool,
    label: &'static str,
    description: &'static str,
) -> AlertSpec {
    AlertSpec {
        key,
        action,
        audience: Audience::AdminsExceptActor,
        default_on: true,
        prominent,
        label,
        description,
    }
}

/// The catalogue. Order is the settings page's order: account alerts first
/// (the credential surface), then administrator alerts (the control plane).
pub const ALERTS: &[AlertSpec] = &[
    // ── The account's own credentials ────────────────────────────────────
    account(
        "new_device",
        "auth.new_device",
        true,
        true,
        "Sign-in from a new device",
        "A successful sign-in from an address the account has not used before.",
    ),
    account(
        "password_change",
        "auth.password_change",
        true,
        true,
        "Password changed",
        "The account's password was changed or set through a reset link.",
    ),
    account(
        "email_change",
        "me.email_change",
        true,
        true,
        "Email address changed",
        "A change of the login address was completed; the old address is told.",
    ),
    account(
        "mfa_enroll",
        "mfa.enroll",
        true,
        true,
        "Authenticator enrolled",
        "A TOTP authenticator was added to the account.",
    ),
    account(
        "mfa_disable",
        "mfa.disable",
        true,
        true,
        "Authenticator removed",
        "The account's TOTP authenticator was switched off.",
    ),
    account(
        "mfa_reset",
        "mfa.reset",
        true,
        true,
        "MFA reset by an administrator",
        "An administrator cleared the account's MFA settings.",
    ),
    account(
        "mfa_recovery_regen",
        "mfa.recovery_regen",
        true,
        false,
        "Recovery codes regenerated",
        "The previous recovery codes stopped working.",
    ),
    account(
        "mfa_recovery_use",
        "mfa.recovery_use",
        true,
        false,
        "Recovery code used",
        "A recovery code was used to sign in — a signal the usual factor was unavailable.",
    ),
    account(
        "passkey_enroll",
        "mfa.passkey_enroll",
        true,
        false,
        "Passkey added",
        "A passkey was enrolled on the account.",
    ),
    account(
        "passkey_remove",
        "mfa.passkey_remove",
        true,
        false,
        "Passkey removed",
        "A passkey was removed from the account.",
    ),
    account(
        "api_token_create",
        "api_token.create",
        true,
        false,
        "API token created",
        "A personal access token was issued for the account.",
    ),
    account(
        "identity_link",
        "auth.identity.link",
        true,
        false,
        "Sign-in identity linked",
        "A third-party sign-in identity was linked to the account.",
    ),
    account(
        "identity_unlink",
        "auth.identity.unlink",
        true,
        false,
        "Sign-in identity unlinked",
        "A third-party sign-in identity was removed from the account.",
    ),
    account(
        "consent_grant",
        "oauth.consent_grant",
        true,
        true,
        "Application authorised",
        "An application was granted access to the account.",
    ),
    account(
        "device_approved",
        "oauth.device_decision",
        true,
        true,
        "Device approved",
        "A device sign-in request was approved for the account.",
    ),
    account(
        "refresh_reuse",
        "oauth.refresh_reuse",
        true,
        false,
        "Refresh token reuse detected",
        "A refresh token was replayed; the token family was revoked.",
    ),
    admins(
        "refresh_reuse_admin",
        "oauth.refresh_reuse",
        false,
        "Refresh token reuse (instance view)",
        "A replay was detected on any account; the token family was revoked.",
    ),
    account(
        "mfa_rebind",
        "mfa.rebind",
        true,
        false,
        "Authenticator re-bound",
        "The TOTP authenticator was replaced with a new one.",
    ),
    account(
        "sessions_revoked",
        "user.sessions_revoked",
        true,
        false,
        "Sessions signed out by an administrator",
        "An administrator signed the account out of every session.",
    ),
    account(
        "session_revoked",
        "user.session_revoked",
        true,
        false,
        "A session signed out by an administrator",
        "An administrator signed out one of the account's sessions (one signed-in device).",
    ),
    account(
        "account_disabled",
        "user.disable",
        true,
        true,
        "Account suspended",
        "An administrator suspended the account.",
    ),
    account(
        "directory_suspended",
        "directory.user.disabled",
        true,
        false,
        "Suspended by directory sync",
        "The directory no longer lists this account, so sync suspended it.",
    ),
    account(
        "account_enabled",
        "user.enable",
        true,
        false,
        "Account restored",
        "An administrator restored the account.",
    ),
    // Off by default: a forgotten-password request is routine and noisy.
    account(
        "password_reset_requested",
        "user.password_reset_triggered",
        false,
        false,
        "Password reset link sent",
        "An administrator sent a reset link. Off by default: routine and noisy.",
    ),
    // Off by default: revoking a grant is usually the account's own clean-up.
    account(
        "consent_revoke",
        "oauth.consent_revoke",
        false,
        false,
        "Application access revoked",
        "An application's access was revoked. Off by default: usually the account's own doing.",
    ),
    // Off by default, like consent_revoke: an administrator cleaning up a
    // device grant is routine governance; the account can opt in to hearing.
    account(
        "device_revoke",
        "oauth.device_revoke",
        false,
        false,
        "Device access revoked",
        "A device's access to the account was revoked by an administrator.",
    ),
    // ── The control plane: told to the other administrators ──────────────
    admins(
        "admin_create",
        "admin.create",
        false,
        "Administrator created",
        "A new administrator account exists.",
    ),
    AlertSpec {
        key: "setup_complete",
        action: "setup.complete",
        audience: Audience::Actor,
        default_on: true,
        prominent: false,
        label: "Instance initialised",
        description: "The first administrator was created and the instance opened.",
    },
    admins(
        "settings_issuer",
        "settings.issuer_update",
        false,
        "Issuer changed",
        "Every outstanding token is invalidated and clients must be updated.",
    ),
    admins(
        "settings_issuer_reset",
        "settings.issuer_reset",
        false,
        "Issuer reset to the deployment default",
        "The saved issuer override was cleared.",
    ),
    admins(
        "settings_https_policy",
        "settings.https_policy",
        false,
        "HTTPS policy changed",
        "The issuer HTTPS requirement was switched.",
    ),
    admins(
        "settings_issuer_repeat",
        "settings.issuer_repeat_policy",
        false,
        "Issuer repeat-change policy changed",
        "The switch guarding further issuer changes was flipped.",
    ),
    admins(
        "settings_smtp",
        "settings.smtp_update",
        false,
        "Email relay changed",
        "Alert and reset mail now takes the new relay.",
    ),
    admins(
        "settings_smtp_reset",
        "settings.smtp_reset",
        false,
        "Email relay reset to the deployment default",
        "The saved relay override was cleared.",
    ),
    admins(
        "settings_mfa",
        "settings.mfa_update",
        false,
        "Global MFA requirement changed",
        "Whether every account must use a second factor was switched.",
    ),
    admins(
        "settings_signup",
        "settings.signup_update",
        false,
        "Public sign-up changed",
        "Whether anyone may create an account was switched.",
    ),
    admins(
        "settings_captcha",
        "settings.captcha_update",
        false,
        "CAPTCHA settings changed",
        "The gate in front of sign-in and sign-up was reconfigured.",
    ),
    admins(
        "settings_captcha_reset",
        "settings.captcha_reset",
        false,
        "CAPTCHA settings reset",
        "The saved CAPTCHA override was cleared.",
    ),
    admins(
        "settings_sso",
        "settings.sso_update",
        false,
        "Federation settings changed",
        "Sign-in behaviour for third-party providers was switched.",
    ),
    admins(
        "settings_cookie_domain",
        "settings.cookie_domain_update",
        false,
        "Session cookie domain changed",
        "Forward-auth reaches protected hosts through this domain; widening it has the subdomain-injection trade-off.",
    ),
    admins(
        "settings_runtime",
        "settings.runtime_update",
        false,
        "Runtime policies changed",
        "Token lifetimes, lockout or password policy were edited.",
    ),
    admins(
        "settings_runtime_reset",
        "settings.runtime_reset",
        false,
        "Runtime policies reset",
        "The saved policy overrides were cleared.",
    ),
    admins(
        "account_disabled_admin",
        "user.disable",
        false,
        "Account suspended by an administrator",
        "An administrator suspended an account.",
    ),
    admins(
        "account_enabled_admin",
        "user.enable",
        false,
        "Account restored by an administrator",
        "An administrator restored an account.",
    ),
    admins(
        "user_delete",
        "user.delete",
        false,
        "Account deleted",
        "An account and its grants were removed.",
    ),
    admins(
        "client_secret_rotate",
        "client.rotate_secret",
        false,
        "Client secret rotated",
        "The previous secret stopped working for every caller.",
    ),
    admins(
        "client_delete",
        "client.delete",
        false,
        "Application deleted",
        "Its relying parties can no longer obtain tokens.",
    ),
    admins(
        "scim_token_rotate",
        "scim.token_rotate",
        false,
        "SCIM token rotated",
        "The previous token stopped working for the identity provider.",
    ),
    admins(
        "scim_token_revoke",
        "scim.token_revoke",
        false,
        "SCIM token revoked",
        "The identity provider can no longer provision accounts.",
    ),
    admins(
        "settings_sign_in_allowlist",
        "settings.sign_in_allowlist_update",
        false,
        "Sign-in allowlist changed",
        "Which email domains may sign in was edited.",
    ),
    admins(
        "sync_conflicts_opened",
        "directory.conflict.opened",
        false,
        "New sync conflicts",
        "A sync run opened conflicts that need a decision. Off by default: the sync page and
        the Overview banner carry the same list.",
    ),
    admins(
        "alerts_settings",
        "settings.alerts_update",
        false,
        "Alert settings changed",
        "Which security alerts are sent was changed.",
    ),
];

/// Audit actions that deliberately send no email.
///
/// Three shapes live here: high-volume routine events (every login, every
/// failed password), events whose alert is already covered by a differently
/// named one (`auth.login_failed` → `auth.new_device`; `auth.login.thirdparty`
/// → the same), and operations detail nobody needs twice (profile edits, group
/// membership). Listing them is the point: the exhaustiveness test needs a
/// place to find every action it does not find in [`ALERTS`].
pub const SILENT_ACTIONS: &[&str] = &[
    // Routine sign-in traffic: logged, aggregated in the Overview, too frequent
    // to mail. The new-device alert is the one worth a message.
    "auth.login",
    "auth.login.thirdparty",
    "auth.login_failed",
    // Second-factor verification: one per sign-in for MFA users.
    "mfa.verify",
    // Routine self-service.
    "me.profile_update",
    // SCIM is upstream push traffic: the IdP initiated it and holds the same
    // record. Per-account effects (a suspension) reach the account through the
    // directory/SCIM path itself.
    "scim.user.create",
    "scim.user.update",
    "scim.user.disabled",
    "scim.user.enabled",
    "scim.user.delete",
    "scim.group.create",
    "scim.group.update",
    "scim.group.delete",
    // A provisioning refusal (allowlist, policy) is answered to the caller.
    "user.provision_blocked",
    // The public sign-up flow sends its own mail (verification, already-
    // exists); these rows are the record of what it did.
    "auth.signup_requested",
    "auth.signup_confirmed",
    "auth.signup_blocked",
    // A refused sign-in outside the allowlist is normal background traffic on
    // an internet-facing instance; the count is in the audit log.
    "auth.sign_in_blocked",
    // Federation lifecycle: the account's own flows handle what matters.
    "auth.directory_unavailable",
    // User and group management detail.
    "user.create",
    "user.update",
    "user.import",
    "group.create",
    "group.update",
    "group.delete",
    "group.member_add",
    "group.member_remove",
    // Client management detail already visible in the Clients page.
    "client.create",
    "client.update",
    "client.register",
    "client.registration_token",
    "client.disable",
    "client.enable",
    // Administrator-side provider configuration.
    "admin.sso_provider.create",
    "webhook.create",
    "webhook.update",
    "webhook.delete",
    "admin.sso_provider.update",
    "admin.sso_provider.delete",
    // Self-service API tokens: creation alerts, revocation is the owner's own.
    "api_token.revoke",
    // Branding has no security consequence.
    "settings.branding_logo_update",
    "settings.branding_logo_remove",
    // SMTP test messages are the admin's own action, answered inline.
    "settings.smtp_test",
    // Directory sync run lifecycle and per-entry creates; suspensions and
    // new conflicts have their own alerts, the rest is the run summary's job
    // (see `directory::is_summary_only_action`).
    "directory.sync.started",
    "directory.sync.finished",
    "directory.sync.failed",
    "directory.user.created",
    // A mapping probe is the administrator checking their own work in the UI;
    // the act is audited but alerting on it would mail on every keystroke
    // session.
    "directory.source.probe",
    "directory.link",
    "directory.unlink",
    "directory.conflict.resolved",
    "directory.managed_write_blocked",
    "directory.user.disable_held",
    "directory.user.enabled",
    "directory.separate_account",
    "directory.username_unmanaged",
    "directory.username_managed",
    "directory.ignore",
    "directory.unignore",
    "directory.conflict.decision_undone",
];

/// Account alerts a user cannot switch off, and why they exist as a list.
///
/// These are the takeover signals: a credential was created, changed or
/// removed; the recovery surface moved; the account lost access. The owner of
/// the account is the one party that must always hear about them, exactly
/// because they may be the only one who knows the action was not theirs. A
/// user may silence the noisy convenience alerts (new device, token creation,
/// grants) - these are not among them.
///
/// Enforced in all three places a switch could act: the dispatcher ignores a
/// stored `false` for these keys, the preference API refuses to write one,
/// and the page renders them locked.
pub const MANDATORY_ACCOUNT_ALERTS: &[&str] = &[
    "password_change",
    "email_change",
    "mfa_enroll",
    "mfa_disable",
    "mfa_reset",
    "mfa_recovery_regen",
    "passkey_enroll",
    "passkey_remove",
    "identity_link",
    "identity_unlink",
    "device_approved",
    "refresh_reuse",
    "account_disabled",
    "directory_suspended",
];

/// True when an account alert cannot be turned off.
pub fn is_mandatory(key: &str) -> bool {
    MANDATORY_ACCOUNT_ALERTS.contains(&key)
}

/// Every action the catalogue knows about, for the exhaustiveness test.
pub fn catalogued_actions() -> Vec<&'static str> {
    ALERTS.iter().map(|a| a.action).collect()
}

/// Every spec an action owns. An action may alert two audiences with two
/// switches (a replay tells the account AND the other administrators), so this
/// returns a list.
pub fn specs_for(action: &str) -> Vec<&'static AlertSpec> {
    ALERTS.iter().filter(|a| a.action == action).collect()
}

/// True when at least one alert follows this action.
pub fn notifies(action: &str) -> bool {
    ALERTS.iter().any(|a| a.action == action)
}

/// The spec for a settings key (`alerts.<key>`), if it exists.
pub fn spec_for_key(key: &str) -> Option<&'static AlertSpec> {
    ALERTS.iter().find(|a| a.key == key)
}
