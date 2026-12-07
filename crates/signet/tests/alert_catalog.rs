//! The alert catalogue must classify every audit action the product emits.
//!
//! The mechanism this pins is the point of the whole notify module: a new
//! audit event cannot be added without a decision about whether it alerts. A
//! missing classification is how a security event goes silently unattended.
//!
//! The action list is scanned from the source rather than hand-maintained: a
//! literal `action: "…"` in `src/` is the one shape every call site uses.

use std::collections::BTreeSet;

fn audit_actions_in_source() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for line in text.lines() {
                // Two shapes exist in the tree, and both are an audit action
                // that must be classified: an inline literal
                // (`action: "user.disable"`) and a module constant
                // (`pub const AUDIT_LINK: &str = "directory.link"`).
                // Constants only when they are named AUDIT_*: that is the
                // tree's convention for an action constant, and scanning every
                // `&str` constant would drag in env names and route prefixes.
                let candidate = line
                    .split_once("action: \"")
                    .map(|(_, rest)| rest)
                    .or_else(|| {
                        let trimmed = line.trim_start();
                        let is_audit_const = (trimmed.starts_with("pub const ")
                            || trimmed.starts_with("const "))
                            && line.contains("AUDIT_")
                            && line.contains(": &str = \"");
                        is_audit_const.then(|| line.split_once(": &str = \"").unwrap().1)
                    });
                let Some(rest) = candidate else { continue };
                let Some((action, _)) = rest.split_once('"') else {
                    continue;
                };
                if action.is_empty() {
                    continue;
                }
                // Test-only and helper actions still count; the catalogue has
                // to know them or say they are silent.
                found.insert(action.to_string());
            }
        }
    }
    found
}

#[test]
fn every_audit_action_is_classified() {
    let actions = audit_actions_in_source();
    assert!(
        actions.len() > 40,
        "the source scan found only {} actions - did the literal shape change?",
        actions.len()
    );

    let mut unclassified = Vec::new();
    for action in &actions {
        let notifies = signet::notify::catalog::notifies(action);
        let silent = signet::notify::catalog::SILENT_ACTIONS.contains(&action.as_str());
        if !notifies && !silent {
            unclassified.push(action.clone());
        }
    }
    assert!(
        unclassified.is_empty(),
        "these audit actions notify nobody and are not listed as silent: {unclassified:#?}\n\
         Add each to notify::catalog::ALERTS (it alerts) or SILENT_ACTIONS (it does not)."
    );
}

#[test]
fn no_action_is_both_alerting_and_silent() {
    for spec in signet::notify::catalog::ALERTS {
        assert!(
            !signet::notify::catalog::SILENT_ACTIONS.contains(&spec.action),
            "{} is both in ALERTS and SILENT_ACTIONS",
            spec.action
        );
    }
}

#[test]
fn no_silent_action_is_absent_from_the_source() {
    // A silent entry that no longer exists means a renamed action kept its old
    // exemption - and the rename would then land unclassified, silently.
    let actions = audit_actions_in_source();
    let stale: Vec<&str> = signet::notify::catalog::SILENT_ACTIONS
        .iter()
        .copied()
        .filter(|a| !actions.contains(*a))
        .collect();
    assert!(
        stale.is_empty(),
        "SILENT_ACTIONS names actions the source no longer emits: {stale:?}"
    );
}

#[test]
fn alert_keys_are_unique_and_stable() {
    let mut keys = BTreeSet::new();
    for spec in signet::notify::catalog::ALERTS {
        assert!(keys.insert(spec.key), "duplicate alert key: {}", spec.key);
        assert!(
            !spec.key.contains('.'),
            "alert key {} must not contain '.': the settings key is alerts.<key>",
            spec.key
        );
        assert!(!spec.label.is_empty() && !spec.description.is_empty());
    }
}

#[test]
fn every_catalogued_action_exists_in_the_source() {
    let actions = audit_actions_in_source();
    let missing: Vec<&str> = signet::notify::catalog::ALERTS
        .iter()
        .map(|s| s.action)
        .filter(|a| !actions.contains(*a))
        .collect();
    assert!(
        missing.is_empty(),
        "ALERTS names actions the source does not emit (renamed?): {missing:?}"
    );
}

/// The mandatory set is exactly the takeover surface, and every mandatory key
/// is an account alert (mandatory is meaningless for instance config).
#[test]
fn the_mandatory_set_is_the_takeover_surface() {
    for key in [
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
        "refresh_reuse",
        "account_disabled",
        "directory_suspended",
    ] {
        assert!(
            signet::notify::catalog::is_mandatory(key),
            "{key} must be mandatory"
        );
    }
    for spec in signet::notify::catalog::ALERTS {
        if signet::notify::catalog::is_mandatory(spec.key) {
            assert_eq!(
                spec.audience,
                signet::notify::catalog::Audience::Account,
                "mandatory alerts are per-account: {}",
                spec.key
            );
        }
    }
    // The convenience alerts stay optional: forcing them is how alert fatigue
    // starts.
    for key in ["new_device", "api_token_create", "consent_grant"] {
        assert!(
            !signet::notify::catalog::is_mandatory(key),
            "{key} must stay optional"
        );
    }
}

/// The catalogue covers the credential surface: a regression that drops one of
/// these is a security event that stops alerting.
#[test]
fn the_credential_surface_is_covered() {
    for action in [
        "auth.new_device",
        "auth.password_change",
        "mfa.enroll",
        "mfa.disable",
        "mfa.reset",
        "mfa.recovery_regen",
        "mfa.recovery_use",
        "mfa.passkey_enroll",
        "mfa.passkey_remove",
        "api_token.create",
        "oauth.consent_grant",
        "oauth.refresh_reuse",
        "auth.identity.link",
        "auth.identity.unlink",
        "directory.user.disabled",
        "user.disable",
        "user.enable",
    ] {
        assert!(
            signet::notify::catalog::notifies(action),
            "{action} must alert (it is part of the credential surface)"
        );
    }
}

#[test]
fn the_control_plane_is_covered() {
    for action in [
        "admin.create",
        "settings.issuer_update",
        "settings.smtp_update",
        "settings.mfa_update",
        "settings.signup_update",
        "settings.alerts_update",
        "user.delete",
        "client.rotate_secret",
        "client.delete",
        "scim.token_rotate",
        "scim.token_revoke",
        "directory.conflict.opened",
    ] {
        assert!(
            signet::notify::catalog::notifies(action),
            "{action} must alert administrators"
        );
    }
}

/// High-volume traffic stays silent, and the reasons are load-bearing: mailing
/// every login would make every real alert ignorable.
#[test]
fn routine_traffic_stays_silent() {
    for action in [
        "auth.login",
        "auth.login_failed",
        "auth.login.thirdparty",
        "mfa.verify",
        "me.profile_update",
    ] {
        assert!(
            signet::notify::catalog::SILENT_ACTIONS.contains(&action),
            "{action} is routine traffic and must not alert"
        );
    }
}
