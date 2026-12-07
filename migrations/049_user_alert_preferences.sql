-- 049 Per-user alert preferences.
--
-- The account-side alerts (a password changed, an authenticator removed, a new
-- application granted access) concern one person and belong to them, not to
-- the instance: every user decides for themselves whether to receive them.
-- The administrator-side alerts are instance configuration and stay in
-- `app_settings` (`alerts.*`), administrator-only.
--
-- A missing row means the catalogue default, exactly like the instance
-- switches: an upgrade never silently changes what a person receives.

CREATE TABLE user_alert_preferences (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    alert_key TEXT NOT NULL,
    enabled BOOLEAN NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, alert_key)
);
