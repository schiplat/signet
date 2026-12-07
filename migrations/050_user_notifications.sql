-- 050 In-app notifications: the second delivery channel for security alerts.
--
-- Email reaches a mailbox; this reaches the session. The two channels carry
-- the same alert: dispatch resolves the audience once, then writes here AND
-- enqueues to the outbox. In-app delivery needs no relay, so alerts remain
-- visible even where SMTP was never configured - the outage case is exactly
-- when an administrator most needs to see them.
--
-- One row per recipient per alert, mirroring the mail: the digest form writes
-- one row too. `alert_key` is the catalogue key, so the per-recipient hourly
-- cap counts per event type rather than per message.

CREATE TABLE user_notifications (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    alert_key TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    read_at TIMESTAMPTZ
);

CREATE INDEX user_notifications_recent_idx
    ON user_notifications (user_id, created_at DESC);
CREATE INDEX user_notifications_unread_idx
    ON user_notifications (user_id, created_at DESC) WHERE read_at IS NULL;
