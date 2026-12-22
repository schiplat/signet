-- OIDC Back-Channel Logout rides the outbox: a logout notification is durable
-- and retried with backoff like webhooks and email, instead of a best-effort
-- fire-and-forget that lost the notification on the first receiver blip or
-- process restart.
--
-- The row stores the already-collected targets (client_id, backchannel_logout_uri)
-- and the subject in `payload`; the worker signs a fresh logout token per
-- attempt (the token's `exp` is short, so it cannot be minted at enqueue time).
ALTER TABLE outbox DROP CONSTRAINT outbox_kind_check;
ALTER TABLE outbox ADD CONSTRAINT outbox_kind_check
    CHECK (kind IN ('webhook', 'email', 'backchannel'));
