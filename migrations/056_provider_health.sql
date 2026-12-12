-- 056 What a sign-in provider's last health check found.
--
-- The Providers page showed only configuration state (enabled/disabled) and a
-- binding count — nothing about whether the provider is actually reachable.
-- The row-level Test button answers that, and these columns keep the answer:
--
-- * `checked_at` — when the check ran, so the chip can say "5m ago" and the
--   operator can see a result is stale.
-- * `check_ok` / `check_error` — the outcome. For fixed-endpoint providers
--   (GitHub/Google/Feishu/WeChat) the check is reachability of the authorize
--   endpoint through Signet's own outbound policy; for generic OIDC it is a
--   live discovery fetch against the saved issuer, which also proves the
--   issuer is set. Client credentials are NOT verified — no upstream offers a
--   credential-check endpoint, and a fake "valid" claim would be worse than
--   none.
--
-- Written only by the test endpoint; the sync/list paths never touch them.
-- Existing rows read as "never checked", which is honest.

ALTER TABLE upstream_providers
    ADD COLUMN checked_at TIMESTAMPTZ,
    ADD COLUMN check_ok BOOLEAN,
    ADD COLUMN check_error TEXT;
