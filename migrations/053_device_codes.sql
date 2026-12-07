-- 053 Device Authorization Grant (RFC 8628).
--
-- One row per device-code ceremony: the CLI minted a `device_code` (kept as a
-- hash) and shows a human a short `user_code` (also hashed - the code is the
-- only secret gating the consent). A row is pending until a signed-in user
-- approves (user_id set) or denies it at the verification page; the CLI then
-- polls the token endpoint.
--
-- `interval_secs` carries the client's polling floor per RFC 8628 §3.5:
-- polling too early answers slow_down and grows the interval, so a tight
-- loop cannot hammer the endpoint. `last_poll_at` is that check's clock.

CREATE TABLE device_codes (
    id UUID PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES client_apps(client_id) ON DELETE CASCADE,
    device_code_hash TEXT NOT NULL UNIQUE,
    user_code_hash TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
    interval_secs INT NOT NULL DEFAULT 5,
    last_poll_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX device_codes_pending_user_code_idx
    ON device_codes (user_code_hash)
    WHERE status = 'pending';
CREATE INDEX device_codes_expiry_idx ON device_codes (expires_at);
