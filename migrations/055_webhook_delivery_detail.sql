-- 055 What a webhook delivery actually was.
--
-- `webhook_deliveries` recorded the outcome of an attempt (status code,
-- success, transport error) but not the things an operator needs to diagnose a
-- receiver or write a retry policy:
--
-- * `attempt` — the outbox already knew it (`row.attempts`); without it, five
--   failed retries were five identical rows and a later success read as an
--   unrelated delivery.
-- * `duration_ms` — a receiver hanging near the 10s timeout was indistinguishable
--   from a slow one.
-- * `response_body` — a non-2xx response's own explanation ("invalid signature",
--   "card format") was thrown away, leaving only the status code.
--
-- `response_body` is receiver-supplied and may echo request data, so callers
-- store it truncated (512 bytes) and only for non-2xx responses; the sweep in
-- `maintenance.rs` already drops delivery rows after 30 days.
--
-- Existing rows read as `attempt = 1`, with no duration or body: unknown, not
-- zero.

ALTER TABLE webhook_deliveries
    ADD COLUMN attempt SMALLINT NOT NULL DEFAULT 1,
    ADD COLUMN duration_ms INT,
    ADD COLUMN response_body TEXT;
