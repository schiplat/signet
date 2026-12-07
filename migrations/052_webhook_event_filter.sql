-- 052 Per-webhook event subscription.
--
-- Every enabled webhook used to receive every audited event except the
-- directory-sync per-entry ones. A receiver that cares about, say, logins
-- only had to tolerate (or drop) the other fifty actions, and an instance
-- with several receivers multiplied the noise.
--
-- An empty array keeps the old behaviour: all events. This is what existing
-- rows read as after the migration, so nothing changes until an operator
-- narrows a webhook deliberately.

ALTER TABLE webhooks ADD COLUMN events TEXT[] NOT NULL DEFAULT '{}';
