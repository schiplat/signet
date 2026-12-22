-- Push-based operational alerts (deploy.md §4.8).
--
-- A background evaluator turns sustained conditions — directory sync stale,
-- unresolved conflicts, outbox backlog — into Alertmanager-shaped webhook
-- deliveries. The switch is per receiver and defaults off: existing webhooks
-- are audit-event consumers, and their parsers should not start receiving a
-- different payload shape they never asked for.
ALTER TABLE webhooks ADD COLUMN health_alerts BOOLEAN NOT NULL DEFAULT FALSE;

-- A health alert has no audit event behind it, so its delivery row carries
-- no event_id; the deliveries history LEFT JOINs audit_logs already and
-- renders the alert summary for these rows.
ALTER TABLE webhook_deliveries ALTER COLUMN event_id DROP NOT NULL;
