-- 058 WeCom scan login is agent-scoped.
--
-- The new WeCom provider type signs people in through the corp app's scan
-- login (wwlogin), whose authorize URL is agent-scoped while the contact and
-- token APIs are corp-scoped — so the row carries both ids: client_id is the
-- corp id (matching the directory sync's app_id) and agent_id names the agent
-- the login runs under. Required at save time for the wecom type.

ALTER TABLE upstream_providers ADD COLUMN agent_id TEXT;
