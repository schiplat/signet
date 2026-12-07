-- 051 Public OAuth clients (RFC 8252 native apps, SPAs).
--
-- A public client cannot hold a secret: anything shipped in a browser bundle
-- or a mobile binary is readable by its user. Authentication for such a
-- client is "none", with the code exchange bound by PKCE - which Signet
-- already mandates for every client, so a public client here is strictly
-- stronger than the spec's floor.
--
-- `client_secret_hash` stays NOT NULL: a public client carries the sentinel
-- hash of an empty secret rather than a schema branch, and every credential
-- check routes through client_type before it can matter.

ALTER TABLE client_apps
    ADD COLUMN client_type TEXT NOT NULL DEFAULT 'confidential'
    CHECK (client_type IN ('confidential', 'public'));
