-- 057 Org-platform directory sources: DingTalk, WeCom, Feishu.
--
-- Three new pull kinds read an organisation platform's contact API: the
-- platform IS the org tree for these deployments, and standing up an HTTP JSON
-- shim in front of it was the whole deployment cost. One connector shape,
-- three adapters (token, department walk, member listing per vendor API).
--
-- `scim` stays accepted-but-unimplemented for the pull line (its push line is
-- the shipped connector); the org kinds are implemented now.
--
-- Config and credential: `config` carries `app_id` (Feishu app_id, DingTalk
-- AppKey, WeCom corp_id — one field name so the form is one form) and
-- `email_domain` for the synthesized-address fallback; the secret rides in
-- `credential_enc` like every other kind's service-account secret. `email_domain`
-- is required at save time: a member without an email is otherwise skipped by
-- the planner, and on mobile-first platforms that is most of them — the
-- connector would silently import nobody.

ALTER TABLE directory_sources DROP CONSTRAINT directory_sources_kind_check;

ALTER TABLE directory_sources ADD CONSTRAINT directory_sources_kind_check
    CHECK (kind = ANY (ARRAY['ldap'::text, 'scim'::text, 'http_json'::text,
                             'dingtalk'::text, 'wecom'::text, 'feishu'::text]));
