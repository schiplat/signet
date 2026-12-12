# Elastic Common Schema (ECS) mapping

Signet ships audit events as its own field names (`action`, `resource_type`,
`actor_email`, …). [ECS][ecs] is the naming convention Elasticsearch, Filebeat
and Elastic Agent expect, so an ingestion pipeline needs a mapping before a
Signet event becomes searchable with the standard `event.*` / `user.*` /
`source.*` queries.

This page is that mapping. It covers the two event streams Signet emits:

| Stream | Where it comes from | Record shape |
|---|---|---|
| **Audit events** | `audit_logs` rows; the `generic` webhook payload; the CSV export | one JSON object per event |
| **HTTP access logs** | the access-log middleware, JSON in production (`APP_ENV=production`) | one JSON object per request |

The mapping is transport-independent: it applies equally to a webhook receiver
that forwards into Elastic, a pipeline reading the CSV export, and a job that
reads `audit_logs` directly.

> ECS 8.x. Field names below are exact; the `signet.*` namespace is this
> document's own convention for values ECS has no home for.

---

## 1. Audit events

### 1.1 Direct field mappings

| Signet field | ECS field | Notes |
|---|---|---|
| `id` | `event.id` | UUID, unique per event |
| `created_at` | `@timestamp` | RFC 3339 with offset |
| `action` | `event.action` | e.g. `auth.login`, `user.update` — see §1.3 |
| `actor_user_id` | `user.id` | `null` for actions without an actor (system, CLI) |
| `actor_email` | `user.email` | also `related.user` |
| `actor_role` | `user.roles` | a **list** in ECS; wrap the single value |
| `ip` | `source.ip` | string in Signet, parse before indexing |
| `user_agent` | `user_agent.original` | full UA string, unparsed |
| `browser` / `os` | `user_agent.name` / `host.os.name` | Signet's own light parse; prefer `user_agent.*` if a UA parser runs in the pipeline |
| — | `event.kind` | constant `event` |
| — | `event.dataset` | constant `signet.audit` |
| — | `event.module` | constant `signet` |
| — | `service.name` | constant `signet` (or `SIGNET_OTEL_SERVICE_NAME`) |

> **The webhook payload and the CSV export carry the fields above.** The hash
> chain columns (`seq`, `prev_hash`, `row_hash`) exist only on the
> `audit_logs` table and are in neither: they are integrity metadata for
> `signet audit verify`, not event content (§1.5).

### 1.2 Fields ECS has no home for

| Signet field | Where to put it | Why not standard |
|---|---|---|
| `resource_type` / `resource_id` | `signet.audit.resource.type` / `.id` | ECS has no generic "the object this event is about" field |
| `client_id` | `signet.auth.client_id` | ECS has no OAuth client field |
| `detail` | `signet.audit.detail` (keep as object) | Action-specific; see `docs/api-v1.md` for per-action shapes |
| `user_agent` when parsed | `user_agent.os.name` etc. | Signet's `browser`/`os` are coarse; the raw string is authoritative |

Keep `detail` as an object rather than flattening: it is the field whose shape
differs per action, and `signet.audit.detail.*` is still queryable in
Elasticsearch.

### 1.3 `event.category` and `event.type` from the action

`event.category` and `event.type` are not stored — they are derived from the
action's domain, which is the part before the first dot. This table is the
derivation rule:

| Action domain | `event.category` | `event.type` | Reason |
|---|---|---|---|
| `auth` | `authentication` | `start` (a sign-in) / `change` (password, MFA, token) | The event is about proving identity |
| `mfa` | `authentication` | `change` | Enrolment, removal, recovery use |
| `oauth` | `authentication` | `start` (device authorization) / `change` (consent, revocation) | Consent and device grants gate an authentication |
| `user`, `me` | `iam` | `creation` / `change` / `deletion` | Identity administration; session revocation (`user.session_revoked`, `user.sessions_revoked`) is `change` on the user |
| `client` | `iam` | `creation` / `change` / `deletion` | Application registration is IAM |
| `group` | `iam` | `creation` / `change` / `deletion` | Group membership changes |
| `scim` | `iam` | `creation` / `change` / `deletion` | Inbound provisioning |
| `directory` | `iam` (user/entry events) · `configuration` (source events) | `creation` / `change` / `deletion` / `info` | Source configuration is configuration; the users it provisions are IAM |
| `settings`, `server` | `configuration` | `change` | Runtime policy edits |
| `setup` | `configuration` | `change` | First-run completion |
| `webhook` | `configuration` | `creation` / `change` / `deletion` | Delivery-target administration |
| `api_token` | `iam` | `creation` | Token issuance / revocation |

`event.type` follows the action suffix where the name says it: `*.create` →
`creation`, `*.delete` → `deletion`, everything else `change`. `auth.login` and
`auth.login.thirdparty` are `start`. There is no sign-out audit event — a sign-out
is a session row disappearing, recorded (when revoked deliberately) as
`user.session_revoked` / `user.sessions_revoked`.

### 1.4 `event.outcome`

Signet does not store an outcome column: success is the default and failures are
distinct action names. Map it explicitly rather than defaulting every event to
`success`:

| Action | `event.outcome` |
|---|---|
| `auth.login_failed` | `failure` |
| `auth.sign_in_blocked`, `user.provision_blocked` | `failure` |
| `auth.signup_blocked` | `failure` |
| `directory.managed_write_blocked` | `failure` |
| `oauth.refresh_reuse` | `failure` |
| `directory.sync.failed` | `failure` |
| everything else | `success` |

A `failure` outcome here means "the operation was refused or failed"; it is not
an error in the pipeline. Do not map it to `event.severity`.

### 1.5 Integrity: what the chain fields do and do not give you

Audit rows form a hash chain (`row_hash = SHA256(prev_row_hash ‖ canonical
row)`), but the chain is verified by walking `seq` **in the database it was
written to**. The chain columns never leave the server: they are not in the
webhook payload and not in the CSV export.

Copying them out would not extend the guarantee anyway — an attacker who
rewrites the database recomputes the whole tail, and shipped copies would agree
with the rewritten chain unless the operator compares the exported chain head
out of band.

So: treat `signet audit verify` as the integrity check and the periodically
exported chain head as the anchor (`docs/security.md` §6.3). A SIEM alert on a
chain mismatch would be a false signal — the SIEM holds copies, not the chain.
If a pipeline reads `audit_logs` directly, the columns can still be indexed under
`signet.audit.chain.*` as a convenience, with the same caveat.

---

## 2. HTTP access logs

Production logs are flat JSON (`APP_ENV=production`), one line per request.
Levels: `info` for 2xx/3xx, `warn` for 4xx, `error` for 5xx.

| Signet log field | ECS field | Notes |
|---|---|---|
| `timestamp` | `@timestamp` | |
| `message` | `message` | constant `http request` |
| `request_id` | `transaction.id` | also on the `http.request` span |
| `method` | `http.request.method` | |
| `path` | `url.path` | |
| `query` | `url.query` | credential-bearing parameters already `[redacted]` |
| `ip` | `source.ip` | |
| `status` | `http.response.status_code` | |
| `latency_ms` | `event.duration` | **nanoseconds** in ECS: `latency_ms * 1_000_000` |
| `level` | `log.level` | |
| `target` | `log.logger` | Rust module path |
| — | `event.kind` | constant `event` |
| — | `event.category` | constant `web` |
| — | `event.type` | `access` |
| — | `event.dataset` | constant `signet.http` |
| — | `event.module` | constant `signet` |
| — | `url.scheme` / `url.domain` | from the effective issuer |

`event.duration` is the one mapping that goes wrong silently: ECS specifies
nanoseconds, Signet records milliseconds. A pipeline that copies the number
across reports every request as 1000× faster than it was.

---

## 3. A minimal ingest pipeline

For pipelines that want the derived fields computed server-side, this is the
whole logic (Elasticsearch ingest script processor). It reads the generic
webhook payload / audit row shape and writes the ECS fields from §1.

```json
{
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": "
          def action = ctx.action;
          String domain = action.contains('.') ? action.splitOnToken('.')[0] : action;

          ctx['event'] = ctx['event'] ?: [:];
          ctx['event']['id'] = ctx.id;
          ctx['event']['action'] = action;
          ctx['event']['kind'] = 'event';
          ctx['event']['dataset'] = 'signet.audit';
          ctx['event']['module'] = 'signet';

          def cats = [
            'auth': ['authentication'], 'mfa': ['authentication'],
            'oauth': ['authentication'],
            'user': ['iam'], 'me': ['iam'], 'client': ['iam'],
            'group': ['iam'], 'scim': ['iam'], 'api_token': ['iam'],
            'settings': ['configuration'], 'server': ['configuration'],
            'setup': ['configuration'], 'webhook': ['configuration'],
            'directory': ['iam']
          ];
          // Source configuration is configuration, not provisioning.
          def category = cats.containsKey(domain) ? cats[domain] : ['iam'];
          if (action.startsWith('directory.source.')) { category = ['configuration']; }
          ctx['event']['category'] = category;

          def type = 'change';
          if (action.endsWith('.create')) { type = 'creation'; }
          else if (action.endsWith('.delete')) { type = 'deletion'; }
          else if (action == 'auth.login' || action == 'auth.login.thirdparty') { type = 'start'; }
          ctx['event']['type'] = [type];

          def failures = ['auth.login_failed', 'auth.sign_in_blocked',
            'user.provision_blocked', 'auth.signup_blocked',
            'directory.managed_write_blocked', 'oauth.refresh_reuse',
            'directory.sync.failed'];
          ctx['event']['outcome'] = failures.contains(action) ? 'failure' : 'success';

          ctx['@timestamp'] = ctx.created_at;
          if (ctx.actor_user_id != null) { ctx['user'] = ['id': ctx.actor_user_id]; }
          if (ctx.actor_email != null) {
            ctx['user'] = ctx['user'] ?: [:];
            ctx['user']['email'] = ctx.actor_email;
            ctx['related'] = ['user': [ctx.actor_email]];
          }
          if (ctx.actor_role != null) {
            ctx['user'] = ctx['user'] ?: [:];
            ctx['user']['roles'] = [ctx.actor_role];
          }
          if (ctx.ip != null) { ctx['source'] = ['ip': ctx.ip]; }
          if (ctx.user_agent != null) { ctx['user_agent'] = ['original': ctx.user_agent]; }

          ctx['signet'] = [
            'audit': [
              'resource': ['type': ctx.resource_type, 'id': ctx.resource_id],
              'detail': ctx.detail
            ],
            'auth': ['client_id': ctx.client_id]
          ];
          ctx.remove('action');
          ctx.remove('resource_type');
          ctx.remove('resource_id');
          ctx.remove('actor_user_id');
          ctx.remove('actor_email');
          ctx.remove('actor_role');
          ctx.remove('ip');
          ctx.remove('user_agent');
          ctx.remove('browser');
          ctx.remove('os');
          ctx.remove('client_id');
          ctx.remove('detail');
          ctx.remove('created_at');
          ctx.remove('id');
          return ctx;
        "
      }
    }
  ]
}
```

Nothing secret rides in these events: values the audit trail refuses to record
(webhook secrets, client secrets, tokens) are absent upstream, not redacted here.

---

## 3.1 What this mapping does not do

- **No GeoIP, no `as.*`** — `source.ip` is indexed as given; enrich in the
  pipeline if the deployment needs geography.
- **No `event.risk_score`** — Signet does not score events. Alert rules belong
  in the SIEM.
- **No `user.name`** — Signet's stable account identity is `users.id` / `sub`,
  not a username (usernames are mutable and scoped per source), so `user.id` is
  the mapped field and `user.email` is the human-readable one.

[ecs]: https://www.elastic.co/guide/en/ecs/current/index.html
