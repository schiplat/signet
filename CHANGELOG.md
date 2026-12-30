## [0.6.15] - 2026-12-30

Resilience hardening for the request path and the background workers, one
admin-surface alignment, the two god files (backend and frontend) split into
domain modules, and the start of compile-time SQL checking plus per-route
dashboard bundles.

### Added

- **Compile-time SQL checking begins** (`setup.rs`, `recovery.rs` → sqlx
  `query!` macros; new code should follow): the macros verify SQL against the
  schema at build time, and the descriptions live in the checked-in `.sqlx/`
  directory so every build compiles without a database — CI and the Docker
  image build included (`cargo sqlx prepare --workspace` regenerates; a
  stale `.sqlx/` is a build failure, not silent drift; see CONTRIBUTING).
  The conversion immediately caught a real one: the passwordless-account
  probe compared a nullable `password_hash`, and the old runtime decode
  would have errored outright on that NULL instead of reading it as "no
  password yet".
- **A coverage job in CI** (`workflow_dispatch` only): the full DB-backed
  suite runs under `cargo llvm-cov`, publishing an lcov artifact and a
  TOTAL line in the job summary. On demand rather than per-push until a
  coverage consumer is wired up — per-push would double the suite's CI
  minutes for an artifact nobody reads.
- **Per-request time budget** (`SIGNET_REQUEST_TIMEOUT_SECS`, default 120): a
  handler that outlives the budget is cancelled and answers
  `503 {"error":"request timed out"}` instead of holding its connection
  forever. The layer sits below the access log (cut-offs are logged with
  their latency) and above the security headers (the response still carries
  them and the `x-request-id`). Generous by default — the slowest legitimate
  request is the bulk import hashing one password per row.
- **Server-side database caps** (`SIGNET_DB_STATEMENT_TIMEOUT_MS` default
  30000, `SIGNET_DB_IDLE_TX_TIMEOUT_MS` default 60000; `0` disables): sent as
  session options on every pooled connection, so a runaway statement is
  killed by PostgreSQL itself and an abandoned transaction cannot hold locks
  and a snapshot for the life of the session. Migrations are exempt (they run
  on their own connection): an upgrade migration building an index over a
  large table must be allowed to finish. A bad value is a startup error, not
  a silent fallback.
- **Background tasks restart after a panic** (`supervise`): the outbox
  worker, directory scheduler, maintenance sweeper, health-alert evaluator,
  settings refresher and key watcher were one panic away from dying silently
  for the life of the process — the `JoinHandle` nobody awaited. Each loop is
  now supervised: the panic payload is logged and the loop restarts after
  five seconds. Anticipated failures (a database down) keep being retried
  inside the loop as before; supervision is for the unwinds, not the errors.
- **E2E shell suite runs in CI**: the `e2e/` OIDC-chain / cross-instance
  federation / key-rotation scripts used to run only when someone remembered
  them on the lab host — exactly the coverage the 0.6.14 `return_to`
  regression slipped past. The new `e2e` job provisions its own Postgres 16
  service, builds the debug binary and runs `e2e/run_all.sh`.
- **Unit tests for the audit hash chain's canonical encoding** (field
  framing resists boundary smearing; `NULL` cannot impersonate `"-1"`;
  genesis vs chained hashing; one-byte tamper sensitivity), the User-Agent
  parser, and the outbox five-attempt retry contract.

### Changed

- **Directory and federation admin endpoints accept admin API tokens**: each
  carried a local copy of the admin guard that read only the session cookie,
  so a `sgn_pat_…` bearer that worked on every other `/api/v1` admin route
  silently failed there — contradicting the documented token surface. All
  three copies are gone; the routes now go through the shared
  `admin::require_admin_user` (cookie or bearer, same role/status gates), and
  a test pins the token path end to end.
- **`admin/mod.rs` split** (3737 → 312 lines) into `users`, `stats`,
  `import`, `tokens` and `integrations` submodules, following the layout
  `clients.rs` already had. Pure moves: route sets, SQL and audit action
  strings are byte-identical, and the `crate::admin::require_admin_user` /
  `require_staff_user` / `guard_last_admin` paths other modules import are
  unchanged.

### Removed

- **`tower-http`** was declared (cors + trace features) but never imported —
  the middleware stack is hand-rolled by design. Dead weight gone; reqwest's
  own internal tower-http dependency is unaffected.

### Dashboard

- **`lib/api.ts` (2751 lines, 252 exports) split into 18 domain modules**
  under `lib/api/` (users, clients, directory, federation, settings, …) with
  `api.ts` as a pure re-export barrel — all 38 import sites unchanged, the
  export set verified identical, typecheck / tests / build green.
- **Views load per route**: the 20 views were statically imported into one
  bundle that tripped Vite's 500 kB chunk warning; they now lazy-load behind
  the router (AppShell stays eager), so first paint ships a 265 kB shell plus
  one page chunk (the heaviest, Directory sync, is 85 kB) instead of the
  everything-at-once bundle.

### Fixed

- **Login `return_to` redirect whitelist bypass** (#50): the server-side
  `safe_return_to` and dashboard `safeOAuthReturn` validators now resolve
  `return_to` with WHATWG URL normalization and require the normalized path to
  be `/oauth/authorize` or `/oauth/end_session` on the same origin. Previously,
  a prefix check plus a literal `..` scan let percent-encoded dot segments such
  as `%2e%2e` (equivalent to `..` under the WHATWG URL standard) escape the
  OIDC endpoint prefix to arbitrary same-origin paths after sign-in. Regression
  tests cover encoded dot segments, double encoding, encoded separators,
  backslashes and stripped control characters.

## [0.6.13] - 2026-12-22

Token revocation reaches the protocol surface, multi-replica deployments get a
shared rate-limit window and delta directory pulls, and operational alerts
learn to push themselves to webhooks — no scraper required.

### Added

- **Session-aware token introspection and userinfo** (#47): access/id tokens
  carry `sid` (the Signet session id); `/oauth/introspect` and
  `/oauth/userinfo` check session liveness, so a signed-out session's tokens
  answer `inactive` / 401 immediately instead of living out their TTL.
- **Back-channel logout through the outbox** (#47, migration 059): RP
  notifications are durable and retried with backoff (five attempts) instead
  of best-effort fire-and-forget, and each attempt mints a fresh `jti`.
- **Shared rate limiting for multi-replica deployments** (migration 060):
  `SIGNET_RATE_LIMIT_SHARED=1` moves the admission decision into one
  `rate_limit_buckets` row per client IP, so N replicas enforce one budget.
  The window fails open (logged) when the database is unreachable; the
  per-replica memory limiter stays the default.
- **Incremental directory sync** (opt-in): LDAP sources set
  `incremental_attribute` (`modifyTimestamp` / `whenChanged`), HTTP JSON
  sources set `updated_since_param`. The watermark is the last fully
  successful run's start rewound by 5 minutes; a delta is upsert-only (the
  absent-upstream pass never reads one), and a refused filtered fetch falls
  back to a full pull. Run stats record `mode` / `incremental_fallback` /
  `watermark`.
- **Pushed health alerts** (migration 061): an evaluator turns sync
  staleness, open conflicts and outbox backlog into Alertmanager-webhook
  shaped payloads delivered through the outbox to receivers that opt in
  (`webhooks.health_alerts`). Hold/re-notify/resolved semantics match the
  Prometheus rules' `for:` clauses; audit-event subscribers are untouched.

### Changed

- Rate-limit buckets are swept periodically and at a high-water mark (#47);
  an empty `SIGNET_TRUSTED_PROXIES` warns at startup, and forwarded headers
  from an untrusted peer warn once per process (#47).
- A stale proxy-configuration posture is documented in deploy/security (#47).

### Removed

- `.cursor/rules/` — the always-on rules moved to maintainer-wide agent
  rules; `test-directory` was retired because pure-function unit tests have
  lived in `src` since the operations-hardening batch. CONTRIBUTING and the
  docs keep their guidance inline.

## [0.6.12] - 2026-12-15

The page name moves out of the top bar and into every page's own header trail,
the top bar learns a global search, and hit pages highlight what matched.

### Added

- **Global search** (`GET /api/v1/search`, staff): ⌘K / Ctrl+K in the top bar
  searches names, IDs and emails across the lists the caller can open, capped
  at five hits per type. `searched` is permission-filtered — staff search
  users, groups, apps, devices, consents and audit (deletion events stay
  hidden from managers); admins additionally providers, webhooks and directory
  sources; members never see the box. Hits are a jump into the matching list
  page filtered by the same needle (`?q=`); a group hit selects the group in
  the Directory tree (`?group=`). Search never matches secrets, tokens or
  audit payloads, and `_`/`%` match literally.
- **Search-term highlighting**: list pages wrap every case-insensitive match
  of the jump's needle in a soft amber mark (users, apps, consents, audit,
  devices, providers, webhooks, directory sources).
- **Per-page search boxes** on Devices (server-side `q=`), Providers,
  Webhooks and Directory sync.
- **`/api/v1/admin/devices` `q=` filter**: matches app id, client name and
  user email.

### Changed

- **The page header owns the page name**: each page opens with a
  `Group › Page name` trail (e.g. `Identity › Applications`) resolved from the
  same navigation source as the sidebar; Overview shows its name alone. The
  top bar names nothing — it carries the sidebar toggle, the global search and,
  on the right, notifications and the account menu.

## [0.6.11] - 2026-12-14

The shell and the content layer stop saying things twice. The top bar names
the location — `Group › Page name`, fed by the same navigation module the
sidebar renders — content pages answer with a description instead of a
repeated title, and type sizes collapse onto one six-step scale that a gate
test now polices. The buz-batch chrome arrives in full: bare line tabs and
the flat list-table look.

### Changed

- **The shell names the location**: the top bar reads `Identity ›
  Applications`-style breadcrumbs from a single navigation source
  (`navEntries.ts`) shared with the sidebar; the fixed per-page subtitle is
  gone. Thirteen content pages drop their duplicated titles — each opens
  with a one-line description and its actions. Page names align across
  sidebar, route and docs (Clients → Applications, Activity → My security).
- **One typography scale** (six roles, nothing below 11px): 185 off-scale
  sizes normalized and uppercase labels pinned to 11px. A new gate test —
  the dashboard's first vitest suite, now part of `scripts/ci.sh` and CI —
  fails on any size outside the scale, keeps every reviewed exception pinned,
  and proves itself on known-bad samples.
- **Line tabs**: the My security tabs lose their container rail — selection
  is a 2px underline plus semibold, with a hidden bold placeholder so the
  label never shifts on selection.
- **One flat list-table chrome** (`data-table`): the eight list pages drop
  row borders and the header rail for the flat look; clickable rows wash and
  round on hover. Dense inset tables (field mapping, conflicts, dialog
  tables) keep their compact form.
- The shell loses its two horizontal rules — the line under the sidebar brand
  row and the one under the top bar.

## [0.6.10] - 2026-12-13

Identity federation meets the org platforms: 钉钉, 企业微信 and 飞书 can now pull
their people into the directory and sign them in through their own scan-code
pages, bound to the account the directory already knows. The Providers page
learns what its Test button should have meant all along — the real credential
leg — and the device flow finally becomes usable end to end. An end-to-end
sweep of the Identity section and the directory surfaces also fixed three
defects the existing tests could not see.

### Added

- **Org-platform directory sources** (migrations 057, 058): 钉钉 / 企业微信 /
  飞书 pull sources alongside LDAP and HTTP JSON — department walk with cycle
  guards, per-platform member pagination with page budgets, fixed vendor
  origins behind the same pinned-client outbound policy, and synthesized
  emails (`{user-id}@{configured domain}`) for members whose platform account
  has none; upstream emails win when present.
- **Scan-code sign-in for the org platforms** (`dingtalk` / `wecom` / `feishu`
  provider types): 钉钉 and 企业微信 sign in through their own unified-auth /
  agent-scoped pages (WeCom requires the new `agent_id` field), and the
  callback resolves a new binding step ahead of the email paths — the
  upstream id is matched against the directory-sync entries of the same
  platform (DingTalk/WeCom `userid`, Feishu contact `user_id`), so a synced
  member signs in with no email round-trip (audited `via=directory_link`).
- **Providers page rebuilt as a table** (migration 056): one row per provider
  with type, linked-account count, and a derived **Check** state. The **Test**
  button now runs the credential leg a real sign-in makes first — the
  org/app/corp token fetch for the org platforms, a token-endpoint probe for
  GitHub (works for classic OAuth apps and GitHub App credentials alike), a
  refresh-grant probe for Google, a probe code for WeChat, live discovery for
  OIDC — and failures expand under the row with the attempted call and the
  upstream's own words (query strings and credentials never echoed).
- **Directory source health and pre-save test**: the source list carries the
  newest run's status inline, and `POST /admin/directory/sources/test`
  validates an unsaved configuration against the live directory before it is
  written. The probe gains the raw attribute view (`raw` alongside the
  normalized `entry`), reporting mapping failures inline instead of as 502s.
- **Webhook delivery history** (migration 055): per-delivery attempt,
  duration, and capped response body; a paginated Deliveries dialog joins the
  audit trail so each delivery shows the action and actor behind it.
- **Device authorization becomes registrable**: the device grant
  (`urn:ietf:params:oauth:grant-type:device_code`) is now an accepted client
  grant type — previously no registration path could set it, leaving the RFC
  8628 flow unreachable despite the docs advertising it. Covered end to end
  by a new test (mint → pending → approve → token → admin revoke cascading to
  the ceremony's refresh tokens).
- **ECS mapping documentation** (`docs/ecs.md`): field-by-field Elastic
  Common Schema mapping for the audit stream, with derivation rules for
  `event.category` / `type` / `outcome` and an ingest pipeline example.

### Fixed

- **Provider updates 500ed on every path** (both secret branches bound the
  wrong parameter count after the `agent_id` column landed) — found by the
  end-to-end pass, locked by a both-branches regression test.
- **Eleven latent `\` SQL corruptions** (literal backslashes breaking
  statements at runtime across the alert, device-flow, identity-unlink and
  webhook-log paths) — no test had ever walked them.
- The Deliveries dialog hardened against stale servers returning the old
  array shape; audit-chain verification orders its rows deterministically.
- The dashboard passes the strict build-mode typecheck (`vue-tsc -b`) — the
  provider type records extend to DingTalk / WeCom and the org-source form
  resets stale fields when switching kinds.
- Dashboard copy is English throughout (14 CJK leftovers removed); the
  zh-CN dashboard handbook — which a bad file operation had replaced with
  Vue component source — is restored and re-synced.

### Changed

- **Overview** sheds the app scope filter (the per-app view lives in "Logins
  by app" and Audit logs; the `/admin/stats?client_id=` parameter remains)
  and gains a small decision feed for directory-sync conflicts at the foot of
  the page.
- The sidebar rail and every scroll area share one thin, pale scrollbar; the
  sidebar footer leads with `Docs · version` and sinks the credit line.

# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [0.6.9] - 2026-12-11

Compliance follow-through: the password lifecycle gains an expiry policy, the
audit trail gains tamper evidence, and the Overview gains a read-only security
posture card whose numbers open into the rows behind them. The Integrations
page is dissolved into the pages the things on it actually belong to.

### Added

- **Password max-age policy** (`password_max_age_days`, default 0 = off): a
  sign-in that verifies a password older than the window lands on the existing
  forced-change challenge before any session exists. Accounts whose password
  Signet does not own (directory link, SCIM-managed, no local hash) are
  skipped. Configured in Settings → Access or `SIGNET_PASSWORD_MAX_AGE_DAYS`.
- **Audit hash chain** (migration 054): every audit row commits to its content
  and its predecessor (`row_hash = SHA256(prev_row_hash ‖ canonical row)`) in
  write order, stamped under an advisory lock so concurrent writers cannot fork
  the chain; the new `signet audit verify` CLI walks the retained chain and
  names the first tamper (edited detail, deleted middle row, forged row) with a
  non-zero exit. Integrity is verifiable within the retained, chained range.
  The canonical form deliberately excludes `actor_user_id`: it is a foreign key
  that NULLs when the account is deleted, so the hashed attribution is the
  `actor_email`/`actor_role` text snapshots.
- **Overview security posture card** (`GET /api/v1/admin/stats/security`): live
  counters — failed sign-ins over 7 days, accounts in a lockout window, MFA
  coverage, unexpired sessions, pending forced password changes — next to the
  policy switches that explain them (global MFA, password max age, CAPTCHA,
  audit-chain coverage). Each tile opens the rows behind its number
  (`/admin/stats/security/detail`); the panel answers with the true total,
  shows `Showing 200 of N` when capped, and links into the list page that owns
  filtering and pagination.
- Clickable page numbers on the admin list pagination (first, current ±2, last,
  with ellipses).

### Changed

- **The Integrations page is gone; its three sections moved to where they
  belong.** Webhooks now has its own page at `/webhooks`, grouped under
  Observability next to Audit logs — it is the outbound side of that trail.
  SCIM v2 provisioning moved to **Directory sync** (pull sources and push
  provisioning are the same operator question, on one page in separate cards).
  The WebAuthn relying party is now read-only in **Settings → Server identity**.
  `/integrations` redirects to `/webhooks`.
- **The WebAuthn relying party is derived from the effective issuer**
  (`RP origin = issuer`, `RP ID = its hostname`) and is no longer configurable.
  A separately configured pair drifts from the web-editable issuer, and only
  the browser observes the mismatch. `SIGNET_WEBAUTHN_RP_ID` and
  `SIGNET_WEBAUTHN_RP_ORIGIN` are **removed**; a deployment whose issuer is an
  IP literal has no usable RP ID, so passkey ceremonies are unavailable there
  (the deployment still boots, with a startup warning).
- The Audit logs page reads and mirrors its action filter in `?action=`, so a
  filtered view survives a reload and the posture panel can deep-link to it.
- The audit detail dialog lays Actor and Resource out full-width (long
  addresses and UUIDs wrap instead of overlapping the neighbouring column).

### Security

- **`lettre` 0.11.24 → 0.11.26** (5 advisories published 2026-12-09: SMTP
  command injection, header injection, MIME boundary injection, path traversal
  in `FileTransport`, quadratic line-ending conversion).

## [0.6.8] - 2026-12-08

The administrator lifecycle: setup opens once, recovery lives in the CLI, and
administrators cannot take each other's credentials. The first-password rule
applies to members, too. The first tier of the operations-hardening backlog:
mass-disable breakers for directory sync, fail-closed authority retirement, a
unified credential teardown, PAT lifecycle rules, and the manager boundary.
The sign-in participants gather under the sidebar's Identity section, the
Providers dialog follows the operator's work, security alerts arrive in-app as
well as by email, and forward-auth plus the device flow bring services without
OIDC support and clients without a browser into the same deployment.

### Breaking

- **The budget-filling login attempt answers with the ordinary failure**
  instead of "account locked" — that message confirmed account existence to a
  probing fifth request. The lock itself and the wait message during it are
  unchanged.
- **`/oauth/consent` re-checks the public sign-up switch at confirmation**
  (previously only at request time), so disabling public sign-up closes the
  whole funnel including links already in an inbox.
- **The CAPTCHA gate fails closed when misconfigured**: a configured gate
  whose settings cannot be read, whose provider is unknown, or whose site
  key/secret is missing now returns 503 on the protected routes instead of
  silently passing.
- **Password reset requests are throttled per account** (3 per hour,
  database-counted and replica-shared); a flood no longer buries the real
  owner's inbox. The always-200 response is unchanged, so the throttle leaks
  nothing.
- **The audit and user CSV exports are capped at 50,000 rows** (bounded
  memory, bounded file); the dashboard filters are the way to slice beyond
  that.
- **Pagination arithmetic is checked**: an overflowing `page` answers 400
  instead of wrapping the offset or returning 500.
- **`preferred_username` no longer falls back to the email**: with only the
  `profile` scope, a user without a username simply omits the claim instead
  of leaking the address.
- **Refresh rotation is transactional**: the revoke and the successor insert
  share one transaction, so a crash can no longer leave the old token revoked
  with no live successor (which a retry would misread as token theft).
- **Expired refresh tokens are swept** (revoked-and-expired only; reuse
  detection is preserved for the rest).
- **Token responses carry `Cache-Control: no-store`** (RFC 6749 §5.1).
- **`max_age` rides through the sign-in and consent hops**, so the freshness
  threshold applies to the code mint even when the user dwells on those pages.
- **The group cycle check runs inside the move's transaction**, closing the
  concurrent-move window where A-under-B and B-under-A could both pass.
- **SCIM delete revokes on every request**, including IdP retries that arrive
  after the flag flipped (the teardown is idempotent; the retry is exactly
  when it may be needed).
- **A stale directory-sync run unwedges after 15 minutes** (previously two
  hours), and **`PUT /admin/directory/sources/{code}` with `enabled: false`
  now releases the source's claims** exactly like `POST …/enabled` does.
- **Directory sync refuses mass disables.**
- **The directory-sync docs now state the deployment-side duty explicitly**:
  the directory's own account-lockout policy owns password guessing for
  bind-through accounts, and must actually be enabled — Signet's per-IP
  limiter and CAPTCHA are IP-scoped brakes, not account-scoped ones.
- **The `email_verified` semantics are documented**: the flag means "this
  address is trusted" — set by proof (sign-up link, email-change
  confirmation) or by vouching at creation (admin, SCIM, trusted upstream).
  Creation-time vouching is deliberate: an unverified default would strand
  vouched users behind the email-change 403 with no way to prove control. Beyond the existing empty-upstream
  refusal, a run is refused when every returned entry was skipped as unreadable
  or when it would disable more than half of the source's linked users — a
  mapping typo used to read as "everyone left the company". The CLI's
  `--force` (after a dry run) is the deliberate way through; dashboard
  triggers never bypass the breakers.
- **Retiring an authority no longer reactivates the accounts it had disabled.**
  Revoking the SCIM token or disabling a directory source converts the disable
  claims into `local_disabled`: offboarded people stay offboarded until an
  administrator enables them individually. (`tests/disable_flags.rs` pinned
  the old re-enabling semantics; it now pins this one.)
- **Admin API tokens die with the account's credentials.** The owner changing
  their own password, an admin force sign-out, and every account-wide
  revocation now revoke the owner's tokens; tokens default to a 90-day expiry
  when `expires_in_days` is omitted; and a token cannot create tokens.
- **The manager role loses the client takeover surface.** Rotating a secret,
  enabling/disabling a client, and changing its redirect targets, grants or
  back-channel logout URI are administrator actions; managers edit the
  presentation fields (name, scopes, IP allowlist). Group membership edits
  refuse administrator targets, and the `groups` arrays refuse upstream-owned
  group names (previously reachable by writing the name even though the
  membership endpoint refused).

### Added

- **Unified credential teardown.** The account-wide revocation funnel
  (password change/reset, disable, email change, SCIM delete, admin MFA
  reset, admin force sign-out) retires sessions, refresh tokens and admin API
  tokens together, and a password write deletes any half-finished MFA
  ceremony — closing the gaps where an old credential kept a challenge, a
  delegated token, or a PAT alive after the response said "revoked".
- **Directory disables notify the relying parties** (back-channel logout,
  exactly like an admin disable), and a user DELETE notifies them too — the
  notification targets are collected before the consents cascade away.
- **`sync run --force`** overrides the directory-sync mass-disable circuit
  breakers, deliberately; dashboard triggers never set it.
- **The Providers dialog follows the operator's work.** Name and code are
  suggested from the provider type (and stop auto-filling once edited),
  credentials carry one line of per-type console guidance with the link, the
  exact callback URL is shown (and copied) inside the dialog — derived live
  from the code in create mode — and a generic-OIDC issuer can be verified
  before saving: `POST /api/v1/admin/sso/discovery-check` fetches the
  discovery document uncached through the same pinned-client outbound policy
  a sign-in uses and reports the endpoints it names, with every failure as a
  structured result the dialog shows next to the field.
- **The sidebar's Identity section.** Applications (the Clients page,
  renamed), **Providers** (third-party sign-in, moved out of Integrations),
  **Devices** (device-authorization ceremonies across the tenant, with
  revocation - `GET/POST /api/v1/admin/devices`) and **Consents** (every
  account-to-application grant, searchable, with withdraw - the list side of
  `GET /api/v1/admin/consents`). Integrations keeps webhooks, SCIM and
  WebAuthn.
- **Directory user rows carry live sessions and identity management.** A
  Sessions count per user; the panel lists every signed-in device (platform
  parsed like the audit rows, sign-in / last-seen times, client IP) with
  per-device sign-out (`GET/DELETE /api/v1/admin/users/{id}/sessions/{sid}`,
  the self-service semantics - no back-channel logout for a single device)
  alongside revoke-all. Admin session revocations now reach the account
  through the on-by-default `sessions_revoked` / `session_revoked` alerts
  (the revoke-all alert existed in the catalogue but was never dispatched).
  The SSO chips open the identities panel where an administrator can
  force-unlink a third-party identity
  (`GET/DELETE /api/v1/admin/users/{id}/identities/{provider_code}`) - the
  same last-login-method guard as the self-service unlink, and the owner
  receives the mandatory unlink alert. Admin device revocation can notify the
  account through the new opt-in `device_revoke` alert.

- **Forward-auth** (`GET /api/v1/verify`, RFC-compatible with Authelia's
  shape): protect internal services that have no OIDC support through nginx
  `auth_request`, Traefik `ForwardAuth` or Caddy. A valid session answers 200
  with `X-Forwarded-User` / `-Email` / `-Groups` (the claim union); no session
  answers 401 or a signed 302 bounce into the sign-in page. Enabled by
  `SIGNET_SESSION_COOKIE_DOMAIN` — the session cookie's Domain attribute,
  default host-only (zero change for existing deployments).
- **Device Authorization Grant** (RFC 8628): `POST /oauth/device/code` +
  `urn:ietf:params:oauth:grant-type:device_code` polling, verification at
  `/device` (sign-in required, explicit Approve/Deny). 15-minute codes from an
  unambiguous alphabet, `slow_down` interval growth capped at 60s, hashed
  codes at rest, swept by the retention task. Registered clients opt in via
  the device grant.
- **Alertmanager rules** ship in `deploy/prometheus-alerts.yml`: sync
  staleness, open conflicts, outbox backlog and drops, sync failures.
  `signet_outbox_pending` and `signet_outbox_dropped_total` are new metrics.
- **In-app notification history** on My security: the full alert list with
  paging, unread count and mark-all-read, matching the bell's data. In-app
  notifications now follow the audit retention window (read ones always, old
  unread ones past it), so the table does not grow forever.
- **SCIM writes catch up with RFC 7644.** `PATCH /Users` now writes `userName` and `emails`
  (primary address wins), and `filter` is supported on the Users and Groups
  list endpoints - the comparison subset (`eq`, `ne`, `co`, `sw`, `ew`, `pr`)
  with `and`/`or`/`not` and parentheses; an unsupported operator answers 400
  by name instead of returning the whole directory. Uniqueness conflicts on
  SCIM writes answer **409** (RFC 7644) rather than 400. SCIM group
  membership now rides `directory_groups` instead of the locally-managed
  `users.groups` column, so an IdP pushing groups and an administrator
  editing the tree no longer write the same array blindly; the directory
  sync preserves SCIM-owned group ids when it rewrites the column, and every
  membership reader (claim, counts, listings, deletes) sees the union.
- **Per-webhook event subscription.** A webhook can now carry an `events`
  list (`POST` sets it, `PATCH /admin/webhooks/{id}` changes it); empty keeps
  the old all-events behaviour, so existing receivers change nothing. Unknown
  action names are refused by name. `webhook.update` is audited (and alerts,
  off by default).
- **Public OAuth clients** (RFC 8252): a client can register as
  `client_type: public` - self-service (`client_type: spa`), admin-created, or
  RFC 7591 dynamic registration with `token_endpoint_auth_method: none`. A
  public client authenticates as "none" at the token endpoint (mandatory PKCE
  was already universal), carries the sentinel secret hash in the NOT NULL
  column, and secret rotation is refused for it. The registration response
  omits `client_secret` and declares `token_endpoint_auth_method: none`.
- **Mapping probe.** `POST /admin/directory/sources/{code}/probe` fetches one
  live entry through the same connector a sync uses and returns it
  normalized - the fields a run would read - so the mapping page can be
  checked against the real directory instead of a pasted guess. Audited.

- **Security-alert email, catalogue-driven and configurable.** A single
  catalogue (`notify::catalog`) maps audit actions to a recipient audience and
  a default; Settings -> Security alerts renders one switch per entry from the
  server's list, plus a master switch, so a new event needs no dashboard
  change. Alerts go through the durable outbox and never fail the operation
  they describe.
  - To the account: new device/IP, password change, address change (the old
    address is told), TOTP enroll/disable, admin MFA reset, recovery-code
    regeneration and use, passkey add/remove, authenticator re-bind, API token
    creation, application authorisation, refresh-token reuse, account
    suspend/restore, suspension by directory sync (naming the source and the
    reason), and third-party sign-in identities linked or unlinked.
  - To the other administrators: administrator creation, issuer and HTTPS
    policy, email relay, CAPTCHA, runtime policy, public sign-up, federation,
    sign-in allowlist, account deletion, client secret rotation/deletion, SCIM
    token rotation/revocation, changes to the alert switches themselves, and
    newly opened sync conflicts (one digest per run, off by default).
  - The alert-switch notice deliberately ignores the switches (it reports
    them) and falls back to the actor on a single-administrator instance; a
    bulk suspend sends one digest per administrator, not one per account.
  - **The audience decides who owns the switch.** Account alerts are per-user
    preferences (`/api/v1/me/alerts`, `user_alert_preferences`, migration 049):
    any signed-in user switches their own, a member cannot touch the
    administrator set. Administrator alerts stay instance configuration under
    Settings -> Security alerts (administrator-only).
  - Common events are listed; the long tail folds into **Advanced**, whose
    header states how many folded switches are off.
  - **Two delivery channels per recipient**: an in-app notification (the bell
    in the top bar, `user_notifications`) and the email as before. The in-app
    channel needs no relay, so alerts remain visible when the mail path is
    down - the outage case is when an administrator most needs them. A
    per-recipient hourly cap (20 per alert type) bounds both channels.
  - **Fix: all identity binds alert.** The identity-link notice fired only on
    the pending-confirm path; an authenticated session attaching a new
    sign-in identity (the persistence move of a stolen session) and an
    email auto-link onto a pre-existing account were silent. All binds of a
    pre-existing account now alert; JIT provisioning does not, since the
    identity and the account are born in the same login the owner performed.

### Breaking

- **SCIM uniqueness conflicts answer 409, not 400** (`userName`, `email`,
  `externalId` on create/PUT/PATCH). RFC 7644 defines a conflict with another
  resource as a conflict; IdPs that matched on the 400 text may need to match
  on the code instead.

### Fixed

- **The outbox worker is replica-safe.** It claimed due rows with a plain
  SELECT, so two replicas polling together delivered every webhook and email
  twice. Rows are now claimed atomically (`FOR UPDATE SKIP LOCKED`, attempt
  counted at claim, two-minute claim guard), which also bounds a
  crash-looping worker's retries. The deploy doc's topology section names
  the outbox as replica-safe; the in-memory trio (rate limits, passkey
  challenges, settings snapshot) remains the scaling boundary.
  - Routine traffic (sign-ins, failures, MFA verifications, profile edits, SCIM
    push, per-entry sync events) stays silent by explicit classification: a
    test requires every audit action in the source to be either catalogued or
    listed silent.
- **`oauth.consent_grant` is audited.** Granting an application access to an
  account wrote no audit row (only revocation did); it now records the client,
  the scopes and whether the grant widened, and alerts the account when it did.

### Removed

- **The product name is no longer configurable in the dashboard.** Settings →
  Branding keeps the logo upload; the name follows `SIGNET_BRAND_NAME` at
  deploy time (default "Signet"). The stored override (`branding.name`), its
  `PATCH`/`DELETE` verbs on `/api/v1/admin/settings/branding`, and the
  `settings.branding_update` / `settings.branding_reset` audit actions are
  gone; migration `048` clears any override a previous version saved.

### Breaking

- **`/setup` opens exactly once per instance.** The gate is a persistent
  initialisation marker (migration `046`, written with the first
  administrator), not the admin count: deleting every administrator never
  re-opens it. Existing databases are backfilled as initialised. Recovery for
  a lost administrator is `signet admin create` on the host — there is no
  re-initialisation path inside the product.
- **Administrators cannot set another administrator's password, email or
  username** via `PUT /api/v1/admin/users/{id}`: a directly set password is
  impersonation, and a moved login identity is silent. The credential path is
  the new `POST /api/v1/admin/users/{id}/password-reset` (a one-time link the
  owner sets their own password through).
- **The first-password rule applies to members.** Creating a user without a
  `password` (now optional — the default) makes a passwordless account and
  returns a one-time `password_setup_link`; a supplied password is temporary
  and the account is forced to change it at first login — `must_change_password`
  in the request is not honoured, `PUT`-written passwords and imported
  passwords are forced the same way, and the create response is now
  `{ user, password_setup_link, setup_link_notified }` instead of a bare user.
  SCIM-pushed passwords are exempt: that credential belongs to the upstream.

- **The webhook signature now covers a timestamp and the event id.** Generic
  webhooks sign `t=<ts>.id=<event_id>.<body>` and send
  `x-signet-signature: sha256=t=<ts>,id=<event_id>,v1=<hex>` plus an
  `x-signet-timestamp` header — receivers verify the signed timestamp against
  their own replay window. Receivers of the old scheme must update their
  verification (see integrations.md §2.3).
- **A webhook whose configured secret cannot be decrypted fails delivery**
  instead of sending unsigned — a configured channel is authenticated, and
  silently downgrading trained receivers to accept forgeries.

### Added

- **The first-password rule** (decided with the admin model): an account's
  first password is either owner-set through a one-time link — nothing forced
  afterwards — or someone else's temporary password, changed at first login.
  Member creation defaults to the link route (the New User dialog's password
  field is optional; without SMTP the response shows the link to hand over),
  a supplied password always forces the change, `PUT`-written and imported
  passwords are temporary the same way, and SCIM-pushed passwords are exempt
  by delegation to the upstream.
- **`signet admin create <email>`** — the recovery command for a deployment
  whose administrators are all gone. Requires an initialised instance and an
  allowlisted address; prints a one-time link that sets the new
  administrator's first password (an unused link re-issues on a repeat call).
  Audited in the same transaction as the account.
- **The founder account** — the administrator `/setup` created. It carries no
  extra powers, cannot be demoted or deleted, and can be disabled (the
  last-administrator guard still applies).
- **`POST /api/v1/admin/users/{id}/password-reset`** — the credential path for
  administrator targets: mints a one-time link, mails it when SMTP is
  configured, and returns it to the acting administrator when it is not
  (audited as `user.password_reset_triggered`).
- **Introspection and userinfo are revocation-aware.** `active` flips to
  false — and userinfo answers 401 — when the issuing client is disabled, or
  when the owning user's password changed after the token was issued.
- **TOTP verification carries an account-level budget**: wrong codes
  accumulate across challenges (migration `047`), ten lock TOTP verification
  for 15 minutes, and a successful verification resets the count — re-login
  no longer buys a fresh guessing budget.
- **Adding a passkey requires step-up**: accounts with a local password
  confirm it, passwordless TOTP accounts verify a code (a fresh SSO account
  with neither stays session-gated). Enrollment and removal notify the
  account's address, and an admin MFA reset removes passkeys too.
- **Changing the login email requires step-up** (current password, or TOTP
  for passwordless accounts) and notifies the OLD address — the one mailbox
  a hijacker provably does not control.
- **Import rows merge instead of blanking**: an omitted field keeps the
  stored value (an update-mode import no longer blanks groups, phones and
  roles through absent fields), an imported password is temporary under the
  first-password rule, updated rows carry a per-row `user.update` audit
  event, and a malformed phone aborts the row instead of the whole loop.
- **The Overview gains a Failed sign-ins card**: the accounts that absorbed
  rejected passwords in the last 24 hours, as a share-by-account donut with a
  per-account table (attempts, distinct IPs, last attempt) and follow-up
  actions — revoke sessions, send a one-time reset link, freeze the account.
  Data comes from the `auth.login_failed` audit trail, so nothing new is
  recorded.
- **The directory-conflict review dialog carries the full entry details** —
  external id, DN and first/last seen beside the email/name/username —
  instead of only what fits on the list row. Copy entry details includes
  them.
- **The Overview setup guide gains an advisory "second administrator" step** —
  with setup being one-shot, a second admin is the recovery path if the first
  is lost.
- **Every command-line operation is audited** with the `cli` identity:
  `keys.rotate` and `keys.prune` now write audit rows (they wrote none), and
  CLI directory-sync runs attribute their events to `cli` instead of leaving
  the actor columns NULL.

### Changed

- **The sign-in allowlist save refuses a list that would exclude any active
  administrator** (previously only the acting one) — the one save nothing
  inside the product could undo.

## [0.6.7] - 2026-12-05

Account-takeover fixes across the token, sign-in and directory surfaces, a
dashboard for deciding directory-sync conflicts, and integrity anchors on the
release pipeline itself.

### Security

- **A client's extra claims can no longer replace what the issuer states.**
  `extra_claims` had no reserved-name filter and merged after the issuer's own
  claims, on routes every staff role could write: a manager could register a
  client with `{"sub": "<someone else>"}`, `{"exp": <the far future>}` or
  `{"aud": "<another RP>"}` and receive a correctly signed token for an
  identity that was not theirs. The names Signet sets itself are now refused
  when a client is saved and skipped at mint time, and adding or changing a
  client's extra claims is an administrator action (a manager may still save
  the stored value unchanged). The `client.create` / `client.update` audit
  details record `extra_claims`, `grant_types` and `backchannel_logout_uri`.
- **The sign-in lockout bounds how many passwords are verified.** The failure
  counter was incremented after a password was rejected and the lock was
  consulted only on the success path, so every request of a concurrent burst
  had its guess checked: the per-IP limit, not the policy, decided how many
  passwords an attacker tried against one account. The attempt is now claimed,
  with one conditional update, before the password is checked.
- **SCIM cannot take over a staff account.** `PUT /scim/v2/Users/{id}` rewrote
  the login address of any account it named — administrators included — and a
  password reset followed the address, which took the bearer token from
  "pushes users" to "signs in as the administrator". SCIM writes to an
  administrator or manager it did not provision are refused (403), and a reset
  is skipped for every account SCIM manages, as it already was for
  directory-managed ones.
- **The last-administrator guard covers every road to the row.** It protected
  four admin-API writes only; SCIM, the directory sync and the import's update
  mode could each disable or demote the only active administrator, which
  re-opens `/setup` to whoever asks next. SCIM writes now run under the same
  guard and lock, an import reports the row as an error, and a sync holds the
  last administrator back (audited as `directory.user.disable_held`) while
  disabling the rest of the batch.
- `id_token_hint` is redacted in the access log and the trace span: GET logout
  requires it, so every RP-initiated logout wrote a complete ID token —
  `sub`, email, groups, phone — into the INFO log.

### Fixed

- **A brand-new group name resolved to an empty list in create/update
  responses.** Creating or updating a user with a group name this instance had
  never seen stored the membership correctly but reported no groups: the write
  resolved the names in the same statement that created the group rows, and a
  statement's RETURNING evaluates against the statement-start snapshot. The
  write and the read are separate statements now. Found by CI's first
  full-suite run - until then every test had reused names that already existed
  in the database.
- `scope` on `/oauth/authorize`, `/oauth/consent` and the token endpoint is
  capped at 1024 bytes and de-duplicated in linear time. It was quadratic and
  ran before any other check, on an endpoint that needs no session.
- **`.dockerignore` covers nested files now.** The old rules matched the repo
  root only, so a local key directory (`data-local/` keys, `.env*` backups)
  would ride into the build context of a local image build; the published
  image was never affected, since nothing copies them.

### Added

- **Release assets carry a `SHA256SUMS` file.** Every release publishes the
  SHA-256 checksums of its binaries alongside them, so a downloaded artifact
  can be verified before it is run.
- **CI runs the test suite.** The `Rust (tests)` job runs the full suite
  against a PostgreSQL 16 service container on every push and pull request;
  until now the suite ran only on the release-day machine.

- **Directory sync conflicts are decidable in the dashboard.** A collision
  between a directory entry and a local account used to surface only as a
  per-run audit row and an amber count, with no way to act on it in-product.
  It is now an open problem with a state: opened once when the collision
  appears, resolved once when it ends (audit `directory.conflict.opened` /
  `.resolved`), listed under **Directory sync → Needs attention** with the
  Overview carrying a notice while anything is open. Four admin decisions
  close one — **Link accounts**, **Create separate account** (username
  collisions: the account is created without a username and the link carries a
  username exception the sync honours on every later run), **Keep current
  username** (a linked account keeps its name when the directory's new one is
  taken), and **Ignore entry** — none of them writes account data; the next
  scheduled or manual run applies the decision under the ordinary rules, and
  each can be undone until then. Unlinking later (and ending a username
  exception) lives in the account menu on the Users page. Staff accounts are
  never linkable. New endpoints under `/admin/directory/conflicts`, audit
  actions `directory.link` / `.unlink` / `.separate_account` /
  `.username_unmanaged` / `.username_managed` / `.ignore` / `.unignore`, and
  the `signet_directory_conflicts_open` gauge for alerting. Existing
  instances need nothing: migration 045 adds the two tables and the link
  flag, and the former per-run `directory.conflict` audit action is replaced
  by the open/resolve pair.

### Changed

- **Release builds are `--locked`.** The shipped binaries and the image build
  from exactly the dependency set the audit scanned, not whatever crates.io
  resolves on release day.
- **Every GitHub Action is pinned to a commit SHA** - the newest release
  within the major version it was already using, so no behaviour change - and
  a renamed or compromised tag can no longer alter the release pipeline.
- **Re-packaging an older release no longer moves `latest`.** The Docker image
  workflow pushes `latest` only when the version it is building is the highest
  existing tag; a manual re-package of an older release now updates only that
  version's tag.
- **The production compose drops all Linux capabilities and sets
  `no-new-privileges`.** The runtime image binds an unprivileged port as a
  non-root user and needs no capabilities; a container compromise can no
  longer escalate via setuid binaries.
- While an account is locked, `/api/v1/login` verifies nothing and answers
  with the remaining wait, whatever the password.

## [0.6.6] - 2026-12-01

Issuer hardening and Directory platform visibility: an optional Require HTTPS
policy with HSTS, one canonical spelling per issuer, and a per-user view of the
platforms an account can sign into, with administrative revoke.

### Added

- **Require HTTPS switch** (Dashboard → Settings → Server identity): while on,
  an http issuer cannot be saved and Reset cannot fall back to an http
  `SIGNET_ISSUER`/default - turning it on needs an https issuer in place
  first, and toggling it is audited as `settings.https_policy`. Off by
  default: the built-in default issuer is http on purpose, for local trials.
- **HSTS is sent whenever the effective issuer is https**
  (`Strict-Transport-Security: max-age=15552000`), whether or not the switch
  is on. Signet still does not terminate TLS; the reverse proxy in front of
  it owns the plain-http redirect.
- **Directory shows each user's connected platforms** (Dashboard → Directory):
  every row carries an **Apps** count; clicking it opens the list of platforms
  that user can sign into - one entry per granted consent with the platform's
  enabled state, scopes and grant date. Administrators can **Revoke** a grant
  from the same dialog (`DELETE /admin/users/{id}/apps/{client_id}`), which
  withdraws the consent and revokes the platform's outstanding refresh tokens
  for that user, audited as `oauth.consent_revoke`; the grants also decorate
  the user list (`apps` on `GET /admin/users`) and are readable per user via
  `GET /admin/users/{id}/apps` (staff).

### Changed

- **The saved issuer is stored in canonical form.** The validator accepted
  several spellings of one origin (`HTTPS://SSO.EXAMPLE.COM`, `https:example.com`,
  `https:///example.com`, an explicit default port) and stored the string as
  typed - so an all-caps `HTTPS://` issuer silently served without Secure
  cookies, since the cookie decision compares a literal `https://` prefix.
  The value is now written as the parsed origin: lowercase scheme and host,
  IDN as punycode, default port dropped, trailing slash trimmed. Existing
  saved values keep working and are rewritten on their next save.
- **The issuer field validates as it is typed** (Dashboard → Settings →
  Server identity): a missing or non-http(s) scheme, credentials, or a
  path/query/fragment is reported inline and blocks Save, and a plain-http
  value off loopback shows the same warning the setup guide applies.

### Security

- **`cookie` 0.18.2 → 0.18.3** (RUSTSEC-2026-0594, private-cookie nonce reuse
  after fork): lockfile-only, and Signet is not exposed - it sets plain
  cookies (`Cookie::build`, no private/signed cookies, no KeyRing); the
  bumped crate arrives through `axum-extra`.

## [0.6.5] - 2026-11-22

Client form completion: the dashboard can now set the back-channel logout URI
the API always accepted, and bulk disables no longer leave relying parties
holding a live session.

### Fixed

- **Batch disable now sends OIDC Back-Channel Logout** like the single-user
  path: `POST /admin/users/batch-disable` (and the bulk disable helper behind
  it) revoked sessions silently, leaving a relying party's session alive until
  its access token expired even though a one-account disable would have
  notified it. The delete keeps its single-statement shape and `RETURNING`
  drives the notification, so only subjects that actually lost a session are
  told.
- **The Clients page renders the Back-channel logout URI field** (Dashboard →
  Clients, create and edit): `client_apps.backchannel_logout_uri` was accepted
  and used by the API, but no input existed, so it could not be set from the
  dashboard.

### Added

- **Scopes must include `openid`** is validated before submit in the Clients
  create/edit and My apps create dialogs, matching the backend rule. An empty
  scopes field on create still takes the default trio; clearing it on edit is
  rejected rather than surfacing a distant 400.

### Changed

- **Dialog submit errors render inside the dialog.** The page-level banner sat
  behind the teleported modal, so backend failures (invalid redirect URI,
  duplicate client_id, …) were invisible while the dialog stayed open.

### Security

- **`url` 2.5.8 → 2.5.9** (RUSTSEC-2026-0592): `Url::origin()` could overflow the
  stack on nested `blob:` URLs. Signet parses client-supplied redirect and
  logout URIs, so the dependency is on an input path; the bump is lockfile-only
  because the manifest already required `2`.

## [0.6.4] - 2026-11-20

Dashboard accessibility and polish: every dialog becomes a real dialog,
form fields are announced, and the theme is committed to light.

### Added

- **Dialog accessibility across all 22 dialogs** (Dashboard → Clients,
  My apps, Users, Directory, Integrations, Directory sync, TopNav account
  dialogs): `role="dialog"` + `aria-modal` + accessible names, focus moved
  into the panel on open (first field) and back to the trigger on close,
  Tab containment, and a counted body-scroll lock. Escape stays each
  dialog's own policy: form dialogs close as their backdrop click did
  (busy-guarded), the secret-reveal dialog has no Escape at all — a one-time
  secret must not be lost to a stray keypress — and the confirm dialog
  focuses **Cancel**, never Confirm, so Enter cannot confirm a delete by
  reflex.
- **Label associations for every form field** in those dialogs (`for`/`id`,
  namespaced per dialog with `useId`): clicking a label focuses its field and
  screen readers announce field names. The SCIM-token and directory-source
  close buttons, previously bare, gained accessible names.

### Changed

- **Light theme is the theme.** The stylesheet defines one token set and no
  `.dark` layer, but scattered `dark:` utilities followed the OS preference,
  producing a light dashboard with dark-tinted patches. All removed; the QR
  code's foreground colour key is untouched.
- **Every dialog has a scroll path.** Six dialogs (register/edit client,
  webhook, SCIM token, sign-in provider, secret reveal) kept a
  centre-no-scroll layout whose overflow was unreachable; all use the
  top-aligned scrollable overlay pattern now, and the profile/password
  panels cap at `90vh`.
- **Directory page**: the Organization tree's member counts and the header
  plus button share one centred 28px column.

### Security

- **chrono accepted by audit policy** (`RUSTSEC-2026-0543`, unmaintained,
  informational): recorded in `.cargo/audit.toml` with reason and end
  condition, matching that file's "every entry is a decision" format. No
  known vulnerability; no dependency change.

## [0.6.3] - 2026-11-19

Security dependency bump and public-repo hygiene: the lettre SMTP advisories,
neutral example names in docs and e2e, and a Buz SSO recipe.

### Added

- **Buz SSO recipe** in the client integration guide (en + zh): the client to
  register under Dashboard → Clients (redirect URI, scopes, grant types), the
  source-IP allowlist caveat for a multi-user SSO client, and the
  `[auth.oidc]` block for Buz's `manager.toml`, including the
  issuer-exact-match and JIT provisioning notes.

### Changed

- **Deploy compose** takes `SIGNET_DATABASE_URL` and the startup-only
  `SIGNET_*` settings from the environment, with the database URL required
  rather than falling back to the localhost default. `deploy/docker-compose.env-file.yml`
  keeps dotenv compatibility as an optional overlay, not the primary path.
- **Neutral example names** — an internal subsystem name and an internal host
  name no longer appear in the READMEs, docs, the deploy compose comment or
  test fixtures; the docs' example client is `demo-app`. The `e2e/` suite
  defaults to loopback, derives the repo path from the checkout, and no longer
  ships host names, addresses or credentials — `start_instances.sh` also
  honours the `E2E_*` variables now instead of duplicating hardcoded values.

### Removed

- **OSS config-bundle publishing** — the image workflow now only builds and
  pushes the multi-arch image; `deploy/env.tpl` is gone. Deployment systems
  provide `.env` / environment variables through their own pipeline.

### Security

- **lettre 0.11.24** — picks up six upstream RustSec advisories published
  2026-11-17: STARTTLS response injection, SMTP command injection via missing
  dot-stuffing, unbounded SMTP reply buffering (memory exhaustion),
  denial-of-service panics on malformed `EHLO` replies / mailbox display names,
  and messages misrouted for addresses with a quoted local part. Dependency
  bump only; no API change.

## [0.6.2] - 2026-11-15

Public self-registration with an explicit readiness gate, plus release and
documentation cleanup.

### Added

- **Public self-registration, off by default.** Settings → Public sign-up adds
  `GET/PATCH /api/v1/admin/settings/signup`; enabling runs a preflight against
  the live configuration (relay host/port/From, CAPTCHA provider/site
  key/secret) and refuses with every blocking problem listed. A request writes
  `signup_requests` only and sends a 30-minute, single-use verification link;
  confirmation creates a plain `member` with no groups, marks the address
  verified and does not sign in. Public endpoints:
  `GET /api/v1/signup/status`, `POST /api/v1/signup` and
  `POST /api/v1/signup/confirm`; the dashboard adds `/signup`,
  `/signup/confirm` and a **Create account** link on sign-in. Responses are
  generic for new, pending and existing addresses; per-address/per-IP throttles,
  CAPTCHA, the domain allowlist and audit events cover abuse. The request path
  re-checks both prerequisites (503 if either disappears).

### Changed

- **Public sign-up preflight** is a single checklist with `Ready` /
  `Action needed` / `Advisory` rows, concise copy, one link per fix and a
  **Re-check** action. The settings API returns `ready`, `problems` and
  `warnings`; an unusable relay `From` or port blocks enabling alongside a
  missing CAPTCHA.
- **README quick start** links to the Releases page instead of a versioned
  asset URL, and the release example uses 0.6.2.
- **Dashboard toolchain** moves to Vite 6.4.6 and vue-tsc 3.3.14 (development
  only); `pnpm audit` is clean for both runtime and dev dependencies.
- **Docker images** are published as one multi-arch manifest for `linux/amd64`
  and `linux/arm64`, built from the matching release binaries.

## [0.6.1] - 2026-11-15

### Added

- **Branding logo upload** — Settings → Branding accepts PNG / JPEG / WebP
  (≤256 KiB, SVG rejected because a same-origin navigation could execute
  script) and serves it from the public versioned endpoint
  `GET /api/v1/branding/logo`; every brand surface (sidebar, sign-in, setup,
  reset, consent) renders the logo, falling back to the product name's
  initial when unset. Upload/remove is audited
  (`settings.branding_logo_update` / `_remove`).

A focused release: a redesigned Settings page, an uploadable logo, and the
issuer made genuinely dashboard-first.

### Changed

- **Settings redesign** — the page is now a left sub-nav (General / Access /
  Operations / Developer) showing one section at a time; the active pane is
  kept in `?section=`, so a reload or a shared link lands on the same section.
  A "Reset override" action covers recovery after a saved issuer.
- **Brand name consistency** — the consent prompt and the document title use
  the configured product name instead of the hardcoded "Signet"; a late
  branding load only replaces the brand part of the title.
- **Issuer precedence is now database > environment** — a value saved under
  Dashboard → Settings → Server identity wins over `SIGNET_ISSUER`, so the
  setting stays editable from the web even when the variable is present. The
  variable seeds the value until the first save. Recovery for a wrong saved
  value: the new `DELETE /api/v1/admin/settings/server` ("Reset override",
  audited as `settings.issuer_reset`) clears the override and falls back to
  the variable or the built-in default; the same row can be deleted in SQL.
  `deploy/env.tpl` still ships `SIGNET_ISSUER` as the production default, but
  it no longer locks the dashboard field.

### Documentation

- `docs/` now holds the English documents (the source of truth) and
  `docs/zh-CN/` the Chinese translations; every page links to its counterpart.
  README download commands use `/releases/latest` so they no longer point at a
  tag that may not exist yet.

### Breaking

- `GET /api/v1/admin/settings/server` no longer returns `env_locked`, and
  PATCH is no longer refused with 409 when `SIGNET_ISSUER` is set: the saved
  value wins. Integrations that keyed on `env_locked` should read `source`
  (`environment` / `database` / `default`) and the new `env_fallback` flag.

## [0.6.0] - 2026-11-14

A mid-sized release: self-service clients, a dashboard-managed issuer, a
first-run guide, and a dashboard-wide visual pass — on top of the M2M, outbox,
SMTP, CAPTCHA and branding work landed since 0.5.0.

### Added

- **Groups and departments as one tree** — Dashboard → Directory manages an
  organisational tree (`kind = department | group`), with local membership,
  rename/move (cycles rejected), member search and pagination. The OIDC
  `groups` claim still publishes **direct** group names only.
  `users.groups` / `users.directory_groups` now store group ids (migration
  `043`) and resolve names on read, so renames no longer rewrite every user.
  Nodes carry a `source` (`local` / `scim` / `directory`): SCIM and directory
  nodes appear in the tree and can be moved, while their name, membership and
  existence stay owned by the source. Directory sync sweeps its empty,
  child-less groups after a successful run.
- **Self-service OAuth clients (My apps)** — any signed-in user can register an
  application (name + redirect URIs) and manage it: rotate the secret, edit the
  redirect targets, delete it. Every operation is owner-scoped in SQL; the
  plaintext secret is shown once and only its digest is stored.
- **Client ownership in the admin surface** — `client_apps.client_name` and
  `owner_id` (migration `042`), plus Name / Owner columns on Dashboard →
  Clients; the owner is also shown (read-only) in the edit dialog.
- **Web-managed issuer** — Dashboard → Settings → Server identity. Precedence
  is `SIGNET_ISSUER` > database > built-in default; the environment keeps the
  field read-only (recovery path). The first save locks the value; further
  changes require an explicit, audited unlock. Changes apply immediately to the
  running process and peer replicas converge within 30 seconds.
- **First-run setup guide** — administrators see a live check panel on Overview
  (issuer reachability/HTTPS/origin match, SMTP completeness, first enabled
  client with valid redirect URIs). Required steps must pass before the guide
  can be dismissed; every check is read-only and can be re-run on demand.
- **Prefixed credentials** — generated client ids and secrets now carry
  `sgn_cl_` / `sgn_cs_` prefixes (registration tokens `sgn_reg_`), so they are
  recognisable in logs, configs and secret scanners.
- **Users import dialog** with a downloadable JSON template (only `email` is
  required) and a server-side dry-run preview before anything is written.
- **RFC 7591 interoperability** — dynamic registration accepts the standard
  space-separated `scope` string (alongside the native `scopes` array) and
  persists `client_name`.
- Since 0.5.0: M2M tokens + introspection + step-up auth, JWT claim mapping,
  back-channel logout, self-service email change, durable webhook/email outbox,
  dashboard SMTP relay configuration, CAPTCHA gate (Turnstile / hCaptcha),
  admin API machine credentials (`sgn_pat_…`), runtime branding, optional OTLP
  trace export.

### Changed

- **Users and Groups merged into one Directory page** (`/directory`): an
  organisation tree on the left filters a full user table on the right
  (search/sort/pagination/import/export/create all retained); `/users` and
  `/groups` redirect. Directory sync moved to `/directory-sync`.
- **Dashboard visual system unified** — all page cards share `surface-card`;
  tables use the same container, header, row divider and hover treatment;
  crowded row actions collapse into a vertical `⋮` menu; the sidebar footer is
  a single aligned `brand · version` line.
- **Register Client** shows only the required fields (client id, redirect URIs)
  up front; everything else lives under **Advanced options**, and the IP
  allowlist now defaults to **off** (matching RFC 7591 registration).
- Session/MFA cookie `Secure` is derived from the **effective** issuer on each
  response, so switching the issuer to https from the dashboard secures cookies
  without a restart.
- The `client_name` accepted by RFC 7591 is stored rather than discarded.

### Fixed

- `RUSTSEC-2026-0538` (`quinn-udp` receive loop could spin after a truncated
  datagram) — lockfile updated to the patched 0.5.16.
- Startup logging printed the boot-time issuer even when the dashboard value
  was in force; the effective issuer is now the single one logged.
- Unused leftover in the settings view (`smtpEdit`) that broke `pnpm typecheck`.

### Security

- The issuer endpoints are admin-only, reject non-origin values, refuse to
  override `SIGNET_ISSUER`, lock after the first save and audit both the change
  and the unlock.
- Self-service client endpoints return 404 (not 403) for resources owned by
  another user; deleting a client cascades to its consents and tokens.
- Credential prefixes do not change entropy or storage: secrets remain keyed
  digests, and the prefix is part of the digested material.

### Documentation

- README (EN/ZH) feature list, API reference (`/me/clients`, `/admin/settings/server`),
  dashboard guide, security notes, integration guide and `.env.example` updated
  for the features above.
