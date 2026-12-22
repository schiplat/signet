# Signet HTTP API (`/api/v1`)

> English · [简体中文](./zh-CN/api-v1.md)

Dashboard and session-management endpoints live under **`/api/v1/...`**.
OIDC protocol endpoints stay at `/oauth/*` and
`/.well-known/openid-configuration` (see [client-integration.md](./client-integration.md)).
Dynamic registration / webhooks / SCIM examples: [integrations.md](./integrations.md).

Authentication: see [Authentication](#authentication). An unauthenticated call
returns `401`; insufficient permission returns `403`.

Error body (JSON):

```json
{ "error": "message" }
```

## Authentication

### Browser sessions (the dashboard)

The dashboard authenticates with the `signet_session` cookie: HttpOnly,
`SameSite=Lax`, `Secure` whenever the effective issuer is https, lifetime from
the runtime session policy. Requests are JSON with `credentials: include`; there
is no CSRF token — a Lax cookie is not sent on cross-site form posts, and the API
accepts JSON bodies only.

- Sign in with `POST /api/v1/login` (password, then MFA when required, plus a
  `captcha_token` when the gate is on). A successful sign-in sets the cookie.
- A missing or expired session returns `401` (`not authenticated` / `session
  expired or invalid`).
- A signed-in account that must change its password gets `403` (`password change
  required`) everywhere except the password-change route.
- Role checks return `403` (for example a member calling a staff endpoint).

### Machine credentials (admin API tokens, PAT)

For automation without a browser:

1. As an admin, create a token under **Dashboard → Settings → API tokens**, or
   with `POST /api/v1/admin/tokens` (`{"name": "...", "expires_in_days": N}`;
   the expiry defaults to 90 days when omitted). The plaintext `sgn_pat_…` is
   shown exactly once and only its SHA-256 hash is stored. A token cannot
   create tokens — creation is a signed-in, interactive action.
2. Send it as `Authorization: Bearer sgn_pat_…` on any endpoint guarded by
   `require_staff_user` / `require_admin_user` (the `/api/v1/admin/*` tables
   below); no cookie is needed.
3. The token carries no permissions of its own: every request re-reads the
   owner's current role, status and `must_change_password`. Demoting, freezing or
   forcing a password change on the owner invalidates it immediately — and so
   does the owner changing their own password, or an admin force sign-out: the
   account-wide revocation funnel retires the owner's tokens with everything
   else.
4. Revoke it from the same page or with `DELETE /api/v1/admin/tokens/{id}`;
   revocation is immediate and audited. An expired or unknown token returns `401` (`invalid or expired API
   token`).

When both are present, `Authorization: Bearer` takes precedence over the session
cookie. Only staff/admin-guarded endpoints accept a PAT — `/api/v1/me/*` and the
sign-in/SSO-callback routes read the cookie only, so a token cannot act as a user
session.

### Examples

Browser session:

```bash
# Sign in and keep the cookie
curl -sS -c /tmp/signet.cookies -X POST "$ISSUER/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"…"}'

# Reuse it
curl -sS -b /tmp/signet.cookies "$ISSUER/api/v1/me"
```

Admin API token:

```bash
# Create a token with an admin session; the plaintext is returned once
TOKEN=$(curl -sS -b /tmp/signet.cookies -X POST "$ISSUER/api/v1/admin/tokens" \
  -H 'Content-Type: application/json' \
  -d '{"name":"ci-deploy","expires_in_days":30}' | jq -r .token)

# Use it without a cookie
curl -sS -H "Authorization: Bearer $TOKEN" "$ISSUER/api/v1/admin/users?limit=1"

# Revoke it (the id is returned next to the token when it is created)
curl -sS -b /tmp/signet.cookies -X DELETE "$ISSUER/api/v1/admin/tokens/<id>"
```

A missing credential answers `401 {"error":"not authenticated"}`; a bad or
expired token answers `401 {"error":"invalid or expired API token"}`. The
Settings page lists every token with its owner, creation time, last use and
expiry, and creates and revokes through the same endpoints as the examples.

### What is public

No credential: `GET /api/v1/branding`, `GET /api/v1/branding/logo`,
`GET /api/v1/setup/status`, `POST /api/v1/setup` (first admin only),
`POST /api/v1/login`, `GET /api/v1/captcha`, `POST /api/v1/password-reset/*`,
`GET /api/v1/signup/status`, `POST /api/v1/signup`, `POST
/api/v1/signup/confirm`, `GET /health`, and the discovery document plus the
browser-driven OIDC endpoints (`/oauth/authorize`, `/oauth/consent`,
`/oauth/end_session`). `/oauth/token`,
`/oauth/revoke` and `/oauth/introspect` require client authentication instead.

### Other surfaces

- OIDC client authentication at `/oauth/token`, `/oauth/revoke` and
  `/oauth/introspect`: `client_secret_basic` or `client_secret_post`; userinfo
  takes the access token as `Authorization: Bearer`. See
  [client-integration.md](./client-integration.md).
- SCIM (`/scim/v2/*`): `Authorization: Bearer <SCIM token>`, generated under
  Directory sync → SCIM v2. See [integrations.md](./integrations.md).
- RFC 7591 registration (`POST /oauth/register`): a single-use initial access
  token, sent as `Authorization: Bearer` or as `initial_access_token`.
- Webhook delivery is outbound and signed, not authenticated by Signet; the
  receiver verifies the signature headers documented in
  [integrations.md](./integrations.md).

The global rate limit applies to every surface above; see §13.

---

## 1. Sign-in and the current user

| Method | Path | Notes |
|------|------|------|
| `POST` | `/api/v1/login` | Password sign-in; may return an MFA branch. With CAPTCHA configured, send `captcha_token` (see `GET /api/v1/captcha`) |
| `GET` | `/api/v1/captcha` | **Public**: the challenge descriptor for the sign-in/reset forms `{"enabled","provider","site_key"}`; `{"enabled": false}` when off; the secret never appears |
| `POST` | `/api/v1/logout` | Sign out |
| `GET` | `/api/v1/me` | The current user |
| `PATCH` | `/api/v1/me` | Update `display_name` / `phone` (phone uniqueness excludes self) |
| `POST` | `/api/v1/me/password` | Change password (complexity + history) |
| `GET` | `/api/v1/me/sessions` | The current user's active sessions |
| `DELETE` | `/api/v1/me/sessions/{id}` | Revoke one session (not the current one) |
| `POST` | `/api/v1/me/sessions` | Revoke every session except the current one |
| `GET` | `/api/v1/me/consents` | Applications the current user has authorized (OAuth consent records) |
| `DELETE` | `/api/v1/me/consents/{client_id}` | Revoke one app's authorization (and its refresh tokens) |
| `GET` | `/api/v1/me/activity` | The current user's own activity (sign-ins + account/security actions), paged by `?page=&page_size=`, with a `summary` (last sign-in / active sessions / 2FA·passkey / authorized apps) |

### Self-service client registration (any signed-in user, GitHub Developer-settings style)

Ownership lives in `client_apps.owner_id`: every operation's SQL is scoped to
`owner_id = current user`, and a miss is a plain 404 (no existence leak). Defaults
match RFC 7591 (`authorization_code` + `refresh_token`, PKCE, no IP allowlist).
Credentials carry the Signet prefix so logs/configs/scanners can recognise them:
`client_id` looks like `sgn_cl_…`, `client_secret` like `sgn_cs_…` (single-use
registration tokens are `sgn_reg_…`). `client_secret` appears only in the
create/rotate response. Administrators keep global visibility and control at
`/api/v1/admin/clients` (`AdminClient` carries `client_name`).

| Method | Path | Notes |
|------|------|------|
| `GET` | `/api/v1/me/clients` | Applications owned by the current user |
| `POST` | `/api/v1/me/clients` | Register an app: `{client_name, redirect_uris, scopes?}` (name required, ≤200 chars; scopes default `openid profile email`) → `{client, client_secret}` |
| `PUT` | `/api/v1/me/clients/{id}` | Only `client_name` / `redirect_uris` may change (absent fields keep their value) |
| `POST` | `/api/v1/me/clients/{id}/rotate-secret` | Rotate the secret → `{client, client_secret}` (the old one stops working immediately) |
| `DELETE` | `/api/v1/me/clients/{id}` | Delete the app (cascades that client's consents and tokens) |

### First-deployment setup (create the administrator on first sign-in)

`/setup` opens **exactly once per instance**: the gate is a persistent
initialisation marker written with the first administrator, not the admin
count. Losing every administrator afterwards is a recovery problem —
`signet admin create <email>` on the host — never a re-run of setup, and the
account `/setup` created is the **founder**: it cannot be demoted or deleted
(disabling it stays possible). See [security.md §2.10](./security.md).

| Method | Path | Notes |
|------|------|------|
| `GET` | `/api/v1/setup/status` | Public: `{ "needs_setup": true/false }` (whether the instance is still uninitialised) |
| `POST` | `/api/v1/setup` | Public: create the first admin and sign in. Body `{ "email", "password", "display_name"? }`; returns `409` once the instance is initialised — whatever the admin count |

- A successful `POST /api/v1/setup` issues a session (`signet_session` cookie) and
  returns `{ "status": "ok", "user": ... }`.
- Password validation matches normal users (length + case + digit, see
  `SIGNET_PASSWORD_MIN_LENGTH`).
- Concurrency is protected by a Postgres advisory lock, so exactly one admin is
  created.

### `POST /api/v1/login`

Request: `{ "email", "password" }`

One of:

| `status` | Meaning |
|----------|------|
| `ok` | Session issued; includes `user` |
| `mfa_required` | Call MFA verify next (cookie: `signet_mfa`) |
| `enroll_required` | Forced TOTP enrollment |

A successful sign-in writes `auth.login` and records the **client IP**
(`X-Forwarded-For` / `X-Real-IP` / the direct peer).

### Brute-force protection and password policy

- After `SIGNET_MAX_LOGIN_ATTEMPTS` consecutive wrong passwords (default 5) the
  account locks for `SIGNET_LOCKOUT_MINUTES` (default 15); failures write
  `auth.login_failed`. The attempt is claimed **before** the password is
  checked, so at most that many passwords are verified per lockout window
  however many requests arrive at once; while the lock holds nothing is
  verified and the answer is the remaining wait.
- Strength: `SIGNET_PASSWORD_MIN_LENGTH` (default 10) plus upper/lower case and a
  digit.
- History: a new password may not match the most recent
  `SIGNET_PASSWORD_HISTORY_SIZE` (default 3).
- All of these can be overridden through environment variables; see
  `.env.example`.

---

## 2. MFA

Wrong TOTP codes accumulate across challenges; ten lock TOTP verification for
15 minutes (a successful verification resets the count), so re-login does not
buy a fresh guessing budget.
See [mfa.md](./mfa.md).

| Method | Path | Notes |
|------|------|------|
| `POST` | `/api/v1/mfa/verify` | Login challenge: TOTP / recovery code |
| `POST` | `/api/v1/mfa/enroll/start` | Forced enrollment: generate a secret + otpauth |
| `POST` | `/api/v1/mfa/enroll/confirm` | Forced enrollment confirmation; returns `recovery_codes` |
| `GET` | `/api/v1/me/mfa` | Signed in: MFA status |
| `POST` | `/api/v1/me/mfa/enroll/start\|confirm` | Optional enrollment |
| `POST` | `/api/v1/me/mfa/recovery/regenerate` | Rotate recovery codes (needs the current TOTP) |
| `POST` | `/api/v1/me/mfa/rebind/start\|confirm` | Rebind |
| `POST` | `/api/v1/me/mfa/disable` | Self-service disable (needs the current TOTP, body `{ code }`; returns 400 while globally or per-user enforced) |
| `GET/PATCH` | `/api/v1/admin/settings/mfa` | **admin**: the global enforcement switch |
| `GET/PATCH` | `/api/v1/admin/settings/sso` | **admin**: SSO JIT provisioning `{ "jit_provision": bool }` |
| `GET/PATCH` | `/api/v1/admin/settings/sign-in` | **admin**: the sign-in allowlist (email domains), see §14 |
| `GET/PATCH/DELETE` | `/api/v1/admin/settings/runtime` | **admin**: runtime policy (token/session lifetimes, lockout, password policy, audit retention, rate limit); precedence **DB > environment > default**; DELETE clears the override |
| `GET/PATCH/DELETE` | `/api/v1/admin/settings/smtp` | **admin**: the SMTP relay (host/port/username/password/from), **DB > environment**, effective immediately. PATCH is tri-state per field: omitted = unchanged, `null` = clear the override and fall back to the environment, a value = set. The password is write-only (GET reports `password_set`; the stored value is encrypted with the application key; `from` is validated as a mailbox). Audits `settings.smtp_update` / `settings.smtp_reset` (never the password) |
| `POST` | `/api/v1/admin/settings/smtp/test` | **admin**: send a test message through the effective relay `{ "to": "…" }`; returns `{ ok, error? }`, surfacing transport errors verbatim (the point of the endpoint) |
| `GET/PATCH/DELETE` | `/api/v1/admin/settings/captcha` | **admin**: CAPTCHA (Turnstile/hCaptcha) on sign-in/reset, **DB > environment**; PATCH is tri-state like SMTP; `secret_key` is write-only (encrypted); enabled only when provider/site_key/secret are all present — a half-configured row means off. Audits `settings.captcha_update` / `settings.captcha_reset` |
| `GET/PATCH/DELETE` | `/api/v1/admin/settings/server` | **admin**: the issuer (the basis of `iss`, discovery and every client config). Precedence **DB > `SIGNET_ISSUER` > default**: a saved value wins, and the variable only seeds it before the first save. PATCH `{issuer?, allow_repeat_changes?, require_https?}`: the issuer must be a bare origin (http/https + host + optional port, no path/query/fragment) and is **stored in canonical form** - lowercase scheme and host, IDN as punycode, default port dropped, trailing slash trimmed - so several spellings of one origin cannot produce several `iss` values; **the first save locks it**, and changing it again needs `allow_repeat_changes = true` first (the unlock is audited separately). **Require HTTPS** (`require_https`, off by default; Dashboard → Settings → Server identity): while on, an http issuer is refused, and **Delete refuses to fall back to an http** `SIGNET_ISSUER`/default - turning it on needs an https issuer in place first. **HSTS** (`Strict-Transport-Security: max-age=15552000`) is sent on every response whenever the effective issuer is https, switch on or off. **DELETE** (Reset override) clears `server.issuer` and the repeat switch, falling back to the variable/default, audited as `settings.issuer_reset`. A save applies immediately in this process; peer replicas converge within 30 s. Changing the issuer invalidates outstanding tokens and requires clients plus third-party SSO callbacks to be updated. Audits `settings.issuer_update` / `settings.https_policy` / `settings.issuer_repeat_policy` |
| `GET/PATCH` | `/api/v1/admin/settings/alerts` | **admin**: the instance master switch and the **administrator** alert switches. GET returns `{enabled, smtp_configured, admin_recipients, alerts: [{key, action, audience, label, description, default, prominent, enabled}]}` — the list is the server's catalogue (administrator audiences only), not a client-side table. PATCH `{enabled?, alerts?: [{key, enabled}]}`; an account key or an unknown key is refused. The change notice ignores the switches (it reports them) and goes to the other administrators, or to the actor when none exist. Audits `settings.alerts_update` |
| `GET/PATCH` | `/api/v1/me/alerts` | **any signed-in user**: their own **account** alert preferences. GET returns the same shape, restricted to account-audience events plus the instance master state (read-only here). PATCH `{alerts: [{key, enabled}]}` writes `user_alert_preferences` for the caller only; an administrator key answers 403. Writes no audit row (a preference, not a control-plane change) |
| `GET` | `/api/v1/admin/settings/branding` | **admin**: the effective product name (sign-in/setup/sidebar/tab title; `SIGNET_BRAND_NAME` > "Signet", read-only — the name is a deployment decision, not a settings row) plus the logo state. There is no write verb |
| `POST/DELETE` | `/api/v1/admin/settings/branding/logo` | **admin**: upload/remove the logo. POST `{"data_url":"data:image/png;base64,…"}`, PNG/JPEG/WebP only (**SVG refused**, to prevent same-origin script execution), magic-byte checked, ≤256 KiB; returns `{logo_set, logo_url}`. Audits `settings.branding_logo_update` / `settings.branding_logo_remove` |
| `GET` | `/api/v1/branding` | **Public**: `{"name": …, "logo_url": …}`; the sign-in/reset/setup/consent pages read the name and logo without authentication |
| `GET` | `/api/v1/branding/logo` | **Public**: the logo image (404 when unset); the versioned query parameter comes with `Cache-Control: immutable` + `nosniff` |
| `GET/POST` | `/api/v1/admin/tokens` | **admin**: machine credentials (PAT) list / create. Create `{ "name", "expires_in_days"? }` returns `{"id","token":"sgn_pat_… (once)"}`; callers send it as `Authorization: Bearer` to any staff/admin endpoint (no session cookie). The token carries no permissions of its own: every call re-checks the **owner's current** role/status/must_change_password, so a demotion, freeze or password change kills it. The audit actor is the owner |
| `DELETE` | `/api/v1/admin/tokens/{id}` | **admin**: revoke (immediate) |
| `POST` | `/api/v1/admin/users/{id}/mfa/reset` | **admin**: reset another user's MFA |

---

## 3. Administration: users

Staff (admin / manager); deletion and some operations are admin-only.

| Method | Path | Notes |
|------|------|------|
| `GET` | `/api/v1/admin/users` | Paged list. Returns `{ users, total, limit, offset }`; rows carry `mfa_required` / `totp_enabled` / `groups` / `phone` / `provisioned_via` / `has_password` / `sso_identities` / `directory_sources` / `apps` / `scim_managed` / `active_sessions` (live sessions, count only). `apps` is the user's connected platforms: one entry per granted consent (`client_id` / `client_name` / `enabled`; a disabled platform still lists, sign-in is just refused). Optional `group_id=<uuid\|ungrouped>` returns that group's members (`ungrouped` = both arrays empty); `include_descendants=true` recurses into child departments/groups |
| `GET` | `/api/v1/admin/users/email-check?email=` | Email uniqueness: `{ "exists": bool }` |
| `GET` | `/api/v1/admin/users/phone-check?phone=&exclude_id=` | Phone uniqueness: `{ "exists": bool }` (`exclude_id` excludes self when editing) |
| `POST` | `/api/v1/admin/users` | Create (may include `groups`, `phone`). **First-password rule**: `password` omitted (default) creates a passwordless account and the response carries a one-time `password_setup_link` (mailed when SMTP is configured, `setup_link_notified: true`); a supplied password is **temporary** — the account is forced to change it at first login, and `must_change_password` in the request is not honoured |
| `PUT` | `/api/v1/admin/users/{id}` | Update (including `mfa_required`, status, role, `groups`, `phone`, …). **Administrator targets refuse `password`, `email` and `username`** — the credential path is the triggered reset below, the login identity belongs to the account owner — and the **founder** account refuses role demotion |
| — | groups arrays | The `groups` arrays refuse upstream-owned group names: membership of directory/SCIM-managed groups is set by the upstream, not by writing a name (the membership endpoints already refuse it) |
| `DELETE` | `/api/v1/admin/users/{id}` | **admin** delete. The **founder** account refuses deletion (disable it instead) |
| `POST` | `/api/v1/admin/users/{id}/disable` | Freeze |
| `POST` | `/api/v1/admin/users/{id}/enable` | Unfreeze |
| `POST` | `/api/v1/admin/users/{id}/password-reset` | **admin** trigger a one-time reset link (30 min, single-use; a repeat call invalidates the previous link). Configured SMTP mails it and the response says `{ "ok": true, "notified": true }`; without SMTP the response carries the `link` for the acting administrator. Managed accounts are refused. Audited as `user.password_reset_triggered` |
| `POST` | `/api/v1/admin/users/batch-disable` | Batch freeze `{ "ids": [] }` |
| `POST` | `/api/v1/admin/users/import` | **admin** bulk import `{ users: [...], update?: bool, dry_run?: bool }`, ≤1000 rows; per-row validation, row errors do not abort the batch; `update=true` updates existing profiles (**never passwords**); a row that would demote the last active administrator is reported as that row's error, in a dry run too; imported passwords are temporary under the first-password rule (forced change at first login); `dry_run=true` validates everything and returns the same classification as a real run (plus `dry_run: true`), **writing nothing and auditing nothing** (response carries `created/updated/skipped/errors`); a real import audits `user.create` per row plus one `user.import` summary |
| `GET` | `/api/v1/admin/users/export` | **staff** user CSV (email/username/display name/role/status/groups/phone, formula-neutralised); supports the same `group_id` / `include_descendants` filters as the list |
| `POST` | `/api/v1/admin/users/{id}/sessions/revoke` | Force all of that user's sessions out. Account-wide funnel: back-channel logout fires for the subject, refresh tokens and admin API tokens die with it, and the account receives the (on-by-default) `sessions_revoked` alert. Audited `user.sessions_revoked` |
| `GET` | `/api/v1/admin/users/{id}/sessions` | **staff**: the user's live sessions, newest activity first (`id`, `ip`, `user_agent`, `browser` / `os` parsed like the audit rows, `created_at`, `last_seen_at`, `expires_at`), capped at 100. Backs the Directory row's Sessions panel |
| `DELETE` | `/api/v1/admin/users/{id}/sessions/{sid}` | **staff** (manager boundary applies): sign out one of the user's sessions — one device. Self-service semantics, deliberately: no back-channel logout (kicking a single device is not an account-wide sign-out), the session's access token is short-lived and introspection-aware. Audited `user.session_revoked`; the account receives the (on-by-default) `session_revoked` alert. 404 when the session is not the user's live one |
| `GET` | `/api/v1/admin/users/{id}/apps` | **staff**: the platforms this user can sign into - one row per granted consent (`client_id`, `client_name`, `enabled`, `scopes`, `granted_at`), newest first. A disabled platform still lists (`enabled: false`): the grant exists, sign-in is refused. 404 for an unknown user |
| `DELETE` | `/api/v1/admin/users/{id}/apps/{client_id}` | **admin**: withdraw that platform's grant for the user and revoke its outstanding refresh tokens for them (the same two effects as the user's own revoke in the account menu), audited `oauth.consent_revoke`; returns the refreshed list. 404 for an unknown user or consent |
| `GET` | `/api/v1/admin/users/{id}/identities` | **staff**: the third-party identities linked to this account (`provider_code`, `provider_name`, `email`, `linked_at`), oldest link first. 404 for an unknown user |
| `DELETE` | `/api/v1/admin/users/{id}/identities/{provider_code}` | **admin** force-unlink a third-party identity. The same lockout guard as the self-service unlink: the account must keep a usable password or another identity afterwards (`400` otherwise). Audited `auth.identity.unlink` (`detail.via = "admin"`); the owner receives the mandatory identity-unlink alert, so the login-surface change cannot happen silently. 404 for an unknown user or a code that is not linked |
| `GET` | `/api/v1/admin/consents` | **staff**: every account→application grant across the tenant, newest grant first (`user_id`, `user_email`, `client_id`, `client_name`, `scopes`, `granted_at`). Paged; optional `q=` matches user email / client id / client name, `client_id=` narrows to one application. Backs the dashboard **Consents** page (Identity); per-user revoke stays on the user row above |
| `GET` | `/api/v1/admin/devices` | **staff**: live device-authorization ceremonies, newest first (`client_id`, `client_name`, `user_email`, `status` `pending/approved/denied`, `scope`, `created_at`, `expires_at`). Paged; optional `status=` filter, optional `q=` matches app id / client name / user email. Backs the dashboard **Devices** page (Identity) |
| `POST` | `/api/v1/admin/devices/{id}` | **staff**: revoke a device grant — the ceremony row is removed and the refresh tokens minted through it (user + client pair) are revoked; audited `oauth.device_revoke` (the account can opt in to a `device_revoke` alert, off by default). 404 when the row is gone (consumed or swept) |

In the API, `groups` remains an **array of group names** (writes resolve them to
internal ids through `signet_group_ids()`; an unknown name creates a `local`
group, and reads resolve back through `signet_group_names()`). The array is
published as the `groups` claim in `id_token` and `/oauth/userinfo` (direct
membership only, no ancestor inheritance) as starting data for business role
mapping (not a replacement for business ACLs). `phone` is an optional plaintext
contact number (`TEXT`; empty means unset). Creating/updating checks the email
explicitly and returns `400 "email already exists"`; the phone behaves the same
(a non-empty unique value; duplicates return `400 "phone already exists"`, backed
by the partial unique index `users_phone_key`).

Extra list fields: `provisioned_via` (e.g. `sso_jit` for third-party JIT
provisioning, otherwise `null`), `has_password`, `sso_identities`
(`[{ provider_code, display_name, provider_type }]` — the bound third parties).

### Groups and departments (staff; deletion admin-only)

Groups and departments are one tree (`kind = group | department`). `source`
decides editability: `local` may rename/change members/delete; `scim` and
`directory` nodes may be moved, but their name, membership and existence belong
to the source. See [groups.md](./groups.md).

| Method | Path | Notes |
|------|------|------|
| `GET` | `/api/v1/admin/groups` | Flat node list: `id, display_name, parent_id, kind, source, member_count, created_at, updated_at` |
| `POST` | `/api/v1/admin/groups` | `{name, kind?, parent_id?}`; a duplicate name returns 409 |
| `PUT` | `/api/v1/admin/groups/{id}` | `{name?, kind?, parent_id?, clear_parent?}`; cycles are refused on move; omitting `parent_id` keeps it, `clear_parent=true` moves to the root; renaming a non-`local` node returns 409 |
| `DELETE` | `/api/v1/admin/groups/{id}` | **admin** and `local` only; children move up, members are released, the row becomes a tombstone |
| `GET` | `/api/v1/admin/groups/{id}/members?q=&limit=&offset=` | Paged direct members (searches email/display_name) |
| `POST` | `/api/v1/admin/groups/{id}/members` | `{user_ids:[uuid]}` to add; non-`local` returns 409 |
| `DELETE` | `/api/v1/admin/groups/{id}/members/{user_id}` | Remove; non-`local` returns 409 |

Audit: `group.create/update/delete/member_add/member_remove`.

**`GET /admin/users` paging contract**:

- `?q=` is a server-side search over email, username, display_name, status, role,
  `provisioned_via` and SSO identities (provider display name/code/type). `_` and
  `%` match literally (escaped), not as wildcards.
- `?sort=` allowlist: `created_at` (default) / `email` / `display_name` / `role` /
  `status`; `?dir=` accepts only `asc` (anything else means `desc`).
- `?limit=` is clamped to `[1, 200]` (default 20); `?offset=` ≥ 0.
- Sorting uses `id ASC` as a secondary key: rows sharing a `created_at` (e.g. a
  bulk directory import) neither duplicate nor disappear across pages.
- `total` counts matching rows (not the page); paging uses `offset`, and an
  out-of-range offset returns an empty `users` array, not an error.

**`POST /admin/users/batch-disable` semantics**: permissions are checked per row
(a manager cannot freeze an admin, and the target list excludes the caller); the
`disabled` count includes **every target id that exists** — freezing an already
frozen account counts too (idempotent, so a repeated selection is never
under-reported); only non-existent ids are excluded. Each target produces its own
audit event; after all succeed, all their sessions are revoked at once.

> `phone` is currently **contact information** only, with no SMS verification.
> SMS OTP binding is not implemented; see the [documentation index](./README.md#not-implemented-yet).

---

## 4. Administration: clients

| Method | Path | Notes |
|------|------|------|
| `GET` | `/api/v1/admin/clients` | List |
| `POST` | `/api/v1/admin/clients` | Register (the secret is returned once) |
| `PUT` | `/api/v1/admin/clients/{id}` | Update redirect / scopes / **IP allowlist** (PKCE always enforces S256; no switch). `extra_claims` is **admin**-only to add or change (a manager may save the stored value unchanged), and names Signet sets itself are refused |
| `DELETE` | `/api/v1/admin/clients/{id}` | **admin** delete |
| `POST` | `/api/v1/admin/clients/{id}/disable\|enable` | Enable / disable |
| `POST` | `/api/v1/admin/clients/{id}/rotate-secret` | Rotate the secret |

### IP allowlist fields

| Field | Default (new client) | Notes |
|------|--------------|------|
| `ip_allowlist_enabled` | `true` | When on, only `allowed_cidrs` may reach that client's authorize/token |
| `allowed_cidrs` | `[]` | IPs or CIDRs; at least one when enabled |

Existing clients migrate with the restriction **off**. See
[client-integration.md](./client-integration.md).

---

## 5. Administration: overview and audit

| Method | Path | Notes |
|------|------|------|
| `GET` | `/api/v1/admin/stats` | Overview stats (24h hourly + 7d/30d daily login trends; optional per-app filter plus app/browser/OS distributions) |
| `GET` | `/api/v1/admin/audit-logs` | Audit list (with `ip` / `browser` / `os` / `client_id`; filter by action / client_id / browser / os / q / sort) |
| `GET` | `/api/v1/admin/audit-logs/export` | Audit CSV export (`text/csv`, respecting staff permissions, with a `client_id` column) |
| `GET` | `/api/v1/admin/audit-logs/facets` | Filter-dropdown sources (distinct browser/OS over 90 days + all apps) |

### `GET /api/v1/admin/stats` (excerpt)

- User / client counts
- `logins_24h` / `logins_7d` / `logins_30d` (current window totals)
- `unique_users_24h` / `unique_users_7d` / `unique_users_30d`
- `login_trend[]`: daily points for 30 days with `day`, `logins_1d`, and rolling
  `logins_7d` / `logins_30d`
- `login_trend_24h[]`: hourly points for 24 hours (UTC on the hour, empty buckets
  zero-filled) with `hour`, `logins`
- `by_client[]`: 30-day aggregation per app (top 10 by 30d descending), with
  `client_id` (`(direct)` = no app attribution), `logins_24h/7d/30d`,
  `unique_users_30d`
- `browsers[]` / `oses[]`: browser / OS distribution of 30-day sign-ins with
  `name` / `count`
- `scope`: echoes the current filter (`client_id: null` = global)

Query: optional `client_id`. Passing an app id filters the sign-in fields above
(totals / unique users / trend / recent sign-ins / distributions) to that app;
`(direct)` counts only unattributed sign-ins. User and client counts are always
global.

### `GET /api/v1/admin/audit-logs`

Query: `q`, `action`, `client_id`, `browser`, `os`, `page`, `page_size`, `sort`
(including `ip`), `dir`.
Rows carry `ip`, `user_agent`, `browser`, `os`, `client_id` (set for
login/MFA-style events; `browser`/`os` are parsed from `User-Agent`; `client_id`
is the OAuth app that started the sign-in; it is empty for rows written before
app attribution existed).
Managers see an allowlist of actions only; `user.delete` / `client.delete` /
`mfa.reset` / `settings.mfa_update` and similar are admin-only.

### `GET /api/v1/admin/audit-logs/facets`

Returns `browsers[]`, `oses[]` (distinct values over 90 days, ascending) and
`clients[]` (all apps with `client_id` / `enabled`) for the audit page and the
Overview filter dropdowns.

### App attribution in login audits

The sign-in endpoints (`POST /auth/login`, `POST /mfa/verify`,
`POST /mfa/enroll/confirm`, `POST /passkeys/finish`) accept an optional
`return_to` (a `/oauth/authorize?...&client_id=xxx` URL). When it parses and the
client validates against `client_apps`, that `client_id` is written into the
`auth.login` / `auth.login_failed` audit event; a parse failure never affects the
sign-in itself.

---

## 6. Boundary with OIDC

| Prefix | Purpose |
|------|------|
| `/api/v1/*` | Signet dashboard, sessions, administration |
| `/oauth/*` | Standard OIDC (business-client integration) |
| `/health` | Liveness |
| `/metrics` | Prometheus metrics (separate listener; default `127.0.0.1:9464`, `SIGNET_METRICS_BIND` moves or disables it) |

### Audit retention

An hourly sweep deletes rows whose `created_at` predates the retention window
(`SIGNET_AUDIT_RETENTION_DAYS`, default 180; also editable under Settings →
Runtime policies, **never below 1 day**). Dashboard queries and exports are
unaffected.

### Additional OIDC endpoints

- `GET/POST /oauth/consent`: the consent page submission (`allow` is
  `true`/`false`). Explicitly requested scopes are granted as a whole when
  `allow` is true; unrequested scopes inside the client allowlist are optional
  and submitted as `optional_scopes` (space-separated) in the body. An allow
  writes `oauth_consents` and redirects back to authorize (the redirect carries
  only the originally requested scopes).
- `GET/POST /oauth/end_session`: unified logout. GET must carry
  `id_token_hint` (signature verified, `sub` matching the session); POST needs no
  hint (a Lax cookie is not sent on a cross-site form). A
  `post_logout_redirect_uri` redirects only when registered in that client's
  allowlist, and when both `client_id` and the hint's `aud` are present they must
  agree.
- `POST /oauth/revoke`: RFC 7009 revocation. Form fields `token` and optional
  `token_type_hint`; the client authenticates with Basic or
  `client_id`+`client_secret`. Only refresh tokens are revoked (access tokens are
  stateless JWTs, so they cannot be revoked server-side). Returns 200 whether or
  not the token existed.
- `POST /oauth/register`: RFC 7591 dynamic client registration. Needs
  `Authorization: Bearer <token>` or the form field `initial_access_token`
  (single-use, issued by an administrator). Returns `client_id`/`client_secret`.
- `POST /oauth/introspect`: RFC 7662 token introspection. The client
  authenticates with Basic or `client_id`+`client_secret`; body `{ token }`.
  Returns `{ active: bool, ... }`: `active=false` covers an invalid signature,
  expiry, **a disabled/deleted user**, a disabled client, a password changed
  after the token was issued, or the Signet session the token was minted
  under having been revoked (`sid` — a per-device kick or sign-out) — semantics
  local JWT verification cannot provide. An unknown token is not an error
  (§2.2). `active` is additionally `false` when the issuing client is disabled,
  or when the owning user's password changed after the token was issued (so an
  RP verifying locally sees what an introspecting RP sees — userinfo answers
  401 under the same conditions).
- `POST /oauth/token` with `grant_type=client_credentials`: machine-to-machine
  (M2M) tokens. The client must have been granted `client_credentials` at
  registration; there is no refresh token and no user claim, `sub` is the
  `client_id`, and scopes narrow to the client's registered list (the body
  `scope` may only be a subset). See `docs/integrations.md` §4 for a worked
  example.
- `POST /oauth/device/code` + the
  `urn:ietf:params:oauth:grant-type:device_code` grant (RFC 8628): the device
  mints a `device_code` + human-friendly `user_code` (`XXXX-XXXX`,
  unambiguous alphabet); the human approves at `/device` (sign-in required,
  explicit Approve/Deny); the device polls the token endpoint, which answers
  `authorization_pending` / `slow_down` (interval grows 5s per early poll,
  capped 60s) / `expired_token` (15 min) / `access_denied` and then the token
  set. Codes live in `device_codes`, swept by the retention task. The client
  must carry the device grant: an administrator adds
  `urn:ietf:params:oauth:grant-type:device_code` to the client's grant types
  on the Applications page (or via `POST/PUT /api/v1/admin/clients`).
| `GET /api/v1/verify` | **session cookie only** — forward-auth for nginx `auth_request`, Traefik `ForwardAuth`, Caddy. Valid session: 200 + `X-Forwarded-User` / `X-Forwarded-Email` / `X-Forwarded-Groups` / `X-Forwarded-Name`. No session: 401, or with `?rd=` a 302 into the sign-in page carrying a **signed** bounce target (`forward_rd`/`forward_exp`/`forward_sig`, HMAC, host must live under the cookie domain, 10-minute expiry; the SPA re-validates it via `GET /api/v1/verify/rd` after login). The cookie domain is configured under Settings → Server identity (`SIGNET_SESSION_COOKIE_DOMAIN` as the default). Deliberately unaudited (per-request traffic) |

**Additional authorization-code parameters**

| Parameter | Notes |
|------|------|
| `max_age` (seconds) | Step-up: a session older than this is destroyed and a fresh sign-in is required; with `prompt=none` it returns `error=login_required`, so silent renewal gives up; `max_age=0` always requires a fresh sign-in |
| `code_challenge` / `code_challenge_method` | Always `S256`, enforced, no switch |

Additional `id_token` claims: `auth_time` (the actual authentication time,
carried from the authorization code) and `email_verified`. The `access_token`
also carries `email_verified` and the client's custom claims.

**Per-client extra claims** (`client_apps.extra_claims`, edited under Dashboard →
Clients): a JSON object whose values may be literals (string/number/boolean) or
the placeholders `$sub` / `$email` / `$username` / `$display_name` / `$phone`;
merged into that client's `id_token`, `access_token` and `/oauth/userinfo`
response. An unresolvable placeholder **aborts issuance** (no token is emitted
with a missing claim); M2M (user-less) tokens keep literals only.

**Back-channel logout** (`client_apps.backchannel_logout_uri`): when a user's
session is terminated (logout / `end_session` / admin force sign-out / password
or email change), Signet POSTs the form field `logout_token=<signed JWT>` to every
registered client holding that user's authorization (with an `events` member and
`sub`, `exp` 120 seconds). Delivery goes through the durable outbox with backoff
retries: each retry signs a fresh token with a new `jti`, and the row is only
dropped after five failed attempts (with `last_error` recorded). RPs may still
pair it with introspection or a short access-token TTL.

> **Scope trimming**: `id_token` and `/oauth/userinfo` both emit claims by granted
> scope — `email` needs the `email` scope, `name` needs `profile`,
> `phone_number` needs `phone`, `groups` needs `groups`; `sub` is always present.

## 7. Password reset

| Method/path | Notes |
|-----------|------|
| `POST /api/v1/password-reset/request` | body `{ email }`; mints a 30-minute reset token and sends it over SMTP. **Returns 503 when SMTP is not configured** (Settings → Email relay or `SIGNET_SMTP_HOST`; development can set `SIGNET_DEV_LOG_LINKS` to log the link). An unknown email still returns `{ ok: true }` to prevent enumeration; a delivery failure returns 502. Accounts a directory or SCIM manages are skipped the same way: their login address is the upstream's, so no link is minted |
| `POST /api/v1/password-reset/confirm` | body `{ token, new_password }`; validates the token, applies the password policy, revokes every session |

### Self-service email change (requires a verified current email)

| Method/path | Notes |
|-----------|------|
| `POST` | `/api/v1/me/email/change-request` | session + step-up; body `{ new_email, current_password? , totp_code? }` — the account confirms its current credential (password, or TOTP for passwordless accounts; accounts with neither proceed on the session). Validates the format, that it differs from the current one, the domain allowlist and that it is unused; mints a 30-minute single-use token delivered to the **new address**; the OLD address is notified when the change lands. When the current email has `email_verified=false` it returns 403 |
| `GET /api/v1/me/email/confirm?token=` | No sign-in needed (the link is the credential); single-use. Success → `302 /settings?email_changed=1`, expired → `302 /settings?email_error=expired`, taken → `302 /settings?email_error=taken`. On success it sets `email_verified=TRUE`, revokes every session and refresh token, and triggers back-channel logout |

### Public sign-up (off by default)

Disabled until an administrator turns on **Settings → Public sign-up**. Enabling
is refused with 409 unless an SMTP relay and a CAPTCHA provider are both
configured; the request path re-checks both and answers 503 if either was
removed later. A sign-up request creates **no user**: it stores a pending row
with the Argon2 password hash and emails a 30-minute, single-use verification
link. Confirmation creates a plain `member` with no groups, marks the address
verified and does **not** start a session.

| Method/path | Auth | Notes |
|-----------|------|------|
| `GET /api/v1/signup/status` | public | `{ "enabled": false }` unless the switch and both prerequisites are ready; otherwise also `captcha_enabled`, `min_password_length`, `allowed_email_domains` (empty = unrestricted) |
| `POST /api/v1/signup` | public | body `{ email, password, display_name?, captcha_token? }`. Always answers `{ "status": "ok" }` for an admissible address, whether it is new, already registered or has a pending request, so it is not an enumeration oracle. 400 for a failed CAPTCHA / password policy / excluded domain; 429 when the per-address or per-IP budget is spent; 404 when the switch is off; 503 when a prerequisite disappeared |
| `POST /api/v1/signup/confirm` | public | body `{ token }` (the dashboard's `/signup/confirm` page posts it after an explicit click, so mail scanners cannot spend the link). 200 + `{ "status": "ok" }`; 410 when invalid/expired/used; 409 when the address was registered meanwhile |
| `GET/PATCH /api/v1/admin/settings/signup` | admin | `{ enabled, smtp_configured, captcha_configured, ready, problems, warnings }`; PATCH body `{ enabled }`. Enabling re-runs the preflight against the live configuration and answers 409 with **every** blocking problem when `ready` is false. The relay check covers host, port and a parseable From mailbox; the CAPTCHA check covers provider, site key and secret. `warnings` (e.g. an empty domain allowlist, localhost/http links) are advisory and do not block. Audited as `settings.signup_update` |

The verification email links to `/signup/confirm#token=…`: the token is in the
URL fragment, so no server access log or proxy sees it, and the page POSTs it
only after the recipient clicks **Activate account**. Delivery and abuse
controls: one verification mail per address per minute
(further requests are acknowledged without rotating the token), 3 requests per
address per hour, 5 per IP per hour and 20 per IP per day. An address that
already has an account receives a notice email instead of a verification link.
The domain allowlist (§14) is applied at request and confirmation time. Audit
actions: `auth.signup_requested`, `auth.signup_confirmed`,
`auth.signup_blocked` (rate limit), plus `user.provision_blocked` for a domain
refusal.

## 8. Passkeys (WebAuthn)

| Method/path | Auth | Notes |
|-----------|------|------|
| `GET /api/v1/me/passkeys` | session | List the current user's passkeys |
| `POST /api/v1/me/passkeys/start` | session + step-up | Begin registration: body `{ current_password? , totp_code? }` — accounts with a local password confirm it, passwordless TOTP accounts verify a code. Notifications go to the account's address on enroll/remove, and an admin MFA reset removes passkeys too |
| `POST /api/v1/me/passkeys/finish` | session | Finish registration: body `{ token, name, credential }` |
| `DELETE /api/v1/me/passkeys/{id}` | session | Delete a passkey |
| `POST /api/v1/passkeys/start` | public | Begin sign-in: body `{ email }` |
| `POST /api/v1/passkeys/finish` | public | Finish sign-in: body `{ token, credential }`; creates the session on success |

Challenge state lives in server memory (single instance, 5 minutes). The passkey
public key is stored as the `webauthn-rs` `Passkey` JSON, and the signature
counter is updated after a successful sign-in.

## 9. Webhooks

| Method/path | Auth | Notes |
|-----------|------|------|
| `GET /api/v1/admin/webhooks` | admin | List webhooks (with `kind`, `secret_set`, `events`, `health_alerts`) |
| `POST /api/v1/admin/webhooks` | admin | body `{ url, secret?, kind?, events?, health_alerts? }`; `kind` is `generic` (default) or `feishu`; `events` is the subscribed audit-action list (empty/absent = all); `health_alerts: true` also delivers operational alerts (Alertmanager-shaped payloads, deploy.md §4.8) |
| `PATCH /api/v1/admin/webhooks/{id}` | admin | body `{ url?, kind?, secret?, clear_secret?, enabled?, events?, health_alerts? }`: every field is optional and omitted fields keep their stored value; `clear_secret: true` removes the signing secret; empty/absent `events` = all |
| `DELETE /api/v1/admin/webhooks/{id}` | admin | Delete |
| `GET /api/v1/admin/webhooks/{id}/deliveries` | admin | The latest 50 delivery results |

After each audit event is stored, it is POSTed asynchronously to every enabled
webhook. Health-alert pushes (deploy.md §4.8) ride the same delivery path but
carry no audit event — their delivery history rows have a null `event_id`, and
the `x-signet-event` / signature `id` name the delivery attempt instead.
`kind` selects the delivery shape:

- **`generic`**: the raw audit JSON as-is, with `x-signet-event` (the event id)
  and `x-signet-signature` (`sha256=<HMAC>`, signed with `secret`).
- **`feishu`**: rendered as a Feishu interactive card (`msg_type: interactive`);
  `secret` drives Feishu's signature verification — HMAC-SHA256 over an empty
  message keyed by `timestamp+"\n"+secret`, standard Base64, with `sign` and
  `timestamp` in the body (not headers).

Delivery outcomes (status code / success / error) are stored in
`webhook_deliveries`.

## 10. SCIM v2

`/scim/v2/*` requires `Authorization: Bearer <token>` (disabled when no token is
configured). The token is generated/rotated/revoked in the dashboard; the
plaintext is shown once and only the hash is stored; `SIGNET_SCIM_BEARER_TOKEN`
only seeds the first start.

| Method/path | Notes |
|-----------|------|
| `GET/POST /scim/v2/Users` | List / create (`userName`→username+email, `active`→status, `externalId`). `filter` supported (eq/ne/co/sw/ew/pr, and/or/not) |
| `GET/PUT/PATCH/DELETE /scim/v2/Users/{id}` | Look up by id / externalId / email. PUT and PATCH both write `userName` / `emails` (primary wins); uniqueness conflicts answer **409** |
| `GET/POST /scim/v2/Groups` | List / create; `filter` on `displayName` / `externalId` |
| `GET/PATCH/DELETE /scim/v2/Groups/{id}` | Read / add-remove members / delete. Membership rides `directory_groups` (the claim unions it with the local column); the sync preserves SCIM-owned ids when it rewrites the column |
| `GET /scim/v2/ServiceProviderConfig` | Capability declaration (`filter.supported: true`) |

Group metadata lives in `scim_groups`; membership rides `users.directory_groups`
so an IdP pushing groups and an administrator editing the tree own different
columns, and the OIDC `groups` claim unions both.

## 11. Integration status

| Method/path | Auth | Notes |
|-----------|------|------|
| `GET /api/v1/admin/integrations` | admin | Read-only `scim` (enabled, endpoint, token configured) and `webauthn` (`rp_id`/`rp_origin`) |
| `POST /api/v1/admin/scim/token` | admin | Generate/rotate the SCIM bearer token, returning `{"token":"<plaintext, once>"}` |
| `DELETE /api/v1/admin/scim/token` | admin | Revoke the SCIM bearer token (disables the SCIM surface) |

## 12. Third-party sign-in (identity federation)

After an administrator configures an upstream identity source, users can sign in
with a third-party account. Configuration lives in `upstream_providers`
(`client_secret` AES-256-GCM encrypted) and bindings in `user_identities` (unique
on `(provider_code, subject)`).

Supported types: `github` / `google` / `feishu` / `wechat` / `dingtalk` / `wecom` /
`oidc` (generic OIDC discovery, needs `issuer_url`). WeCom additionally requires
`agent_id` — its scan login is agent-scoped. The org platforms sign in through
their own scan-code pages and resolve their directory identity directly (see the
binding order below), so a synced org member needs no email round-trip.

### Sign-in flow (browser redirects)

| Path | Notes |
|------|------|
| `GET /api/v1/auth/sso/{provider}/start?return_to=` | Mints a CSRF state (plaintext in an HttpOnly cookie, SHA-256 in the database, single-use, 10 minutes) and 302s to the upstream authorization page. Optional `return_to`: the initiating `/oauth/authorize?...` URL (same-origin OIDC paths only, preventing open redirects), so the flow resumes after sign-in |
| `GET /api/v1/auth/sso/{provider}/callback` | Verifies state → exchanges the token → fetches the normalised profile → decides the binding → issues a session or stashes a pending identity (audited as `auth.login.thirdparty`). When the account still has local gates (forced password change / TOTP / forced MFA enrollment), it redirects to `/login?sso_step=mfa\|enroll\|password_change`, the same continuation as password sign-in |
| `GET /api/v1/auth/sso/providers` | Public: the enabled providers (for the sign-in page buttons) |

### Binding policy (anti-takeover + OA JIT)

The callback decides in this order (first success wins):

1. **Already bound**: `(provider_code, subject)` exists in `user_identities` →
   issue the session immediately.
2. **Directory link**: the upstream id matches a directory-sync entry of the
   same platform — DingTalk/WeCom by `userid`, Feishu by its contact `user_id`
   — whose link already points at an account → bind through it and sign in
   immediately, no email involved (audited with `via=directory_link`).
3. **Existing session**: the browser already holds a valid `signet_session` →
   bind that upstream identity to the current user and sign in.
4. **Email auto-bind**: the upstream email is **verified** and `lower(email)`
   exactly matches a local `status=active` user → write `user_identities` and
   sign in.
5. **JIT provisioning** (on by default, can be turned off): the upstream email is
   **verified** and no local account uses it → create a `role=member`,
   passwordless local user, write the binding and sign in. Suits a company
   Feishu / Google / OIDC OA where "first click signs you in, with no
   administrator pre-provisioning".
6. **Otherwise → pending bind**: store the identity in
   `identity_link_challenges` plus the `signet_sso_pending` cookie (**15
   minutes**) and redirect to `/login?sso_error=no_matching_account`. Within the
   window the user signs in to an existing account with a password / MFA /
   passkey to finish the binding.

Notes:

- JIT **does not** provision without a verified email (WeChat Open Platform
  usually has none → an administrator must create the account or the user binds
  it explicitly).
- Feishu requires the app to enable email permissions and the profile to return
  `email` / `enterprise_email`, otherwise step 5 applies. For
  `GET /open-apis/authen/v1/user_info`: `email` needs **Get user email**
  (`contact:user.email:readonly`); `enterprise_email` additionally needs **Get
  user employment info** (`contact:user.employee:readonly`) and a tenant with
  Feishu mail enabled. Permissions take effect after being granted and published
  in the open platform (the authorization URL carries no `scope=`).
- Toggle JIT under Dashboard → **Settings → JIT provision on SSO**
  (`app_settings.sso.jit_provision`), or `GET/PATCH /api/v1/admin/settings/sso`.
  `SIGNET_SSO_JIT_PROVISION` only backs the setting while the row is absent
  (default `true`); once a value is saved, the DB/Settings win.
- **Per-provider overrides**: each provider may set `jit_mode`
  (`inherit` follows the global switch / `on` provisions even when globally off /
  `off` refuses even when globally on) and `email_trust` (`inherit` uses the
  adapter's verification flag / `any` treats any email as verified / `verified`
  requires an explicit upstream verification flag). Platform differences at a
  glance:

  ⚠️ **`any` assumes the tenant controls contact emails**: it trusts "the provider
  asserted this email". If the upstream lets users edit their own contact email
  (personal Feishu, self-hosted OIDC, …), an attacker can bind or JIT-provision
  `victim@corp.com` before the victim registers (pre-registration takeover).
  Saving `email_trust=any` logs a warning server-side; enable it only for tenants
  where administrators control contact emails.

  | provider_type | Email verification flag | Suggested setting | Notes |
  |---------------|--------------|----------|------|
  | `github` | Reported faithfully (primary + verified) | `inherit` | Auto-bind/provision only on a verified email |
  | `google` | Reported faithfully (`email_verified`) | `inherit` | Same |
  | `oidc` | Depends on the upstream, standard field | `inherit`; use `verified` when the upstream cannot be trusted | Same |
  | `feishu` | **No verification flag** (the adapter reports "unverified") | Company tenant: `email_trust=any` + `jit_mode=on`; otherwise keep `inherit` | Existing Feishu providers may be set to `any`; new ones default to `inherit` (bind only; auto-provisioning requires choosing `any`) |
  | `wechat` | **No email API** | Not applicable (`email_trust` has no effect) | Still exempt from the email requirement; can only bind an existing account |
  | `dingtalk` | **No verification flag** (the adapter reports "unverified") | Company tenant: `email_trust=any` + `jit_mode=on`; otherwise keep `inherit` | Scan sign-in resolves the directory link first, so synced members never reach the email paths |
  | `wecom` | **No email API** | Not applicable (`email_trust` has no effect) | Same exemption as WeChat; the directory link or a pending bind decides |

  A pending identity stashed when SSO could not auto-bind/provision is bound
  **only when the user explicitly confirms it in the dashboard after signing
  in** (`GET/POST/DELETE /api/v1/auth/sso/pending`, a banner at the top after
  sign-in). It is not bound automatically on the next sign-in from the same
  browser, so someone else's stashed identity on a shared machine cannot land on
  your account. Confirmation re-checks the provider's current email-domain
  allowlist.

  Typical combinations: company Feishu / Google Workspace tenants use
  `jit_mode=on` (trusted tenant, auto-provision); an open-registration GitHub
  uses `jit_mode=off` (bind only).

- Third-party sign-in proves the upstream identity only: local policy (forced
  password change, TOTP, global/per-user MFA enforcement) still applies before a
  session is issued, sharing the same MFA challenge as password sign-in (the
  challenge row records `via=sso`).

A failure redirects back to the sign-in page with `?sso_error=`:
`unknown_provider` / `provider_disabled` / `state_mismatch` / `upstream_error` /
`access_denied` (the user refused/cancelled on the third-party page) /
`missing_code` / `no_matching_account` / `email_required` (no email from the
upstream, except WeChat; an already-bound `(provider, subject)` can still sign
in).

### Admin API

| Method/path | Notes |
|-----------|------|
| `GET /api/v1/admin/sso/providers` | List (with `bindings`, `jit_mode`, `email_trust`, each record's `callback_url`; `client_secret` is never returned) |
| `POST /api/v1/admin/sso/providers` | Create (`code` `[a-zA-Z0-9_-]`; `oidc` requires `issuer_url`; optional `jit_mode` / `email_trust`, default `inherit`) |
| `PUT /api/v1/admin/sso/providers/{code}` | Update; an empty `client_secret` keeps the current one, a value rotates it; `jit_mode` / `email_trust` as on create |
| `DELETE /api/v1/admin/sso/providers/{code}` | Delete (cascades bindings) |
| `POST /api/v1/admin/sso/providers/{code}/enabled` | Enable/disable `{"enabled": bool}` |
| `POST /api/v1/admin/sso/providers/{code}/test` | **admin**: the Providers table's **Test** button — runs the row's credential leg through the same adapter a sign-in uses (the org/app token fetch per platform, GitHub's token-endpoint probe, Google's refresh-grant probe, WeChat's probe code; a live discovery fetch for OIDC) and stores `checked_at` / `check_ok` / `check_error` on the row. Every failure answers `{"ok": false, "error": <the upstream's own message>}` with a 200, like `discovery-check` |
| `POST /api/v1/admin/sso/discovery-check` | **admin**: live OIDC discovery probe behind the Providers dialog's **Check** button. `{"issuer": url}` → the document is fetched uncached through the same pinned-client outbound policy a sign-in uses, answering `{"ok": true, issuer_reported, authorization_endpoint, token_endpoint, userinfo_endpoint, scopes_supported, warnings[]}`. Every failure — malformed URL, private target while `SIGNET_OUTBOUND_ALLOW_PRIVATE` is off, DNS, non-2xx, unparseable body, an endpoint that would be refused at exchange time (listed in `warnings`) — comes back as `{"ok": false, "error": …}` with a 200, so the dialog can show it next to the field. Read-only: nothing stored, nothing audited |
| `GET/PATCH /api/v1/admin/settings/sso` | The JIT switch `{"jit_provision": bool}` (stored in `app_settings`) |
| `GET /api/v1/auth/sso/callback-url` | The unified URL template: `{base}/api/v1/auth/sso/{provider}/callback` |

**Callback URL convention (identical for every provider)**:
`{SIGNET_PUBLIC_BASE_URL|issuer}/api/v1/auth/sso/{code}/callback`
GitHub / Google / Feishu / WeChat / OIDC all use this path; platform differences
live inside the adapter (token exchange, profile fetch) and **never change the
URL shape**. The admin list shows each provider's full copyable address.

### User-side API

| Method/path | Notes |
|-----------|------|
| `GET /api/v1/auth/sso/identities` | The current user's bound third-party accounts |
| `DELETE /api/v1/auth/sso/identities/{provider_code}` | Unbind; refused when no sign-in method would remain (no password and no other binding) |

## 13. Observability

| Endpoint | Notes |
|------|------|
| `GET /health` | Readiness: probes Postgres (`SELECT 1`), 503 on failure |
| `GET /metrics` | Prometheus text format; login/token/MFA counters plus HTTP request counts, in-flight requests and latency histograms. **Separate listener** (default `127.0.0.1:9464`, `SIGNET_METRICS_BIND`; not on the public port), which also serves `/health` |

Global rate limiting: `/api/v1` and `/oauth/*` are limited per client IP, default
`SIGNET_RATE_LIMIT_PER_MINUTE=300`, returning 429 above it. Multi-replica
deployments can enforce one shared budget with `SIGNET_RATE_LIMIT_SHARED=1`
(the window lives in Postgres; see deploy.md §4.7).

Request correlation: every response echoes `x-request-id` (passed through or a
generated UUID) and writes it into the tracing span; access logs correlate on
`request_id`.

Only `/api/v1` serves JSON; the unversioned `/api` prefix is not routed.

## 14. Sign-in allowlist (email domains)

Restricts **who may come in**: only addresses under the configured email domains
may sign in, be provisioned or be synced. Configuration is a **full-domain
list** (not prefixes); matching compares on label boundaries (`corp.example`
matches `corp.example` and `mail.corp.example`, not `evilcorp.example`),
case-insensitively, with no wildcards. An empty list means unrestricted.

### Configuration and source

| Source | Location | Precedence |
|------|------|--------|
| `app_settings.auth.allowed_email_domains` | Dashboard → Settings → **Sign-in allowlist**, or `GET/PATCH /api/v1/admin/settings/sign-in` | Above the environment |
| `SIGNET_ALLOWED_EMAIL_DOMAINS` | Environment (comma or whitespace separated) | Only as a default while the setting row is absent |

`GET` returns `{ "allowed_email_domains": [...], "origin": "setting" | "environment" | "unrestricted" }`;
`PATCH` takes `{ "allowed_email_domains": [...] }`. Passing `null` (or omitting
the field) **deletes the setting row** and falls back to the environment; an
empty array explicitly writes "unrestricted" (`origin` stays `setting`) — both
admit everyone, but only the former can be undone by "removing the environment
variable". The list is normalised (trim, lowercase, dedupe) and validated before
saving: empty entries, values containing `@` (an address used as a domain) and
wildcards are all rejected with 400.

The server refuses to save a list that would **exclude the acting operator**
(400, suggesting adding their domain back), so one configuration change cannot
lock everyone out; if the saved list excludes **other** admins, they are named in
the audit detail's `excluded_admins`, because an excluded account cannot tell
anyone why it cannot get in. The environment path has no such protection, so at
startup a list excluding every admin logs a `warn`.

### Semantics: refusal, not disablement

An address outside the list **cannot sign in, be provisioned or be synced**, but
the account itself is **not disabled**, and data and history stay — narrowing the
list declares "who may come in", not "who has left". This is the key difference
from directory-sync scope (`docs/directory-sync.md` §7.2.1), which disables
accounts that fall out of scope.

| Surface | Behaviour outside the list |
|------|--------------|
| Sign-in (password / MFA / passkey / SSO callback) | Refused at session issuance: Unauthorized; the SSO callback redirect carries `error=domain_not_allowed` |
| `POST /api/v1/login` | Credentials first: an unknown account, a wrong password and "correct password but disallowed domain" all return the **same** `invalid email or password`; an unknown account also runs a dummy Argon2 to equalise timing; `disabled` / `locked` are only revealed after the password verifies |
| Admin create / email change | 400 |
| SCIM `POST`/`PUT` `/scim/v2/Users` | 400 (the IdP sees the reason directly) |
| SSO JIT provisioning | Provisioning refused (the same path as the sign-in refusal above) |
| Directory sync | The entry is `skip`ped with `reason = email_domain_not_allowed`; it **does not count as disabled** and is not treated as disappearing upstream (see `docs/directory-sync.md` §7.2.1) |
| Password reset | Silent: still returns `200 {"ok": true}` but sends nothing (no account enumeration) |
| First-deployment `/setup` | **Unrestricted**: otherwise a brand-new deployment could not create its first administrator |

Each SSO provider may also carry its own `allowed_email_domains` (§12 admin API /
Dashboard → Providers); it only **narrows** the global list, never widens it —
an empty provider list means no extra restriction.

Audit: refused sign-ins record `auth.sign_in_blocked`; refused provisioning
records `user.provision_blocked` (`detail.via` distinguishes `password` (including
the MFA challenge) / `passkey` / `sso` / `sso_jit` / `admin` / `scim`); config
changes record `settings.sign_in_allowlist_update`.

## 15. Global search

| Method | Path | Notes |
|------|------|------|
| `GET` | `/api/v1/search` | **staff**: top-bar / ⌘K jump list. Query: `q` (required, ≥ 2 characters, 400 below) and optional `types=` (comma-separated subset). Returns `{ "searched": [...], "results": [{ "type", "id", "label", "sub" }] }`; per type at most 5 hits, ordered by the type's list order. |

`searched` is the permission-filtered set actually queried — the dashboard
renders its scope chips from it, so a type the caller cannot open is absent
rather than an error: staff get `user`, `group`, `client`, `device`, `consent`,
`audit`; admins additionally `provider`, `webhook`, `source`; a member is
refused (403). `types=` only narrows the caller's allowed set, never extends it
(unknown/forbidden types are dropped from `searched`).

Search is a shortcut, never a disclosure channel: each type matches only names,
IDs and emails (users: email / username / display_name; groups: display_name;
apps: client_id / client_name; devices: app / user email; consents: user email /
app; audit: actor_email / action / resource type / resource id / ip, still
restricted to the manager action allowlist; providers: code / display_name /
type; webhooks: url / kind; directory sources: code / name) — never secrets,
tokens or audit payloads. `_` and `%` match literally (escaped). Hits carry the
entity's natural key; signet has no detail routes, so the dashboard maps a hit
to its list page filtered by the same needle (`?q=`; a group hit selects the
group in the Directory tree via `?group=`).
