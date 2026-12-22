# Signet Dashboard

> English · [简体中文](./zh-CN/dashboard.md)

Vue 3 + Vite + Tailwind CSS v4, built output embedded in the Rust binary
(`rust-embed`).
Develop: `pnpm dev` under `dashboard/` (proxies `/api` → `:8443`).

---

## 1. Roles and navigation

The sidebar groups the staff areas: **Access** (Directory), **Identity**
(Applications / Providers / Devices / Consents), **Observability** (Audit logs,
Webhooks) and **System** (My apps, My security, Settings, Directory sync). The
sidebar's structure is the single source of every page header's trail: each page
opens with `Group › Page name` (e.g. `Identity › Applications`) as its first
row, the page name alone for standalone ones (Overview). The top bar names
nothing: it carries the sidebar toggle, the global search (staff only) and, on
the right, notifications and the account menu. The page header owns the page
name; content pages follow it with a one-line description and their actions —
never a repeated title.

| Role | Visible areas |
|------|----------|
| `admin` | everything below, including the admin-only pages: Providers, Settings, Webhooks, Directory sync |
| `manager` | Overview, Directory, Applications, Devices, Consents, Audit logs (no admin-only pages; the audit view hides deletion events) |
| `member` | My apps, My security; the account menu (profile / password / 2FA / sessions) |

**My security** (`/activity`, the route name is historical) is visible to every
role: non-staff land there by default after signing in, and it shows the
personal security summary plus that user's own sign-in and account/security
events.

### Global search (staff only)

Staff get a search box in the top bar (⌘K / Ctrl+K focuses it). It searches
names, IDs and emails across the lists the caller can open — never secrets,
tokens or audit payloads — and the scope chips render from the server's
`searched` list, so a type the caller cannot access is simply absent (a
permission, not an error): managers search users, groups, apps, devices,
consents and audit (deletion events stay hidden); admins additionally search
providers, webhooks and directory sources. A hit is a jump into the matching
list page filtered by the same needle (`?q=`); a group hit selects the group in
the Directory tree (`?group=`).

Route guards: `meta.staff` / `meta.admin`.

---

## 2. Page capabilities

### My security (all roles)

- **Personal security summary** at the top: last sign-in (time + browser/OS), active
  sessions, 2FA status + passkey count, authorized applications
- Below it, the current user's own sign-in and account/security events
  (`GET /api/v1/me/activity`, filtered by `actor_user_id`, available to every role,
  and the response includes `summary`)
- Paged, with IP / browser / OS and time; the empty state explains why
- Positioned as the personal view, as opposed to Overview's operational one
- **Security alert emails** below it: the account-side alerts are this person's
  own preferences (`GET/PATCH /api/v1/me/alerts`), common events first and the
  rest under **Advanced**. The instance master switch and the administrator
  alerts are not editable here; the section says when either silences delivery

### Sign-up (public, `/signup`)

Reachable without a session, but only when **Settings → Public sign-up** is on
and both the SMTP relay and CAPTCHA are configured. Otherwise the page says
sign-up is unavailable and links back to sign-in; the sign-in page also hides
its **Create account** link in that state.

- The form collects an optional display name, email, password + confirmation and
  the CAPTCHA challenge. Submission never reveals whether the address is new:
  the page always switches to "check your email".
- The emailed link opens `/signup/confirm#token=…` (fragment, so the token is
  never sent to the server or written to an access log), which shows an
  **Activate account** button rather than creating the account on page load
  (mail scanners prefetch links). Activation lands back on
  `/login?signup=verified`; the user still signs in with the password they chose.
- The account is a plain `member` with no groups; an expired or already-used
  link offers **Start over**, a registered address links back to sign-in.

### My apps (all roles, `/my-apps`)

GitHub "Developer settings"-style self-service: **any signed-in user** can register
an OAuth client and becomes its owner, with no administrator approval involved.

- **Register an application**: name (required, shown on the consent screen) +
  redirect URIs (required, http(s), no fragment) + optional scopes (default
  `openid profile email`); submitting returns a `client_id`, and the
  `client_secret` is shown exactly once (with ready-to-paste `.env` /
  `config.toml` snippets)
- Defaults match RFC 7591 dynamic registration: `authorization_code` +
  `refresh_token`, PKCE, no IP allowlist
- Owners can **Edit** (name / redirect URIs), **Rotate** (a new secret; the old one
  stops working immediately) and **Delete** (its consents and tokens go with it)
- Only the owner's own clients are visible or operable; administrators keep global
  control on **Clients** (Name and Owner columns)
- Backend: `/api/v1/me/clients*`; audit actions reuse `client.create /
  client.update / client.rotate_secret / client.delete` with
  `detail.via = "self_service"`

### Overview

- User / role / client totals (global stat cards)
- **Login trend**: 30 days, overlaying daily / 7-day rolling / 30-day rolling
  counts; the 24h · 7d · 30d totals stay in the top right
- **Logins by app**: per-app sign-ins over 30 days (top 10 horizontal bars;
  `(direct)` grouped together)
- **Browsers / OS**: browser and operating-system distribution over 30 days
- **Security posture**: live counters (failed sign-ins over 7 days, accounts in a
  lockout window, MFA coverage over active users, unexpired sessions) next to the
  policy switches that explain them (global MFA, password max age, CAPTCHA,
  audit-chain coverage) — the snapshot an assessor or operator can read at a
  glance; `signet audit verify` remains the chain's verifier. Each tile opens the
  rows behind its number; the panel is capped at 200 rows and shows the true
  total ("Showing 200 of 12,400"), with a link into the list page that owns
  filtering and pagination (Audit logs for failed sign-ins — the action filter is
  carried in `?action=`, so the link lands pre-filtered — and Directory for
  locked / MFA-pending accounts and sessions)
- **Setup guide**: for administrators on a deployment that has not finished setup — a
  live check panel (issuer reachability/HTTPS, SMTP completeness, first enabled
  client, and an advisory **second administrator** step: `/setup` opens exactly
  once per instance, so a second admin is the recovery path if the first is
  lost). Required steps cannot be dismissed until they pass; SMTP and the
  second administrator are advisory and do not block. Once dismissed it reopens
  from the header (`Setup guide · n/5`)
- **Directory sync decisions**: when upstream entries wait for a decision
  (a claimed email or username), a small event feed at the foot of the page —
  newest first, three visible, each row naming the person, the conflict and
  its source, older ones counted in a "+ n more" line. Every row leads to
  **Directory sync**, which stays the one place decisions are made; with
  nothing waiting the block is absent
- Sign-in detail lives in **Audit logs** (Overview does not inline a recent list, to avoid duplicating Audit logs /
  Activity)

### Directory (staff)

Users and the organisation tree on one page (frontend route `/directory`, API
`/api/v1/admin/users` and `/api/v1/admin/groups`). The directory-sync sources have
their own page at `/directory-sync`. Each user row carries three live counts:

- **Apps** — click for the platforms that user can sign into (one entry per
  granted consent, the platform's enabled state, scopes, grant date), with
  per-platform **Revoke** for administrators - revoking withdraws the grant and
  the platform's refresh tokens for that user, so it can no longer act for them
- **Sessions** — the account's live sign-ins; click for the session panel:
  one row per signed-in device with the platform (parsed like the audit rows),
  sign-in and last-seen times and the client IP, a per-device **Sign out**
  (self-service semantics: that device signs in again, no RP back-channel
  logout — kicking one device is not an account-wide sign-out) and, at the
  bottom, **Revoke all sessions** for administrators (the account-wide funnel:
  RPs are logged out and the tokens die with it)
- **SSO** — the linked third-party identities; click the chips to open the
  identities panel, where administrators can **Unlink** a provider (the same
  last-login-method guard as the self-service unlink, and the owner always
  receives the unlink alert)

### Identity (staff; Providers admin-only)

The sign-in participants, one page each:

- **Applications** (`/clients`) — the OAuth clients register (formerly labelled
  Clients): create / edit / enable · disable / rotate secret / delete / test
  drive, with the manager boundary and IP allowlists described below
- **Providers** (`/providers`, admin) — upstream identity providers people sign
  in with: add, edit, delete and enable/disable GitHub / Google / Feishu /
  WeChat Open Platform / DingTalk / WeCom / generic OIDC, one table row each —
  provider (icon, name, code, a `Disabled` chip when off), **Check** (the real
  state, see below), type (with the OIDC issuer under it), linked-account
  count, and a **Test** button beside the row menu. Enabled rows sort first.
  The callback URL is a setup-time artifact: the page shows the shared **URL
  pattern** once, and each provider's exact URL lives in its edit dialog.
  **Test** runs the credential leg of a real sign-in through the same adapter
  the live flow uses — the org/app token fetch for DingTalk / WeCom / Feishu,
  a token-endpoint probe for GitHub, a refresh-grant probe for
  Google, a probe code for WeChat, a live discovery fetch for OIDC — and
  stores the answer on the row, so Check shows the last verdict with its age
  (green `Verified`, red `Failed`, grey `Not checked`). A failed check expands
  under its row — the error names the exact call it made (endpoint, credential
  leg) and carries the upstream's own message verbatim; credentials and query
  strings are never echoed. The dialog follows the operator's work: type & name (name and code are
  suggested from the type until edited), credentials with one line of per-type
  console guidance, the **exact callback URL** to paste into the provider's
  console, and — for generic OIDC — a **Check** button that fetches the
  discovery document live (uncached) so a typo'd issuer fails here rather than
  at first sign-in. The page covers sign-in only; bringing people in from a
  directory is configured under **Directory sync**
- **Devices** (`/devices`) — device-authorization ceremonies across the tenant,
  with **Revoke** for pending or approved grants (an approved grant's refresh
  tokens die with it); the human's approval page stays `/device`
- **Consents** (`/consents`) — every account→application authorization across
  the tenant with its scopes, searchable, with **Withdraw** per grant

### Applications

The page the Clients section described; the route stays `/clients`.

- Create / Edit / Enable · Disable / Rotate secret. Delete is administrator-only
- **Manager boundary**: rotating a secret, enabling/disabling, and changing
  redirect targets, grants or the back-channel logout URI are administrator
  actions — managers see those fields read-only and the row menu without
  them. Name, scopes and the IP allowlist stay manager-editable
- **Disabled** rows are visually marked
- **Test drive**: an enabled client gets a one-click round trip over the built-in
  `{issuer}/oauth/test-callback/{client_id}` redirect URI — real authorize → sign-in
  → consent → callback. The result page lists what passed (authentication,
  scope, redirect match, single-use code). The token exchange with the secret and
  the PKCE verifier is out of scope (the server stores only the secret's digest), so
  a real integration is still the final check
- After rotation the plaintext secret is shown once, together with copyable `.env` /
  `config.toml` snippets prefilled with the issuer, client id, scopes and redirect URI
- **Source IP**: IP allowlists default to on for new clients and can be turned off
  (Unrestricted); Edit changes the CIDR list. Authorize comes from the browser, so the
  allowlist must include user network ranges, not only the BFF's egress

### Audit logs

- Search (including IP), filters for action / app / browser / OS, sortable columns
  (including **Login IP**)
- Shows actor, IP, app (`client_id` badge), browser/OS (**Device** column), action,
  resource
- **Click any row** to see the event detail (app, full detail JSON, User-Agent)
- **Export CSV**: exports the current filtered result (including the `client_id`
  column)

### Settings (admin only)

A left sub-nav groups ten sections (General / Access / Operations / Developer)
and shows one at a time (below `lg` it becomes a horizontally scrolling tab strip).
The active section is kept in `?section=`, so a reload or a shared link lands on the
same pane:

- **Server identity**: the issuer, tagged with its source (`default` /
  `environment` / `saved here`). Precedence is **database > `SIGNET_ISSUER` > default**:
  a saved value wins and applies immediately (peer replicas converge within 30
  seconds). The first save locks the field; changing it again needs an explicit
  **Unlock to change** (a confirm dialog and an audited event). **Reset override** clears
  the saved value and falls back to the environment/default. **Every save asks for
  confirmation first**, listing
  the impact (outstanding tokens stop validating, clients and third-party SSO
  callbacks need updating). The field validates as it is typed — an absolute
  http(s) origin, no path, query, fragment or credentials — and the value is
  saved in canonical form (lowercase scheme and host, default port dropped), so
  `HTTPS://SSO.Example.com` and `https://sso.example.com` land as the same
  string. A plain-http issuer is allowed and warned about; **Require HTTPS**
  (off by default) makes it an error instead, also blocking Reset from falling
  back to an http environment/default. HSTS is sent whenever the issuer is
  https; Signet does not terminate TLS, so the reverse proxy in front of it
  should redirect plain http. The same card also shows the **WebAuthn relying
  party** (RP ID / RP origin) **read-only**: both are derived from the issuer
  and not configurable, because WebAuthn requires the RP origin to be the origin
  users actually sign in from — a separately stored pair would drift from the
  web-editable issuer and only the browser would notice. An IP-literal issuer
  has no usable RP ID, so passkey ceremonies are unavailable in that case.
- **Branding**: the **logo upload** (PNG/JPEG/WebP ≤256 KB, SVG refused; served from
  the sidebar and every sign-in / reset / setup / consent page; without one, the
  product name's initials). A replaced logo gets a fresh versioned URL, so it
  applies without a hard refresh. The product name is not editable here: it comes
  from the deployment (`SIGNET_BRAND_NAME`, default "Signet")
- **Security**: the global **Require MFA for all users**
- **Security alerts**: which **administrator** events send mail (administrator
  actions: new administrator, issuer/relay/CAPTCHA/runtime edits, secret
  rotation, deletion, SCIM, and the alert switches themselves) plus the instance
  master switch. Common events are listed; the rest fold into **Advanced**, whose
  header states how many folded switches are off. Each person's own account
  alerts live on My security, not here. The list comes from the server's event
  catalogue, so new events appear without a dashboard change. A warning appears
  when no relay is configured (alerts would only reach the log) and when no other
  active administrator exists (administrator alerts would reach nobody)
- **Sign-in allowlist** (email domains): the sign-in / provisioning domain allowlist (warns when saving
  would lock the acting administrator out)
- **Public sign-up**: off by default. A single **Preflight** list shows every
  check — **Email relay** (host, port, parseable From), **CAPTCHA** (provider,
  site key, secret), plus advisory rows for an empty domain allowlist and
  localhost/http verification links — each marked **Ready**, **Action needed**
  or **Advisory**, with one link to the section that fixes it. The switch
  cannot be saved as enabled while a blocking check fails. **Re-check**
  re-reads the live configuration without changing the toggle. Enabling only adds the **Create account**
  link and form; it never changes the domain allowlist or the role new accounts
  receive
- **SSO / federation**: **JIT provision on SSO** (whether a first third-party sign-in
  with a verified email and no local account creates one)
- **CAPTCHA**: Turnstile / hCaptcha on sign-in and password reset
- **Runtime policies**: session/token lifetimes, login attempts and lockout, password
  length/history, audit retention, the global rate limit. Saved values apply
  immediately; fields nobody saved keep following the environment
- **Email relay (SMTP)**: host / port / username / From, with a test message after
  saving; the password is write-only and never echoed back
- **API tokens**: machine credentials for the admin API (a PAT). Create and revoke
  them here (or through `/api/v1/admin/tokens`); the plaintext is shown once and
  only its hash is stored, and the list shows owner, last use and expiry

### Directory sync (admin only, `/directory-sync`)

Both ways directory users get into Signet, on one page:

- **Sources** (pull): LDAP, HTTP JSON or org-platform (钉钉 / 企业微信 / 飞书) sources, one row each with its
  endpoint, schedule, enabled state and **the last run inline** (status chip,
  how long ago, and the error on a failure) — the list answers "is this source
  healthy?" without opening the run history; **New source** opens the create/edit
  dialog (mapping panel for LDAP/HTTP; a two-field form for org platforms) whose **Test connection** button opens a real
  connection with the form's values as typed, before anything is saved; the row
  menu offers **Edit**, **Sync now** and **Delete**. Lowest priority wins when
  two directories list the same person; turning a source off stops its users
  signing in through it and hands their accounts back to local administration.
  Sync conflicts appear in their own panel above the list
  (`directory.conflict.opened` / `.resolved`)
- **SCIM v2 (push)**: the provisioning API consumed by Okta / Entra ID / HR
  systems — the push counterpart to the pull sources. Shows the enable state
  and the endpoint, and offers **generate / rotate / revoke** for the bearer
  token (plaintext shown once, only its hash stored). Accounts it creates stay
  `scim_managed`: attributes are written upstream and they are exempt from
  local password rules

### Webhooks (admin only, `/webhooks`)

The outbound side of the audit trail: every audit event is pushed to each
enabled subscription, so this page lives next to **Audit logs**.

- List / create / edit / delete subscriptions, type **Feishu** (custom bot with card
  rendering and signature verification) or **Generic** (raw JSON plus an
  `x-signet-signature` HMAC header)
- The edit dialog rotates the URL, the kind and the signing secret, toggles
  delivery on/off, replaces the event subscription, and toggles **Health
  alerts** (operational alerts — sync stale / conflicts / outbox backlog — in
  Alertmanager webhook shape; deploy.md §4.8)
- A **Delivery history** dialog per subscription: paged, one row per outbox
  attempt with the action, the attempt number, status and duration; a failed row
  expands to the transport error and the receiver's own (truncated) response body
- The old `/integrations` URL redirects here. SCIM provisioning moved to
  **Directory sync** and the WebAuthn relying-party identity to **Settings →
  Server identity**.

### Account menu (top right, every role)

- Two-factor auth: enroll / rebind / rotate recovery codes; **Disable MFA** when not
  enforced (a policy hint and no button while enforced)
- Edit profile: display name and **contact phone** (live phone uniqueness excluding self)
- Active sessions: the current sessions (IP, device, time), revoke one or "all except
  the current one"
- Passkeys: list / register (WebAuthn) / delete
- **Linked accounts**: view bound third-party accounts and **Unlink**; below,
  **Link a provider** lists every enabled provider that is not yet bound (GitHub /
  Google / Feishu / WeChat / OIDC), and clicking it jumps to the upstream
  authorization, binding to the **currently signed-in user**. Alternatively start
  from the sign-in page: choosing a third-party provider and, when unmatched,
  signing in with a password within 15 minutes completes the binding (for any
  enabled provider)
- The one-time recovery-code page offers **Copy** and **Download** (both the enroll
  and regenerate entry points)

---

## 3. Sign-in UX

1. Password (or **Passkey**: enter the email, then one click)
2. **Third-party sign-in**: when an administrator has enabled providers, an "or
   continue with" divider and buttons appear below the password form (GitHub /
   Google / Feishu / WeChat / custom OIDC); clicking jumps to the upstream
   authorization
3. **Binding result** (after the callback):
   - Already bound, or the email matches automatically → a session is issued and the
     user enters the system
   - No matching local account → when JIT is on and the upstream supplies a verified
     email, the account is provisioned and signed in; otherwise the user returns to
     the sign-in page with `?sso_error=no_matching_account` (a password sign-in
     within 15 minutes completes the binding)
   - An SSO callback while already signed in → binds the upstream identity to the
     current user
4. If `mfa_required` → TOTP or a recovery code
5. If `enroll_required` → scan to enroll → one-time display of recovery codes
6. After an OIDC `return_to` (`/oauth/...`) completes, redirect back to authorize
7. Other third-party failures also return to the sign-in page with the matching
   `?sso_error=` (`unknown_provider` / `provider_disabled` / `state_mismatch` /
   `upstream_error` / `access_denied` / `missing_code` / `email_required`, …).
   Cancelling on Feishu et al. is `access_denied` (a friendly notice, not a system
   fault). `email_required`: Feishu etc. returning no email refuses the first
   bind/sign-in and suggests enabling the email permission (WeChat excepted;
   already-bound identities can still sign in).
8. Forgot password: the sign-in page link → `/reset-password`, a two-step reset
   (request → confirm)
9. **Create account**: shown next to **Forgot password?** only when an
   administrator enabled public sign-up and its SMTP/CAPTCHA prerequisites are
   in place; → `/signup` (see §2). Activation returns to sign-in with a notice

---

## 4. Keyboard and accessibility

The dashboard is usable by keyboard and by screen reader; these behaviours are
stable and can be relied on:

- **Dialogs** (Clients, Users, My apps, Directory, Webhooks, the account menu):
  `Esc` closes them unless a request is in flight; focus moves to the first field
  on open and returns to the control that opened the dialog on close; `Tab` stays
  inside while it is open, and the page behind does not scroll.
- **The secret-reveal dialog** is the exception: it has no `Esc` binding because
  the secret is shown once — **Done** is the only way out.
- **Confirmations** (delete, freeze, rotate, revoke) open with focus on **Cancel**,
  so `Enter` never confirms a destructive action by reflex; `Esc` cancels.
- **Form fields** carry real labels: clicking a label focuses its field, and screen
  readers announce the field name.
- **Global search** (staff): `⌘K` / `Ctrl+K` focuses the box and opens the panel;
  `↑` / `↓` move the selection, `Enter` jumps to the hit, `Esc` closes.
- **One light theme**: the dashboard does not follow the operating system's dark
  setting.

---

## 5. API prefix

Every dashboard call is a JSON request under **`/api/v1`**: session cookie auth, no CSRF
token (the cookie is `SameSite=Lax`), errors as `{ "error": "..." }`. See
[api-v1.md](./api-v1.md).

