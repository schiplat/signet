# Signet and GB/T 22239 (等级保护 2.0, Level 3)

> English · [简体中文](./zh-CN/compliance.md)

This page maps the Level-3 requirements of China's Multi-Level Protection
Scheme (等级保护 2.0, GB/T 22239-2019, 安全通用要求) to the mechanisms Signet
already ships. It is written for the person **operating** a Signet deployment
who is preparing for a 等保 assessment: each row names the requirement, the
Signet capability that satisfies it, where to configure it, and where the
evidence lives (an audit action, a metric, or a dashboard page an assessor can
screenshot).

Signet is the identity provider; the certification subject is your deployment
(org + platform), not Signet itself. This page is the bridge: it tells an
assessor which control lives where, so the evidence walkthrough does not have
to rediscover the product.

> Conventions: dashboard paths are written `Dashboard → …`; audit actions are
> the live names of `GET /api/v1/admin/audit-logs/facets`. Sections mirror
> [security.md](./security.md); that document explains the mechanisms, this one
> numbers them against the standard.

---

## 1. 安全通信网络 & 安全区域边界

| Requirement (L3) | Signet mechanism | Where to configure | Evidence |
|---|---|---|---|
| 网络架构 — 边界防护、访问控制 | Global per-IP rate limit (default 300 req/min, `429` beyond) | `SIGNET_RATE_LIMIT_PER_MINUTE` | HTTP 429 class in `/metrics`; request-latency histograms |
| 通信传输 — 密码技术保证通信 confidentiality/integrity | Signet does not terminate TLS; the reverse proxy owns https. An **https effective issuer** turns on `Secure` cookies and `Strict-Transport-Security` (180 days) on every response | Dashboard → Settings → Server identity (**Require HTTPS** switch refuses saving an http issuer); proxy config | `server.require_https` / `settings.https_policy` audit; HSTS header |
| 入侵防范 — 攻击防护 | CAPTCHA on sign-up/sign-in paths; **fails closed** (a misconfigured gate answers `503`, never silently passes) | Settings → CAPTCHA | `settings.captcha_update` / `settings.captcha_reset` audit |
| 入侵防范 — 地址可信 | Client IP is taken from `X-Forwarded-For` **only** when the direct peer is in the trusted-proxies list (first untrusted hop from the right); otherwise the peer address is used, so a forged header cannot move an allowlist or an audit row | `SIGNET_TRUSTED_PROXIES` | §2.4 of security.md; every audit row's `ip` |

## 2. 安全计算环境 — 身份鉴别

| Requirement (L3) | Signet mechanism | Where to configure | Evidence |
|---|---|---|---|
| a) 双因子 / 不同鉴别技术 | Two independent factors: **password** and **TOTP** (or a **passkey**, a different possession factor); recovery codes as the backup factor | Dashboard → Settings → Access (global enforcement), My security (per user); docs: [mfa.md](./mfa.md) | `mfa.enroll` / `mfa.verify` / `mfa.passkey_enroll` audit; `mfa.required_globally` |
| b1) 登录失败处理 | Consecutive wrong passwords (default **5**) lock the account (default **15 min**). The attempt is claimed *before* the password is verified, so a concurrent burst cannot exceed the budget | `SIGNET_MAX_LOGIN_ATTEMPTS` / `SIGNET_LOCKOUT_MINUTES` | `auth.login_failed` audit rows; `users.failed_login_attempts` / `users.locked_until` |
| b2) 口令生命周期 | Minimum length (default 10, 8–128), complexity (upper/lower/digit), **history** (default 3, up to 24), and forced change on first/administrative reset (`must_change_password`) | Dashboard → Settings → Access | `auth.password_change`, `user.password_reset_triggered` audit |
| c) 远程管理通道防窃听 | Session cookie is `HttpOnly` + `SameSite=Lax`, forced `Secure` when the issuer is https; admin API tokens default to **90-day expiry** and die with the account's credentials | Settings → Server identity; token TTL at creation | §3 of security.md; `api_token.create` / `api_token.revoke` audit |

## 3. 安全计算环境 — 访问控制

| Requirement (L3) | Signet mechanism | Where to configure | Evidence |
|---|---|---|---|
| 授权主体 → 账号/权限对应 | Four roles (administrator / manager / staff / member); managers get an **action allowlist** — deletion and client takeover are administrator-only | Dashboard → Directory, Settings | `user.create` / `user.update` / `user.disable` / `user.delete` audit |
| 授权粒度到操作级 | Per-client **Source IP allowlist** (on for new clients); scopes allowlisted per client (no claim escalation); `grant_types` enforced on authorize *and* token | Dashboard → Applications (edit client) | `client.update` / `client.create` audit; docs: [client-integration.md](./client-integration.md) |
| 默认账号分离/最小权限 | Self-registered apps are owner-scoped (`My apps`); a member cannot touch administrator objects; SCIM tokens carry a fixed scope surface | Dashboard → My apps; Integrations → SCIM v2 | `client.register` audit; §6.5 of security.md |
| 访问权限变更/回收 | Unified credential teardown: password change/reset, disable, email change, SCIM delete, admin force sign-out retire **sessions + refresh tokens + admin API tokens together**, and notify relying parties via back-channel logout | Dashboard → Directory (per-user Sessions panel) | `user.sessions_revoked` / `user.session_revoked` audit; §3 of security.md |
| 授权有效期 | Admin API tokens: 90-day default expiry, `expires_in_days` at creation, a token cannot create tokens | My security → API tokens | `api_token.create` audit |

## 4. 安全计算环境 — 入侵防范 & 数据完整性（与身份面相关部分）

| Requirement (L3) | Signet mechanism | Where to configure | Evidence |
|---|---|---|---|
| 最小安装/漏洞修补 | Single binary, no runtime plugins; dependency advisories tracked by `cargo audit` in CI | Release process | CHANGELOG security notes |
| 数据完整性 — 传输校验 | Webhook deliveries are **HMAC-signed** (`x-signet-signature`), delivery outcomes stored and inspectable | Dashboard → Integrations | `webhook.create` / `webhook.update` / `webhook.delete` audit; §6.4 of security.md |
| 剩余信息保护 | Session and token material stored **hashed** (SHA-256); passwords and recovery codes Argon2; client secrets HMAC-SHA256 with an application pepper; TOTP secrets AES-256-GCM | — (by design) | §1 of security.md |
| 个人信息保护 | `email_verified` semantics documented; scope-trimmed claims (`email`/`profile`/`phone`/`groups` each need their scope); consent grants are audited **with the scope set and whether it widened** | Dashboard → Applications; Settings | `oauth.consent_grant` / `oauth.consent_revoke` audit |

## 5. 安全计算环境 — 安全审计

| Requirement (L3) | Signet mechanism | Where to configure | Evidence |
|---|---|---|---|
| a) 覆盖每个用户/操作 | Every sign-in (success *and* failure), administrator operation, CLI operation (`cli` identity), and SCIM/directory write is audited — 100+ action names; routine traffic is classified silent by an exhaustive test, not by omission | — (by design) | `GET /admin/audit-logs/facets` = the live action list |
| b) 审计记录内容 | Each row: actor (email/role), action, resource type/id, detail JSON, **IP**, **user agent with browser/OS parsed**, timestamp, client attribution (a TEXT snapshot that survives client deletion) | — | Dashboard → Audit logs (click a row for full detail) |
| c) 审计记录不可删除/修改 | There is **no delete API and no UI** for audit rows; retention pruning is the only removal path | `SIGNET_AUDIT_RETENTION_DAYS` (default **180** ≥ 6 months; floor 1, changeable at runtime) | §6.2 of security.md |
| d) 审计保护，防止未经授权的中断 | Audit write failures fail the operation rather than drop the record silently (records ride the same transaction where applicable); hourly sweep only removes **expired** rows | — | §6.1–6.2 of security.md |
| 审计查阅/报表 | Dashboard audit page with action/actor/client filters, facet list, **CSV export** (permission-filtered, capped at 50 000 rows); every audit event fans out to webhooks (subscribe to all or per-action) for SIEM collection | Dashboard → Audit logs, Integrations | §6.4 of security.md |
| 审计记录完整性验证 | **Not yet provided**: audit rows are append-only but not yet hash-chained, so tamper-evidence beyond DB permissions is on the [not-implemented list](./README.md#not-implemented-yet) | — | — |

## 6. 账号治理（等保「安全运维管理」中的账号相关控制）

| Requirement | Signet mechanism | Where to configure | Evidence |
|---|---|---|---|
| 账号生命周期（创建/变更/停用/删除留痕） | Every transition audited: `user.create` / `user.import` / `user.update` / `user.disable` / `user.enable` / `user.delete`; directory sync writes are audited per entry (`directory.user.created` / `directory.user.disabled` / …) with the source named | Dashboard → Directory | audit rows; sync conflicts `directory.conflict.opened` / `.resolved` |
| 停用账号的下游一致 | Disabling, deleting or batch-suspending accounts notifies every relying party (back-channel logout) and alerts the account; a sync run that would disable **more than half** of a source's linked users is refused (mass-disable breakers) unless the CLI's `--force` is given | Dashboard → Directory; `signet sync run --force` (CLI only) | `directory.user.disable_held` audit; §2.7 of security.md |
| 首账号/管理员唯一性 | `/setup` creates the first administrator once; administrators cannot take each other's credentials; peer administrators get reset-only recovery (one-time operator link, CLI included), all audited | Dashboard → Settings | `setup.complete` / `admin.create` audit; §2.10 of security.md |
| 多余/过期账号清理 | Accounts suspended by a directory source carry the source and reason in the alert; SCIM token rotation/revocation retires the access path it granted | Dashboard → Directory | `scim.token_rotate` / `scim.token_revoke` audit |
| 口令定期更换 | **Not yet provided**: there is no password *max-age* policy yet (`password_changed_at` is recorded, a max-age switch is on the [not-implemented list](./README.md#not-implemented-yet)) | — | — |

## 7. 授权留痕（证据链）

An assessor asking "show me the lifecycle of one authorization" can follow
this trail in Dashboard → Audit logs:

1. **Grant** — `oauth.consent_grant` records the client, the exact scopes and
   whether the grant widened an existing one (widening alerts the account).
2. **Change** — `client.update` carries a before/after detail JSON; secret
   rotation is `client.rotate_secret` (the secret itself is never logged);
   dynamic registration is `client.register` / `client.registration_token`.
3. **Use** — sign-ins through the client are `auth.login` (with client
   attribution); token issuance appears in `/metrics` business counters.
4. **Revoke** — `oauth.consent_revoke` (user-side revocation also retires the
   client's refresh tokens), `client.disable` / `client.delete` (admin-side),
   `oauth.device_revoke` for device grants.
5. **Guard rails** — the alert-switch notice deliberately ignores the switches
   (turning alerts off is itself alerted to the other administrators), so the
   audit trail cannot be silently muted.

## 8. 硬件令牌（身份鉴别载体的硬件形态）

Signet's second factor is WebAuthn/passkey based: a **hardware authenticator**
(YubiKey, touch-key, or a phone used as a roaming authenticator) is enrolled
as a passkey and satisfies the "physical electronic identity medium" reading
of the requirement.

- Enrolment: Dashboard → My security → Passkeys (`/api/v1/me/passkeys/*`); the
  public key is stored as the `webauthn-rs` `Passkey` JSON and the signature
  counter is checked on every sign-in.
- Sign-in: `/api/v1/passkeys/*` creates the session and writes
  `auth.login (mfa: passkey)` — the same gate a password faces (forced change,
  enforcement) applies.
- Boundary: Signet does not perform **attestation** verification (it accepts
  any WebAuthn authenticator rather than pinning specific device models); this
  is a documented scope line, not a hidden gap — see the
  [not-implemented list](./README.md#not-implemented-yet).

---

## Out of scope (deliberate)

These are scope statements, not omissions: the existing capability covers the
requirement differently, or the control belongs to another layer.

- **SMS-verified phone binding** — `phone` is unverified contact information;
  a full SMS factor needs a gateway plus sending limits and replay protection.
- **Attestation pinning** — any WebAuthn authenticator is accepted (§8).
- **Audit hash-chain verification** — the planned tamper-evidence mechanism
  (§5); until it ships, integrity rests on DB permissions and the append-only
  design.
- **Password max-age** (§6) — the recorded `password_changed_at` will feed the
  switch when it ships.
- **SIEM-shaped exports** (RFC 5424 syslog, ECS naming) — webhook delivery
  already carries every event; the standard-shaped outlets are future work.

## Not implemented yet

The canonical list lives in the [documentation index](./README.md#not-implemented-yet).
At the time of writing this page adds: audit hash-chain verification, the
password max-age policy, and WebAuthn attestation pinning.
