# Signet 安全设计

> [English](../security.md) · 简体中文

本文汇总 Signet 的安全机制，作为 [design.md](./design.md) 安全要求的展开。

| 项 | 内容 |
|---|---|
| 相关文档 | [design.md](./design.md) · [api-v1.md](./api-v1.md) · [mfa.md](./mfa.md) · [client-integration.md](./client-integration.md) · [integrations.md](./integrations.md) |

---

## 1. 凭证与密钥存储

**原则：任何可验证的凭证都只存哈希/密文，不存明文。**

| 数据 | 存储位置 | 方式 |
|------|---------|------|
| 用户密码 | `users.password_hash` | Argon2（随机盐） |
| 密码历史 | `password_history.password_hash` | Argon2 |
| MFA 恢复码 | `totp_recovery_codes.code_hash` | Argon2（规范化后哈希） |
| OAuth 客户端密钥 | `client_apps.client_secret_hash` | HMAC-SHA256（应用侧 pepper，常量时间比较；历史 Argon2 行在匹配后自动升级） |
| 会话 token | `sessions.token_hash` | SHA-256 |
| 授权码 | `auth_codes.code_hash` | SHA-256 |
| Refresh token | `refresh_tokens.token_hash` | SHA-256 |
| MFA 挑战 token | `mfa_challenges.token_hash` | SHA-256 |
| **TOTP 密钥** | `users.totp_secret` | **AES-256-GCM 应用层加密** |

### 1.1 TOTP 密钥应用层加密

`totp_secret` 是验证 TOTP 所必需的**可逆共享密钥**，无法像密码一样只做单向哈希，因此使用**应用层加密**而非明文落库：

- 算法：AES-256-GCM，每次加密生成随机 96-bit nonce，`nonce ‖ ciphertext` base64 后落库。
- 密钥：`data/encryption.key`（32 字节 hex），首次启动自动生成；可用 `SIGNET_ENCRYPTION_KEY_PATH` 覆盖。
- 实现：`crates/signet/src/encryption.rs`（`Encryptor`）。
- 读写点：enroll / rebind 写入时加密；verify / regenerate / rebind 读取时解密。
- **向后兼容**：解密失败时按明文回退，旧明文行无需迁移，下次换绑/重绑自动转为密文。
- 密钥与 JWT 私钥同等敏感，生产环境应纳入备份与权限管控。
- **同一数据库的多实例必须共享同一把 key**：否则会互相写出解不开的密文（典型症状：实例 A 登记、实例 B 校验 TOTP 失败）。启动时以 `app_settings.crypto.encryption_key_fingerprint` 指纹校验，不一致拒绝启动；见 [deploy.md §3](./deploy.md#3-密钥目录-appdata)。

> ⚠️ 历史数据迁移：已存在的明文 `totp_secret` 不会主动批量重加密（避免影响在线用户），会在下一次换绑/重绑时自然轮换为密文。如需强制全量迁移，可在维护窗口执行一次性脚本遍历 `users.totp_secret` 重新加密。

---

## 2. 认证安全

### 2.1 登录防爆破
- 连续密码错误达 `SIGNET_MAX_LOGIN_ATTEMPTS`（默认 5）后锁定账号 `SIGNET_LOCKOUT_MINUTES`（默认 15）分钟。
- **先预支尝试次数，再校验密码。** 一条带条件的 UPDATE 只在账号未锁定、且预算未用完时放行，因此每个锁定窗口内最多校验 `SIGNET_MAX_LOGIN_ATTEMPTS` 个密码 —— 无论同时到达多少请求、来自多少个地址。先校验后计数会让一波并发猜解全部被验证。
- 锁定期间不校验任何密码：正确密码也只返回剩余等待时间，错误密码不会延长锁定。
- 字段：`users.failed_login_attempts`、`users.locked_until`。
- 失败写审计 `auth.login_failed`；用完预算的那次尝试返回明确的"账号已锁定"提示。
- 登录成功即清零计数。

### 2.2 密码策略
- 最小长度 `SIGNET_PASSWORD_MIN_LENGTH`（默认 10）。
- 复杂度：必须包含大写、小写字母与数字。
- 历史复用：新密码不得与最近 `SIGNET_PASSWORD_HISTORY_SIZE`（默认 3）次历史相同。
- **有效期**（`password_max_age_days`，默认 0 = 永不过期）：设置后，登录时发现口令已超过窗口，即置 `must_change_password` 并进入既有的强制改密管线——下一步是改密挑战而不是会话。密码不归 Signet 管的账号跳过：无本地哈希（SSO JIT / 目录供给）、目录在管（bind-through 持有凭证）、SCIM 托管。改密本身以 `auth.password_change`（`forced: true`）审计。
- 实现：`crates/signet/src/auth/password.rs`（`set_user_password` 统一校验）；有效期检查挂在登录流程（`crates/signet/src/mfa/mod.rs` 的 `enforce_password_max_age`）。两个旋钮都在 Settings → Access 可改（DB 覆盖 `runtime.password_max_age_days`，环境变量 `SIGNET_PASSWORD_MAX_AGE_DAYS`）。

### 2.3 邮箱 / 手机唯一性与查重
- `users.email` 有数据库唯一约束（`users_email_key`）；`users.phone` 有部分唯一索引（`users_phone_key`，仅非空值）。
- 创建/更新用户时后端**显式查重**，重复分别返回 `400 email already exists` / `400 phone already exists`。
- 前端新建/编辑表单对邮箱与手机做防抖实时查重（`email-check` / `phone-check`），命中即提示并禁用提交。
- 自助 profile 编辑（`PATCH /api/v1/me`）支持 `phone`，同样查重（排除自身）。

> **手机号绑定验证尚未实现**：当前 `phone` 仅作**未验证的联系信息**落库。完整绑定需经短信验证码（SMS OTP）验证后标记为「已验证」，才可用于找回密码/账号恢复/短信登录等敏感场景。需短信网关（如阿里云短信）与发送限流/防重放设计；见文档目录的未实现清单。

### 2.4 登录审计
- 成功/失败登录均写审计，记录客户端 IP 与浏览器/OS（由 `User-Agent` 解析，见 §6）。
- **客户端 IP 只信可信代理**（`SIGNET_TRUSTED_PROXIES`）：仅当直连 peer 命中该列表时才采信 `X-Forwarded-For` / `X-Real-IP`，且取**从右往左第一个不可信跳**（而非最左侧——那是客户端可伪造的）。未配置时一律用 peer 地址，伪造的转发头无法影响 IP 白名单、限流与审计。漏配会在日志里可见：列表为空时启动记一条 `warn`，运行中首次收到来自不可信对端的转发头时每进程记一条 `warn`（详见 deploy.md §4.7）。

### 2.5 密码重置
- `POST /api/v1/password-reset/request` 生成 30 分钟有效、单次使用的重置 token（SHA-256 哈希落库）。
- 链接经 SMTP 真实投递；未配置 SMTP 时请求返回 503（开发态用 `SIGNET_DEV_LOG_LINKS` 把链接打到日志）。邮箱不存在仍返回成功，防枚举。
- **目录托管与 SCIM 托管的账号会被静默跳过。** 它们的登录邮箱归上游所有、上游可以改，重置链接会落到上游指向的任何人手里；凭据同样归上游管（由上游重新推送，或由管理员设置）。
- `POST /api/v1/password-reset/confirm` 校验 token、应用密码策略、消费 token 并吊销全部会话。

### 2.6 WebAuthn / Passkey
- 无密码、抗钓鱼的第二因素；passkey 公钥以 `webauthn-rs` `Passkey` JSON 落库，登录成功后更新签名计数器。
- 注册（`/api/v1/me/passkeys/*`）需已登录；登录（`/api/v1/passkeys/*`）成功后建立会话并写 `auth.login`（`mfa: passkey`）。
- 挑战状态存服务端内存（单实例、5 分钟有效、单次使用）。

### 2.7 安全告警邮件
- 事件目录（`notify::catalog`）把审计动作映射到收件人：**账号本人**（自己的凭证面发生变化）或**其余管理员**（控制面发生变化）。收件人同时决定开关归谁所有：
  - **账号侧告警属于个人偏好**，在 My security 页：每人自己决定，存于 `user_alert_preferences`（迁移 049），每（用户, 事件）一行。普通成员只能改自己的，改不了别人的；向该端点写管理员 key 会被拒绝。
  - **管理侧告警是实例配置**，在 Settings → Security alerts（仅管理员），与其它设置一样存于 `app_settings`。
- 两处的缺行都读目录默认值，升级不会静默改变某人收到的内容。
- Settings 页先显示常用事件，其余收进 **Advanced**；折叠标题上标出折叠区内已关闭的条数，被关掉的告警不会消失在折叠里。
- 通知永不阻塞它所描述的操作：写入 outbox 并带退避重试。未配中继时 outbox 记录、日志兜底打印正文。
- 通知本人：新设备/IP（`auth.new_device`）、密码修改、邮箱变更（通知旧地址）、TOTP 启用/关闭、管理员重置 MFA、恢复码重新生成与使用、passkey 增删、认证器重绑、API token 创建、应用授权、refresh token 重放、账号停用/恢复、**目录同步导致的停用**（注明来源与原因）、**第三方登录身份被绑定/解绑**——被绑定的身份可以以本人身份登录，因此第一时间通知。
- 通知其余管理员：新增管理员、issuer / HTTPS / 重复修改策略、邮件中继与 CAPTCHA 的修改与重置、运行时策略、公开注册与联邦开关、登录白名单、删除账号、客户端密钥轮换与删除、SCIM token 轮换与吊销、告警开关自身的修改，以及**新增同步冲突**——每次运行一封摘要，仅覆盖本次新开的冲突（默认关闭；同步页与 Overview 横幅带同一份清单）。
- 两个刻意设计：告警开关的通知**不受开关约束**（攻击者拿到管理员权限后第一步就是关告警，这条必须仍然发出），且单管理员实例没有同伴时发给操作者本人；批量停用每人**只发一封摘要**，不是每个账号一封。
- 不发：登录、登录失败、MFA 验证、资料修改、用户与组细节、SCIM 推送、目录同步逐条事件——量大且各有更好的入口（Overview、审计日志、同步摘要）。穷尽性测试（`tests/alert_catalog.rs`）要求源码里出现的每个动作要么进目录、要么显式列为不通知。
- 登录源记录在 `login_devices` 表，用于后续异常检测。

### 2.8 登录白名单（邮箱域名）
- 只允许指定邮箱域名的地址登录 / 被开通 / 被同步；配置见 `docs/api-v1.md` §14。
- 语义是**准入**而非**所有权**：名单外的地址被拒绝（`auth.sign_in_blocked` / `user.provision_blocked`），账号**不被禁用**，数据与历史保留 —— 缩窄名单不等于批量停用。
- 域按标签边界比较、无通配符；保存时校验（空条目 / 把地址当域 / 通配符一律拒绝）；保存一个把当前操作者排除在外的名单会被服务端拒绝，避免自锁；启动时若名单排除了全部 admin 会记 `warn`。
- 首次部署 `/setup` 不受限制（否则新部署建不出第一个管理员）。

### 2.9 公开注册
- **默认关闭**。开关是 `app_settings.auth.public_signup`，没有环境变量回退，避免运维以为没开却被环境变量打开。开启前必须同时具备 SMTP 中继（验证链接是邮箱所有权的唯一证明）和 CAPTCHA（端点无需登录）。保存时会基于当前配置做前置检查——中继的 host、非零 port、可解析为邮箱的 From，以及 CAPTCHA 的 provider / site key / secret——不通过则拒绝并一次列出全部阻塞问题；后台展示同一份清单，并额外提示空域名白名单、链接指向 localhost/http 等非阻塞风险。每次请求都会复查，任一前置项后续被移除或不可用时返回 503，公开状态也显示 `enabled: false`。
- **验证前不建号**：申请只写 `signup_requests`，`users` 不变。验证 token 随机生成，库中只存 SHA-256，单次消费（确认时删除整行），30 分钟过期；重新申请会轮换 token，旧链接立即失效。确认后创建 `member`（无分组）、`email_verified=TRUE`、`provisioned_via='signup'`，且不建立会话（邮件链接无法造成登录 CSRF）。链接把 token 放在 URL fragment（`#token=…`），浏览器不会发给服务端，因此不会进入访问日志或代理日志；确认页也只在用户点击后才 POST。
- **防枚举**：`POST /signup` 对新地址、已有待确认申请、已有账号统一返回 `{ "status": "ok" }`；密码哈希在查重之前完成，响应时间也不暴露账号是否存在。已有账号只会收到“账号已存在”提示邮件（仅邮箱主人可见），一分钟内不重复发送。
- **防滥用**：单地址 3 次/小时，单 IP 5 次/小时、20 次/天，计数在 `signup_attempts`（多副本共享）；CAPTCHA 在一切与地址相关的处理之前校验；沿用 §2.2 密码策略；§2.8 域名白名单在申请和确认两个时点都生效。审计动作：`auth.signup_requested`、`auth.signup_confirmed`、`auth.signup_blocked`（限流）、`user.provision_blocked`（域名）、`settings.signup_update`。密码与链接 token 都不会进入审计或日志。

### 2.10 管理员恢复、元老账号与同侪规则

- **`/setup` 每个实例只开放一次。** 开关是持久化标记（`instance_setup.initialised`，与首个管理员及其 `setup.complete` 审计行同一事务写入），而不是管理员数量：删光所有管理员也不会重新开放 setup。产品内没有重新初始化的口子；全新开始就是新的空数据库。回填规则：有任何账号的数据库都算已初始化。
- **元老（founder）** 是 `/setup` 创建的账号。不附带额外权限，不能被降级或删除，但**可以**被停用——"最后一个管理员"守卫仍然要求存在另一个活跃管理员。
- **管理员之间不能互取凭据。** `PUT /api/v1/admin/users/{id}` 对管理员目标拒绝 `password`、`email`、`username`：直接设置密码即是冒充，改动登录身份则无声无息。凭据路径是 `POST /api/v1/admin/users/{id}/password-reset`，生成一次性链接（30 分钟、单次使用、只存哈希；重复调用使旧链接作废）。配置了 SMTP 时链接发给账号本人；未配置时响应携带链接交给操作的管理员。托管账号一律拒绝——凭据归上游。
- **`signet admin create <email>`** 恢复一个管理员全部丢失的部署。要求实例已初始化（全新实例请走 `/setup`）、地址在登录白名单内；命令打印一次性链接，由该账号本人设置首个密码——在此之前账号没有可用密码；未使用的链接再次调用会重发。创建在同一事务内写审计（`admin.create`，actor `cli`）。
- **所有 CLI 操作都有审计**，actor 为 `cli`：`admin.create`、`keys.rotate`、`keys.prune`，以及目录同步运行（此前这些行的 actor 是 NULL）。
- 登录域名白名单的保存拒绝会排除**任何活跃管理员**的列表（此前只保护操作者自己）——这是产品内唯一无法自救的保存。
- **首个密码规则。** 除 `/setup` 元老（初始化时自设密码）外，每个账号的首个密码只有两个合法来源：**本人通过一次性链接设置**——之后不做任何强制；或**他人设置的临时密码**——账号必须在首次登录时更改。全路径生效：管理员建号默认走链接（若代设密码则强制首次改密，且请求无法关闭）；管理员通过 `PUT` 写成员密码同样强制；导入携带的密码也是临时的；`signet admin create` 与触发的重置走链接。**SCIM 密码按代管豁免**：该凭据归上游 IdP 所有（`scim_managed`），既非本人设置也非临时——不强制更改。
- **内省与 userinfo 感知吊销**：签发客户端被停用、或账号在令牌签发后改过密码时，`active` 翻转为 false（userinfo 返回 401）——本地验签的 RP 与内省的 RP 看到一致的状态。
- **TOTP 验证带账号级预算**：错误码跨挑战累计，满 10 次锁定 TOTP 验证 15 分钟（成功验证即清零）；重新登录不再换得新的猜解预算。
- **添加 passkey 需要 step-up**：有本地密码的账号确认密码；无密码但启用 TOTP 的账号验证验证码；注册与移除都会通知账号邮箱；管理员重置 MFA 时 passkey 一并移除。
- **修改登录邮箱需要 step-up**（本地密码或 TOTP）并通知**旧地址**——那是劫持者确定无法控制的信箱。
- **导入遵循规则且保留未给出的字段**：导入密码为临时；省略的资料字段保留存量（update 模式不再默默清空组/手机/降级角色）。
- **账号级吊销漏斗会收回所有常设凭据**：改密/重置、停用、改邮箱、SCIM 删除、管理员重置 MFA、管理员强制下线——现在一并吊销会话、refresh token 和管理 API 令牌；写密码会删除未完成的 MFA 仪式；删除用户会通知其 relying party（目标在 consent 级联删除之前收集）。
- **manager 的客户端边界**：轮换密钥、启用/停用、修改 redirect/grant/back-channel 登录 URI 都是管理员操作；manager 只能改展示字段（名称、scopes、IP 白名单）。组成员编辑遵守同一边界——manager 不能把管理员拉进组——且用户上的 `groups` 数组拒绝上游托管的组名（此前成员接口拒绝但数组字段可以绕道）。
- **目录同步熔断**：计划禁用超过关联用户一半、或返回的条目全部因不可读被跳过时，运行被拒绝。CLI 的 `--force` 是深思熟虑后的放行方式（先看 dry run）。
- **权威退役 fail closed**：吊销 SCIM token 或停用目录源会把它的禁用标记转为 `local_disabled`，而不是把账号重新激活——离职人员保持离职，直到管理员逐个显式启用。

---

> **`email_verified` 语义**：该标志的含义是"**此地址可信**"，而不是"发送过控制权证明邮件"。它由两种途径设置：**证明**（注册链接、邮箱变更确认）或**创建时担保**（管理员代建、SCIM 推送、可信上游登录）——担保是部署已信任的身份做出的刻意行为。读取它的硬闸门只有一个：自助修改登录邮箱——被担保但未经证明的地址无法自行移动恢复通道。内部 IdP 保持"创建时担保"作为默认，因为未验证默认会把被担保的用户卡在 403 后面、无法自证控制。

---

## 3. 会话管理
| 能力 | 说明 |
|------|------|
| 会话记录 | `sessions` 表记录 `ip`、`user_agent`、`last_seen_at` |
| 单点撤销 | 用户可撤销自己的指定会话（`/api/v1/me/sessions/{id}`） |
| 撤销其他 | 撤销除当前外的所有会话 |
| 管理员强制下线 | `POST /api/v1/admin/users/{id}/sessions/revoke` 下线该用户全部会话 |
| 统一登出 | OIDC `end_session`（`/oauth/end_session`），`post_logout_redirect_uri` 走客户端白名单 |
| 冻结联动 | 用户被冻结/删除时自动清除其会话 |

会话 Cookie：HttpOnly、SameSite=Lax；Secure 在**生效 issuer**（含 Dashboard 中修改后的值）为 `https://` 时自动强制，http→https 的 Web 端修改即时生效（`SIGNET_COOKIE_SECURE` 仅用于强制 http 场景，此时 Dashboard 会拒绝保存 http issuer）。保存的 issuer 统一为一种规范化写法——scheme 与 host 小写、省略默认端口——因此大小写混用不会悄悄丢失该标志。issuer 为 https 时所有响应携带 `Strict-Transport-Security`（180 天）。Dashboard → Settings → Server identity 提供 **Require HTTPS** 开关（默认关闭）：开启后不能保存 http issuer，Reset 也不得回退到 http；Signet 自身不终结 TLS，明文 http 的重定向由其前置反向代理负责。

### 3.1 第三方登录走同一套本地闸门
联邦登录（GitHub/Google/飞书/微信/通用 OIDC）只证明上游身份；本地账户策略在建立会话前仍然生效（`finish_sign_in`）：强制改密（`must_change_password`）、TOTP 挑战、全局/用户级强制 MFA 的注册（enroll）——与密码登录共用同一套 MFA 挑战与续接端点，挑战行记录来源 `via=sso`，`auth.sign_in_blocked` 审计可区分路径。已持有该账户会话的用户（资料页绑定时）不重复挑战。

---

## 4. MFA（TOTP + 恢复码）
详见 [mfa.md](./mfa.md)。安全要点：

- TOTP 密钥应用层加密（§1.1）。
- 恢复码一次性、Argon2 哈希存储、仅发放时明文展示一次。
- 全局 / 用户级强制开关；管理员可重置他人 MFA。
- 非强制时用户可自主禁用 MFA（需验证当前 TOTP）；全局或用户级强制时不可禁用。
- 恢复码页提供 Copy / Download；Download 生成 `signet-recovery-codes.txt`。

---

## 5. OIDC / OAuth 安全

- Authorization Code + **PKCE S256**
- `redirect_uri` **精确白名单**（防开放重定向）
- `state` **强制必填**（防登录 CSRF）
- `nonce` 防重放
- **scope 白名单**：请求 scope 必须是客户端登记 scopes 的子集（防越权取 claim）
- **prompt 参数**：`none` / `login` / `consent`（防静默授权）
- 未认证时**不加载 client**（避免枚举 client 是否存在/是否启用）
- 授权/consent 回跳统一 **303**（避免缓存/方法转换）
- Token 短 TTL（access/id 1h，auth code 5min）
- Refresh token **轮换**（每次刷新旧 token 作废）
- Refresh token **复用检测**（已轮换 token 再次出现 = 疑似盗用，吊销整个 token 家族并写 `oauth.refresh_reuse` 审计）
- RFC 7009 独立吊销端点 `/oauth/revoke`
- RFC 7591 动态客户端注册 `/oauth/register`（需一次性注册 token）
- 客户端 Source IP 白名单（新建默认开启）
- OIDC Consent（首次授权同意 + 记住）
- Consent 可选 scope 授权：请求 scope 整体允许/拒绝，客户端允许列表内未请求的 scope 可勾选单独授予（GitHub 式）
- Consent 用户侧撤销（`/me/consents`，连带吊销 refresh token）
- `groups` claim 下发（id_token / userinfo，按 scope 裁剪）
- `phone` scope 下发 `phone_number` / `phone_number_verified`（按 scope 裁剪）
- `end_session` 统一登出；GET 必须携带有效 `id_token_hint`（`sub` 与会话一致），POST 免 hint 但跨站表单不带 cookie（防注销 CSRF）
- 登记的 `grant_types` 在 authorize/token 双向强制
- id_token 携带 `at_hash`（绑定同次签发的 access token）
- 签名密钥环：轮换后旧公钥继续验签，JWKS 同时发布

客户端密钥以应用 pepper 的 HMAC-SHA256 存储（常量时间比较，历史 Argon2 自动升级）；授权码/refresh 均 SHA-256 哈希存储。

---

## 6. 审计与可观测

### 6.1 审计
- 记录：actor（email/role）、action、resource、detail JSON、**IP**、**user_agent / browser / os**、时间。
- 浏览器/OS 由 `User-Agent` 轻量解析（`crates/signet/src/ua.rs`），覆盖 Chrome/Safari/Firefox/Edge/Opera 与 Windows/macOS/Linux/Android/iOS/ChromeOS。
- 删除类事件（`user.delete` / `client.delete` 等）仅 admin 可见；manager 受 action 白名单限制。
- 审计记录**不可删除**（UI 无删除入口）。
- CSV 导出尊重权限过滤；点击行可查看完整详情（含 detail JSON）。

### 6.2 保留策略
- 小时巡检清理早于保留窗口的记录（`SIGNET_AUDIT_RETENTION_DAYS`，默认 180，启动时拒绝 < 1；运行时可改）。

### 6.3 哈希链
- 每条审计行按写入顺序（`seq`）携带 `row_hash = SHA256(prev_row_hash ‖ 规范化行内容)`，盖章与插入同事务，且从 INSERT 之前就持有 advisory 锁——并发写入既不会认领同一个前驱，也不会乱序盖章，链保持线性（migration 054）。
- 规范化形式是按字段长度前缀的行内容序列化，`detail` 取**数据库**返回的 jsonb 文本形式——写入方与校验方哈希的字节完全一致。`actor_user_id` 不参与哈希：它是外键，账号删除时会被置 NULL，因此哈希的归因是可留存的 `actor_email`/`actor_role` 文本快照，而非外键列。
- `signet audit verify`（CLI）走查留存的链并报告首个断裂点：被改动的 detail（内容不符）、被删的中间行或伪造行（链接不符）。只读；断裂时非零退出。
- 边界：完整性在「留存的已链范围」内可验证——最早留存的行即信任锚点（它链接的行可能已被 retention 清掉）；哈希启用前写入的行报告为未链、不算断裂。这是防篡改**取证**，不是永久防篡改：完全掌控数据库的攻击者可以重算整条尾链，因此周期性导出链头哈希属于运营方的例行工作。

### 6.4 可观测
- `/metrics` 在**独立监听**（默认 `127.0.0.1:9464`，`SIGNET_METRICS_BIND`）暴露，公开端口不提供：
  - 业务计数：登录/登录失败、token 签发、MFA 校验（成功/失败）。
  - HTTP：请求计数（按状态类 2xx/3xx/4xx/5xx）、在途请求、延迟直方图。
- `/health` 就绪探测：探测 Postgres（`SELECT 1`），失败返回 503，供负载均衡/K8s 使用。
- 全局速率限制：按客户端 IP 限流（`SIGNET_RATE_LIMIT_PER_MINUTE`，默认 300），超限返回 429。多副本部署可用 `SIGNET_RATE_LIMIT_SHARED=1` 让所有副本共享同一预算（判定取自 Postgres 窗口；数据库不可用时失败放行）。
- **链路追踪（`x-request-id`）**：请求头透传/生成 UUID，回显到响应头，并写入 tracing span，访问日志与业务日志按 `request_id` 关联。

### 6.5 Webhooks 事件推送
- 每条审计事件写入后，为每个启用的 webhook 入队一行 outbox；后台 worker 按退避投递（`1m → 5m → 30m → 30m → 30m`，共 5 次），接收端抖动或重启都不会丢失事件。
- 投递结果写入 `webhook_deliveries`；审计写入本身从不等待接收端。
- 两种类型：`generic`（原始 JSON + `x-signet-signature` HMAC 头）与 `feishu`（飞书卡片 + 加签 `timestamp`/`sign` 写入 body）。
- 管理台「Webhooks」页可增删改 webhook 并查看最近投递状态。

### 6.6 SCIM v2
- `/scim/v2/Users`、`/scim/v2/Groups` 提供企业目录（Okta/Entra 等）用户与组同步，Bearer token 认证。
- Token 在管理台「Directory sync → SCIM v2」生成/轮换/吊销；明文仅展示一次，库中只存哈希（`sha256`）。`SIGNET_SCIM_BEARER_TOKEN` 仅作首次启动的种子。

---

## 7. 密钥与配置

| 配置项 | 默认 | 说明 |
|--------|------|------|
| `SIGNET_JWT_PRIVATE_KEY_PATH` | `./data/jwt_private.pem` | RS256 私钥，首启生成；`signet keys rotate` 轮换 |
| `SIGNET_JWT_RETIRED_KEY_DIR` | `./data/retired_keys` | 轮换后的旧公钥（继续验签，JWKS 同时发布） |
| `SIGNET_ENCRYPTION_KEY_PATH` | `./data/encryption.key` | AES-256-GCM 密钥，首启生成 |
| `SIGNET_SESSION_COOKIE_DOMAIN` | *（未设置 = 仅限本机域）* | 会话 Cookie 的 `Domain` 属性。设为部署的父域（如 `corp.example`）以启用 **forward-auth**：浏览器会把会话 Cookie 带到受保护的兄弟主机。权衡：任何被攻破的子域都能读到该会话 Cookie —— 仅在你掌控全部子域时启用 |
| `SIGNET_COOKIE_SECURE` | `false` | issuer 为 https 时自动生效；显式配置仅用于覆盖 |
| `SIGNET_TRUSTED_PROXIES` | — | 可信反向代理 IP/CIDR 列表；未配置时忽略转发头，取 peer 地址（启动时与首次收到不可信转发头时各记一条警告） |
| `SIGNET_MAX_LOGIN_ATTEMPTS` | `5` | 登录锁定阈值 |
| `SIGNET_LOCKOUT_MINUTES` | `15` | 锁定时长 |
| `SIGNET_PASSWORD_MIN_LENGTH` | `10` | 密码最小长度 |
| `SIGNET_PASSWORD_HISTORY_SIZE` | `3` | 密码历史复用检查数 |
| `SIGNET_AUDIT_RETENTION_DAYS` | `180` | 审计保留天数 |
| `SIGNET_RATE_LIMIT_PER_MINUTE` | `300` | 每 IP 每分钟请求上限 |
| `SIGNET_RATE_LIMIT_SHARED` | 关 | 多副本部署的可选共享窗口：放行判定取自 Postgres 中每客户端 IP 一行的 `rate_limit_buckets`，而非各自进程内存，N 个副本共享同一预算。数据库不可用时失败放行；超过一天的行由维护任务清扫 |
| `SIGNET_PUBLIC_BASE_URL` | — | 邮件/重置链接的公开基址 |
| `SIGNET_SMTP_HOST` / `_PORT` | — | SMTP 服务器（未配置时密码重置返回 503）。可在后台 Settings → Email relay 配置（**DB > 环境变量**，密码加密落库，支持发送测试邮件），环境变量仅作后备 |
| `SIGNET_SMTP_USERNAME` / `_PASSWORD` | — | SMTP AUTH（可信中继可省略） |
| `SIGNET_METRICS_BIND` | `127.0.0.1:9464` | 指标监听地址；`off` 关闭 |
| `SIGNET_JWT_RETIRED_KEY_DIR` | `./data/retired_keys` | 轮换后的旧公钥（继续验签） |
| `SIGNET_OTEL_ENDPOINT` | — | OTLP/HTTP trace 导出地址（如 `http://collector:4318/v1/traces`）；未设置时**零开销关闭** |
| `SIGNET_OTEL_SERVICE_NAME` | `signet` | trace 的 `service.name` 资源属性 |
| `SIGNET_OTEL_SAMPLE_RATIO` | `1.0` | 采样比例 0.0–1.0（对 root span 按 trace id 取样，上游已决定的跟随上游） |
| `SIGNET_EMAIL_FROM` | — | 邮件发件人 |
| `SIGNET_SCIM_BEARER_TOKEN` | — | SCIM API 认证 token（可选，仅作首次启动种子；后续由后台 UI 管理） |
| —（派生） | — | WebAuthn relying party **由生效 issuer 派生**（RP origin = issuer，RP ID = 其 host）：不可配置——单独的一对值会与网页可改的 issuer 漂移，且只有浏览器能发现不匹配 |
| `SIGNET_CAPTCHA_PROVIDER` / `_SITE_KEY` / `_SECRET_KEY` | — | 登录/重置页 CAPTCHA（Turnstile 或 hCaptcha）；可在后台 Settings → CAPTCHA 配置（**DB > 环境变量**，secret 加密落库），三要素齐备才启用 |
| `SIGNET_CAPTCHA_VERIFY_URL` | — | siteverify 端点覆盖（自托管兼容服务/测试用） |
| `SIGNET_BRAND_NAME` | `Signet` | 产品名（登录页/侧栏/标题）；仅在部署时设置，后台不可修改。Settings → Branding 可上传 logo：仅 PNG/JPEG/WebP（**拒绝 SVG**，防同源脚本执行）、校验魔数、≤256 KiB，经公开只读端点 `GET /api/v1/branding/logo` 提供（`nosniff` + 版本化 URL 的 immutable 缓存） |

生产容器将 volume `signet_data` 挂到 `/app/data`（JWT / 加密密钥）；`build/` 与 `deploy/` 的 compose 分工见 [deploy.md](./deploy.md)。

---

## 8. 尚未实现

手机号短信验证绑定尚未实现；权威清单见
[文档目录](./README.md#尚未实现)。`phone` 目前是未验证的联系信息（§2.3）。
