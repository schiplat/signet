# Signet 与等级保护 2.0（GB/T 22239，第三级）

> 简体中文 · [English](../compliance.md)

本页把等级保护 2.0 第三级「安全通用要求」（GB/T 22239-2019）逐条映射到
Signet 已交付的机制。读者是**运维 Signet 部署、准备等保测评**的人：每一行
给出要求、满足它的 Signet 能力、配置位置，以及证据在哪里（一条审计
action、一个指标，或测评人员可以截图的页面）。

Signet 是身份提供方；等保的测评对象是你的部署（单位 + 平台），不是
Signet 这个软件本身。本页就是那座桥：告诉测评人每项控制在哪里，取证时
不必重新摸一遍产品。

> 约定：后台路径写作 `Dashboard → …`（即管理台）；审计 action 为
> `GET /api/v1/admin/audit-logs/facets` 返回的实时名称。机制详解见
> [security.md](./security.md)——那边讲「怎么实现的」，这边对「标准第几条」。

---

## 1. 安全通信网络 & 安全区域边界

| 要求（三级） | Signet 机制 | 配置位置 | 证据 |
|---|---|---|---|
| 网络架构 — 边界防护、访问控制 | 全局按 IP 限流（默认 300 次/分钟，超限 `429`）；多副本部署可经可选的 Postgres 共享窗口共享同一预算 | `SIGNET_RATE_LIMIT_PER_MINUTE`；`SIGNET_RATE_LIMIT_SHARED` | `/metrics` 的 HTTP 4xx 分类计数、延迟直方图 |
| 通信传输 — 密码技术保证机密性/完整性 | Signet 不终结 TLS，https 由反向代理负责；**生效 issuer 为 https** 时自动启用 `Secure` Cookie 与 `Strict-Transport-Security`（180 天） | Dashboard → Settings → Server identity（**Require HTTPS** 开关拒绝保存 http issuer）；代理配置 | `server.require_https` / `settings.https_policy` 审计；HSTS 响应头 |
| 入侵防范 — 攻击防护 | 注册/登录路径的 CAPTCHA；**配置错误 fail-closed**（读不到配置返回 `503`，绝不静默放行） | Settings → CAPTCHA | `settings.captcha_update` / `settings.captcha_reset` 审计 |
| 入侵防范 — 地址可信 | 仅当直接对端在信任列表时才采信 `X-Forwarded-For`（从右往左第一个非信任跳），否则用对端地址——伪造头动摇不了白名单、限流或审计 | `SIGNET_TRUSTED_PROXIES` | security.md §2.4；每条审计行的 `ip` |

## 2. 安全计算环境 — 身份鉴别

| 要求（三级） | Signet 机制 | 配置位置 | 证据 |
|---|---|---|---|
| a) 双因子 / 不同鉴别技术 | 两类独立因子：**口令** 与 **TOTP**（或 **passkey**，另一种持有型因子）；恢复码为备用因子 | Dashboard → Settings → Access（全局强制）、My security（每用户）；详见 [mfa.md](./mfa.md) | `mfa.enroll` / `mfa.verify` / `mfa.passkey_enroll` 审计；`mfa.required_globally` |
| b1) 登录失败处理 | 连续错误口令（默认 **5** 次）锁定账户（默认 **15 分钟**）。尝试在验密**之前**先扣预算，并发爆破门拿不到额外验证次数 | `SIGNET_MAX_LOGIN_ATTEMPTS` / `SIGNET_LOCKOUT_MINUTES` | `auth.login_failed` 审计；`users.failed_login_attempts` / `users.locked_until` |
| b2) 口令生命周期 | 最小长度（默认 10，可 8–128）、复杂度（大小写 + 数字）、**历史**（默认 3，可至 24）、**有效期**（`password_max_age_days`：超过窗口的登录被拦截进入强制改密挑战，`auth.password_change` 且 `forced: true`）、首登/管理员重置后强制改密（`must_change_password`） | Dashboard → Settings → Access | `auth.password_change`、`user.password_reset_triggered` 审计 |
| c) 远程管理通道防窃听 | 会话 Cookie `HttpOnly` + `SameSite=Lax`，issuer 为 https 时强制 `Secure`；admin API token 默认 **90 天有效期**，随账户凭证一并吊销 | Settings → Server identity；token 有效期在创建时给定 | security.md §3；`api_token.create` / `api_token.revoke` 审计 |

## 3. 安全计算环境 — 访问控制

| 要求（三级） | Signet 机制 | 配置位置 | 证据 |
|---|---|---|---|
| 授权主体 → 账号/权限对应 | 四种角色（administrator / manager / staff / member）；manager 只有**动作白名单**——删除与客户端接管仅限 administrator | Dashboard → Directory、Settings | `user.create` / `user.update` / `user.disable` / `user.delete` 审计 |
| 授权粒度到操作级 | 每客户端**来源 IP 白名单**（新建客户端默认开启）；scope 按客户端白名单收窄（无 claim 提权）；`grant_types` 在 authorize 与 token 两端同时强制 | Dashboard → Applications（编辑客户端） | `client.update` / `client.create` 审计；[client-integration.md](./client-integration.md) |
| 默认账号分离/最小权限 | 自助注册的应用按 owner 隔离（My apps）；member 触不到管理员对象；SCIM token 能力面固定 | Dashboard → My apps；Directory sync → SCIM v2 | `client.register` 审计；security.md §6.6 |
| 访问权限变更/回收 | 统一凭证回收：改密/重置/禁用/换邮箱/SCIM 删号/管理员强制登出，**会话 + refresh token + admin API token 一起退役**，并经 back-channel logout 通知各依赖方 | Dashboard → Directory（每用户 Sessions 面板） | `user.sessions_revoked` / `user.session_revoked` 审计；security.md §3 |
| 授权有效期 | admin API token 默认 90 天过期，创建时可给 `expires_in_days`，token 不能再造 token | My security → API tokens | `api_token.create` 审计 |

## 4. 安全计算环境 — 入侵防范 & 数据完整性（与身份面相关部分）

| 要求（三级） | Signet 机制 | 配置位置 | 证据 |
|---|---|---|---|
| 最小安装/漏洞修补 | 单一二进制、无运行时插件；依赖通告由 CI 的 `cargo audit` 把关 | 发布流程 | CHANGELOG 安全条目 |
| 数据完整性 — 传输校验 | Webhook 投递带 **HMAC 签名**（`x-signet-signature`），投递结果落库可查 | Dashboard → Webhooks | `webhook.create` / `webhook.update` / `webhook.delete` 审计；security.md §6.5 |
| 剩余信息保护 | 会话与 token 材料一律**哈希存储**（SHA-256）；口令与恢复码 Argon2；客户端 secret 为带应用 pepper 的 HMAC-SHA256；TOTP 密钥 AES-256-GCM | —（设计使然） | security.md §1 |
| 个人信息保护 | `email_verified` 语义有文档；claim 按 scope 裁剪（`email`/`profile`/`phone`/`groups` 各归各的 scope）；授权行为审计**含 scope 集与是否扩权** | Dashboard → Applications；Settings | `oauth.consent_grant` / `oauth.consent_revoke` 审计 |

## 5. 安全计算环境 — 安全审计

| 要求（三级） | Signet 机制 | 配置位置 | 证据 |
|---|---|---|---|
| a) 覆盖每个用户/操作 | 登录成败、管理员操作、CLI 操作（`cli` 身份）、SCIM/目录写入全部审计——100+ 个 action；常规流量「保持静默」由穷尽测试逐项分类，不是漏记 | —（设计使然） | `GET /admin/audit-logs/facets` 即实时 action 清单 |
| b) 审计记录内容 | 每行：操作者（邮箱/角色）、action、资源类型/ID、detail JSON、**IP**、**UA（解析出浏览器/OS）**、时间戳、客户端归因（TEXT 快照，客户端删除后仍在） | — | Dashboard → Audit logs（点行看完整 detail） |
| c) 审计记录不可删除/修改 | 审计行**没有删除 API 也没有界面**；retention 清理是唯一移除路径 | `SIGNET_AUDIT_RETENTION_DAYS`（默认 **180 天** ≥ 6 个月；下限 1，可运行时调整） | security.md §6.2 |
| d) 审计保护，防止未经授权的中断 | 审计写入失败随操作失败而失败，不静默丢记录（适用处与业务同事务）；小时清扫只删**过期**行 | — | security.md §6.1–6.2 |
| 审计查阅/报表 | 审计页支持 action/操作者/客户端过滤、facet 清单、**CSV 导出**（按权限过滤，上限 5 万行）；每条事件自动 fan-out 到 webhook（可全订或按 action 订阅）供 SIEM 采集 | Dashboard → Audit logs、Webhooks | security.md §6.5 |
| 审计记录完整性验证 | 每条审计行按写入顺序携带 `row_hash = SHA256(prev_row_hash ‖ 规范化行内容)`（migration 054），盖章在锁内完成、并发写入不会分叉链；`signet audit verify` 走查留存链并报告首个断裂点（改动的 detail、被删的中间行、伪造行）。完整性在「留存的已链范围」内可验证——最早留存的行即信任锚点；哈希功能启用前写入的行报告为未链 | `signet audit verify`（CLI，只读，断裂时非零退出） | security.md §6.3 |

## 6. 账号治理（等保「安全运维管理」中的账号相关控制）

| 要求 | Signet 机制 | 配置位置 | 证据 |
|---|---|---|---|
| 账号生命周期（创建/变更/停用/删除留痕） | 每次流转都有审计：`user.create` / `user.import` / `user.update` / `user.disable` / `user.enable` / `user.delete`；目录同步逐条审计（`directory.user.created` / `directory.user.disabled` / …）并注明来源 | Dashboard → Directory | 审计行；同步冲突 `directory.conflict.opened` / `.resolved` |
| 停用账号的下游一致 | 停用/删除/批量停用会通知每个依赖方（back-channel logout）并告警账户；一次同步要停用**超过半数**来源账号时拒绝执行（防批量误停用熔断），仅 CLI `--force` 可显式越过 | Dashboard → Directory；`signet sync run --force`（仅 CLI） | `directory.user.disable_held` 审计；security.md §2.7 |
| 首账号/管理员唯一性 | `/setup` 仅创建一次首位管理员；管理员拿不到彼此的凭证；同伴管理员只有 reset 恢复（一次性 operator 链接，CLI 同样适用），全程审计 | Dashboard → Settings | `setup.complete` / `admin.create` 审计；security.md §2.10 |
| 多余/过期账号清理 | 因目录来源被停用的账户，告警里写明来源与原因；SCIM token 轮换/吊销随之收走它授予的访问路径 | Dashboard → Directory | `scim.token_rotate` / `scim.token_revoke` 审计 |
| 口令定期更换 | `password_max_age_days`（默认 0 = 关闭）：登录验密时发现口令超过窗口即置 `must_change_password`，在任何会话产生之前落在强制改密挑战上。密码不归 Signet 管的账号（目录在管、SCIM 托管、无本地哈希）跳过 | Dashboard → Settings → Access；环境变量 `SIGNET_PASSWORD_MAX_AGE_DAYS` | `auth.password_change`（`forced: true`）；security.md §2.2 |

## 7. 授权留痕（证据链）

测评人若要「展示一次授权的完整生命周期」，可在 Dashboard → Audit logs
按这条线索走：

1. **授予** — `oauth.consent_grant` 记录客户端、确切 scope 集以及是否
   扩大了既有授权（扩权会告警账户本人）。
2. **变更** — `client.update` 的 detail 带 before/after；secret 轮换是
   `client.rotate_secret`（secret 本身永不入日志）；动态注册是
   `client.register` / `client.registration_token`。
3. **使用** — 经该客户端的登录是 `auth.login`（带客户端归因）；token
   签发量见 `/metrics` 业务计数。
4. **撤销** — `oauth.consent_revoke`（用户侧撤销同时收走该客户端的
   refresh token）、`client.disable` / `client.delete`（管理员侧）、设备码
   授权为 `oauth.device_revoke`。
5. **护栏** — 「告警开关变更」通知**无视开关本身**（关告警这件事本身就会
   告警其他管理员），审计链路无法被悄悄静音。

## 8. 硬件令牌（鉴别载体的硬件形态）

Signet 的第二因子基于 WebAuthn/passkey：**硬件认证器**（YubiKey、实体
钥匙、或作为漫游认证器的手机）注册为 passkey，即满足「物理电子身份鉴别
介质」这一读法。

- 注册：Dashboard → My security → Passkeys（`/api/v1/me/passkeys/*`）；
  公钥以 `webauthn-rs` 的 `Passkey` JSON 存储，每次登录校验签名计数器。
- 登录：`/api/v1/passkeys/*` 建立会话并写 `auth.login (mfa: passkey)`；
  口令面临的本地闸门（强制改密、强制 MFA）对 passkey 同样生效。
- 边界：Signet **不做 attestation 校验**（接受任何 WebAuthn 认证器，
  不绑定特定型号设备）；这是写明的 scope 界线而非暗缺口，见
  [尚未实现清单](./README.md#尚未实现)。

---

## 明确不在范围内（有意为之）

以下是 scope 说明而非遗漏：现有能力以别的方式覆盖了要求，或控制项属于
另一层。

- **短信验证的手机绑定** — `phone` 是未验证的联系信息；完整短信因子需要
  网关、发送限流与重放保护。
- **Attestation 绑定** — 接受任何 WebAuthn 认证器（见 §8）。
- **RFC 5424 syslog 输出** — 未实现；webhook 已携带全部事件，Elastic 侧
  摄取由 [ECS 映射](../ecs.md) 覆盖。syslog 出口属于后续工作。

## 尚未实现

权威清单在[文档目录](./README.md#尚未实现)。截至本页撰写时新增：
WebAuthn attestation 绑定。
