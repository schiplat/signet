# Signet 集成对接指南（RFC 7591 · Webhooks · SCIM）

> [English](../integrations.md) · 简体中文

本文给出 Signet 三类「机器对机器」集成接口的对接示例：**动态客户端注册（RFC 7591）**、**Webhooks 事件推送（含飞书）**、**SCIM v2 目录同步**。

相关文档：[设计总览](./design.md) · [OIDC 客户端对接](./client-integration.md) · [Dashboard API](./api-v1.md) · [安全设计](./security.md)

| 接口 | 前缀 | 用途 | 鉴权 |
|------|------|------|------|
| OIDC 动态注册 | `/oauth/register` | 业务系统自助登记客户端 | 一次性注册 token（admin 签发） |
| Webhooks | `/api/v1/admin/webhooks` | 审计事件实时推送到外部系统 | admin session（管理）/ 无（投递） |
| SCIM v2 | `/scim/v2/*` | 企业目录（Okta/Entra）同步用户与组 | `Bearer <SIGNET_SCIM_BEARER_TOKEN>` |

> 约定：下文 `$ISSUER` 为 Signet 基址（开发 `http://localhost:8443`，生产 `https://sso.example.com`）。所有 admin 管理端点均需先登录拿 `signet_session` Cookie，示例用 `-b /tmp/signet_cookies.txt` 表示。

---

## 1. OAuth 动态客户端注册（RFC 7591）

让业务系统**自助**登记一个 OAuth 客户端，无需管理员在后台手动建。设计要点：

- 必须持有一个**一次性 initial access token**（由 admin 签发，24 小时有效、用后即焚）。
- 支持放在 `Authorization: Bearer <token>` 头，或放在 JSON body 的 `initial_access_token` 字段。
- 返回的 `client_secret` **只展示这一次**。

### 1.1 签发注册 token（admin）

```bash
curl -s -b /tmp/signet_cookies.txt \
  -X POST "$ISSUER/api/v1/admin/clients/registration-tokens"
```

```json
{ "token": "9fG3...", "expires_at": "2026-08-14T03:00:00Z" }
```

`token` 只返回一次，服务端仅存其 SHA-256 哈希。

### 1.2 用 token 注册客户端

```bash
curl -s -X POST "$ISSUER/oauth/register" \
  -H 'Content-Type: application/json' \
  -d '{
    "client_name": "demo-app-web",
    "redirect_uris": ["http://localhost:3000/auth/callback"],
    "initial_access_token": "9fG3..."
  }'
```

成功响应（201）：

```json
{
  "client_id": "sgn_cl_abc123...",
  "client_secret": "sgn_cs_5kQ...",
  "client_id_issued_at": 1755057600,
  "client_secret_expires_at": 0,
  "redirect_uris": ["http://localhost:3000/auth/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "client_secret_basic"
}
```

### 1.3 校验规则

| 字段 | 规则 |
|------|------|
| `redirect_uris` | 必填，至少 1 条；必须 `http(s)://` 开头；**不得含 `#` 片段**；去重排序 |
| `scopes` / `scope` | 可选；若提供必须包含 `openid`。`scopes`（数组）为本服务原生形态；同时接受 RFC 7591 标准的空格分隔 `scope` 字符串，两者同时出现时以 `scopes` 为准 |
| `client_name` | 可选展示名 |
| `grant_types` | 请求字段当前忽略，固定写入 `authorization_code` + `refresh_token`；**存储的 grant 列表会在 authorize/token 处强制** |

响应中**不返回** `registration_access_token` / `registration_client_uri`：本服务没有 RFC 7591 的客户端管理端点（`GET/PUT /oauth/register/{client_id}`），返回它们只会让标准客户端去请求一个 404。注册后的客户端在 Dashboard → Clients 管理。

注册出的客户端默认：`ip_allowlist_enabled=false`（不限制源 IP）、scopes `openid profile email`。PKCE S256 对所有客户端无条件强制（无开关字段）。

### 1.4 错误码

| 场景 | 响应 |
|------|------|
| 缺 token | `401 missing initial access token` |
| token 无效/过期/已用过 | `401 invalid or expired registration token` |
| `redirect_uris` 空或非 http(s) | `400` |
| `scopes` 缺 `openid` | `400 scopes must include openid` |

---

## 2. Webhooks 事件推送

每次审计事件落库后，Signet **异步** POST 到所有启用的 webhook。两种投递类型 `kind`：

| kind | 行为 |
|------|------|
| `generic`（默认） | 原始审计 JSON 原样 POST；签名放请求头 `x-signet-signature` |
| `feishu` | 渲染为飞书交互卡片；签名（加签）写入 body |

### 2.1 管理 API（admin）

```bash
# 列表
curl -s -b /tmp/signet_cookies.txt "$ISSUER/api/v1/admin/webhooks"

# 新建（generic）
curl -s -b /tmp/signet_cookies.txt -X POST "$ISSUER/api/v1/admin/webhooks" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://hooks.example.com/audit","secret":"my-hmac-secret","kind":"generic"}'

# 新建（飞书）
curl -s -b /tmp/signet_cookies.txt -X POST "$ISSUER/api/v1/admin/webhooks" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://open.feishu.cn/open-apis/bot/v2/hook/xxx","kind":"feishu","secret":"飞书加签secret"}'

# 就地编辑：轮换 URL、切换类型、替换或清除密钥、启停、替换订阅。
# 每个字段均可选，省略的字段保持原值。
curl -s -b /tmp/signet_cookies.txt -X PATCH "$ISSUER/api/v1/admin/webhooks/{id}" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://hooks.example.com/audit-v2","kind":"generic","secret":"新的hmac-secret","enabled":true,"events":["auth.login_failed","user.disable"]}'

# 移除签名密钥（此后投递不签名）
curl -s -b /tmp/signet_cookies.txt -X PATCH "$ISSUER/api/v1/admin/webhooks/{id}" \
  -H 'Content-Type: application/json' \
  -d '{"clear_secret":true}'

# 删除
curl -s -b /tmp/signet_cookies.txt -X DELETE "$ISSUER/api/v1/admin/webhooks/{id}"

# 投递历史（分页）：limit 默认 20、上限 100；offset 越界回落到最后一页
curl -s -b /tmp/signet_cookies.txt \
  "$ISSUER/api/v1/admin/webhooks/{id}/deliveries?limit=20&offset=0"
```

创建请求体：`{ "url": string, "secret"?: string, "kind"?: "generic" | "feishu" }`（`kind` 缺省 `generic`；`secret` 缺省不签名/不加签）。

编辑请求体：`{ "url"?, "kind"?, "secret"?, "clear_secret"?, "enabled"?, "events"? }` —— 每个字段均可选，省略的字段保持原值；`clear_secret: true` 移除签名密钥；`events` 空/缺省 = 订阅全部事件。轮换后的 URL 会重新过出站守卫（http(s)、公网可达），编辑无法把 webhook 悄悄指回部署自身网络。

投递历史的响应为 `{ items: [...], total, limit, offset }`。每条记录带 join 出来的审计 `action` / `actor_email`（审计行已被清理时为 null）、该事件 outbox 重试中的 `attempt` 序号、`duration_ms`、传输层 `error`，以及 `response_body`——接收端自己返回的非 2xx 响应体，截断到 512 字节，成功时不保存。

> 管理台「**Webhooks**」页提供同样能力的图形界面（编辑弹框可轮换 URL/kind/密钥、启停、改订阅，以及分页的投递历史弹框），推荐日常用 UI。

### 2.2 事件负载（payload）

两类 webhook 都基于同一份审计事件：

```json
{
  "id": "0f0e...",
  "action": "auth.login",
  "resource_type": "user",
  "resource_id": "0f0e...",
  "actor_user_id": "0f0e...",
  "actor_email": "admin@example.com",
  "actor_role": "admin",
  "detail": { "...": "..." },
  "ip": "203.0.113.7",
  "browser": "Chrome",
  "os": "macOS",
  "created_at": "2026-08-13T03:00:00Z"
}
```

### 2.3 generic：签名头

- 头 `x-signet-event`：事件 `id`。
- 头 `x-signet-timestamp`：Unix 秒，Signet 签名负载的时间。
- 头 `x-signet-signature`：`sha256=t=<ts>,id=<event_id>,v1=<hex>`，其中
  `<hex> = HMAC-SHA256(key = secret, msg = "t=<ts>.id=<event_id>.<请求体原始字节>")`。

时间戳在签名消息之内，重放窗口由接收端自行决定（例如拒绝签名时间早于
5 分钟的负载）；事件 id 把签名绑定到具体投递，签名覆盖的就是发出的字节。

接收端验签示例（Python）：

```python
import hashlib, hmac, time

sig_header = request.headers.get("x-signet-signature")  # "sha256=t=...,id=...,v1=..."
fields = dict(p.split("=", 1) for p in sig_header.removeprefix("sha256=").split(","))
ts, event_id, v1 = fields["t"], fields["id"], fields["v1"]

# 重放窗口由接收端决定。
assert abs(time.time() - int(ts)) < 300

signed = f"t={ts}.id={event_id}.".encode() + request.data
expected = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
assert hmac.compare_digest(v1, expected)
assert hmac.compare_digest(event_id, request.headers.get("x-signet-event", ""))
```

webhook 配置的 secret 无法解密（Signet 侧更换过 `encryption.key`）时，投递
**直接失败**而不是降级为不签名——已配置的通道就是已认证的通道，无法验签的
负载应当被拒绝。

### 2.4 feishu：卡片 + 加签

**消息体**为飞书交互卡片（`msg_type: interactive`），标题 `Signet · <action>`，正文含操作者/动作/资源/IP/设备/详情，脚注含时间与事件 id。

**加签**（仅当机器人开启「签名校验」且 webhook 填了 `secret` 时）：

```text
sign = Base64( HMAC-SHA256( key = timestamp + "\n" + secret, msg = "" ) )
```

`timestamp`（秒级）与 `sign` 两个字段**写入 body 顶层**（不是请求头）：

```json
{
  "timestamp": "1755057600",
  "sign": "xxxx",
  "msg_type": "interactive",
  "card": { "...": "..." }
}
```

飞书侧校验：`timestamp` 须在请求时刻 ±3600 秒内；算法见[飞书官方文档](https://open.feishu.cn/document/client-docs/bot-v3/add-custom-bot?lang=zh-CN)。

### 2.5 投递可靠性

- 投递**异步且持久**：审计写入为每个匹配的 webhook 入队一行 outbox 后立即返回，接收端或中继故障绝不阻塞被审计的操作。
- 后台 worker 按退避投递——`1m → 5m → 30m → 30m → 30m`，共 5 次；第 5 次失败后连同最后的错误一并丢弃。因此重启不会丢失已入队的投递（旧的 fire-and-forget 会）。
- 单次 HTTP 超时 10 秒；HTTP 2xx 在 `webhook_deliveries` 中记为 `success=true`，每次失败也连同错误记录在案。
- 每 10 秒跑一轮，每轮最多取 200 行到期记录并**串行**投递：积压分摊到多轮，而不是一个慢接收端长期拖住其他 webhook。

订阅（`events`）决定投递**哪些**审计动作；空列表表示全部事件。一条事件会扇出到所有匹配的已启用 webhook。

---

## 3. SCIM v2 目录同步

Signet 实现 **SCIM 2.0 Server** 侧，供 Okta / Entra ID / HR 系统**供给**用户与组。与 SSO 互补：SCIM 管「账号在不在、角色对不对」，SSO 管「能不能登录」。

### 3.1 启用

SCIM 的 bearer token 可在**管理后台 → Directory sync → SCIM v2** 里生成 / 轮换 / 吊销：

- 点击 **Generate token**（或 **Rotate token**）会返回一段新 token，**明文只显示一次**，请立即复制；库里只存哈希，之后无法回看。
- 点击 **Revoke** 立即禁用 SCIM 接口，直到下次生成。

也可以用环境变量作为**一次性种子**（仅在数据库里还没有 token 时生效）：

```text
SIGNET_SCIM_BEARER_TOKEN=change-me-scim-token
```

一旦数据库里存在 token（无论来自 UI 还是 env 种子），env 就不再干预，后续以 UI 轮换为准。未配置 token 时，整个 `/scim/v2/*` 返回 `401 SCIM is not configured`。

所有请求必须带：

```http
Authorization: Bearer <token>
```

### 3.2 端点一览

| 方法/路径 | 说明 |
|-----------|------|
| `GET/POST /scim/v2/Users` | 列表 / 创建用户 |
| `GET/PUT/PATCH/DELETE /scim/v2/Users/{id}` | 详情 / 替换 / 部分更新 / 删除 |
| `GET/POST /scim/v2/Groups` | 列表 / 创建组 |
| `GET/PATCH/DELETE /scim/v2/Groups/{id}` | 详情 / 更新成员 / 删除组 |
| `GET /scim/v2/ServiceProviderConfig` | 能力声明（供目录系统探测） |

`{id}` 可用 **UUID**、**`externalId`** 或 **email** 三种任一值定位。

### 3.3 字段映射

| SCIM | Signet | 说明 |
|------|--------|------|
| `userName` | `users.email` | 登录名，必须含 `@` |
| `displayName` | `users.display_name` | 展示名 |
| `active` | `users.status` | `true`→`active`，`false`→`disabled` |
| `externalId` | `users.external_id` | 目录侧唯一 ID，幂等关联 |
| `password` | `users.password_hash` | 可选；缺省随机生成 |
| Group `displayName` | `users.groups[]` | 与 OIDC `groups` claim 同源 |

> SCIM User 资源中的 `groups[].value` 是 **Group 资源的 `id`**（`display` 才是组名）；没有对应 SCIM 组的本地组不会出现在该列表中。

### 3.4 示例

```bash
T="change-me-scim-token"
AUTH="Authorization: Bearer $T"
JSON="Content-Type: application/json"

# 能力声明
curl -s -H "$AUTH" "$ISSUER/scim/v2/ServiceProviderConfig"

# 创建用户
curl -s -X POST "$ISSUER/scim/v2/Users" -H "$AUTH" -H "$JSON" -d '{
  "userName": "alice@example.com",
  "displayName": "Alice",
  "externalId": "emp-001",
  "active": true
}'

# 列表（分页）
curl -s -H "$AUTH" "$ISSUER/scim/v2/Users?startIndex=1&count=50"

# 按 externalId 取
curl -s -H "$AUTH" "$ISSUER/scim/v2/Users/emp-001"

# 禁用（PATCH active=false）
curl -s -X PATCH "$ISSUER/scim/v2/Users/emp-001" -H "$AUTH" -H "$JSON" \
  -d '{"operations":[{"value":{"active":false}}]}'

# 删除（连带清除其会话）
curl -s -X DELETE "$ISSUER/scim/v2/Users/emp-001" -H "$AUTH"

# 创建组
curl -s -X POST "$ISSUER/scim/v2/Groups" -H "$AUTH" -H "$JSON" \
  -d '{"displayName":"engineering","externalId":"grp-001"}'

# 组加成员（member.value 填用户 UUID）
curl -s -X PATCH "$ISSUER/scim/v2/Groups/grp-001" -H "$AUTH" -H "$JSON" \
  -d '{"operations":[{"value":[{"value":"<user-uuid>"}]}]}'
```

### 3.5 实现说明与限制

- 每次操作均写审计（`scim.user.create` / `scim.user.delete` / `scim.group.*` 等），actor 为空。
- 创建的用户角色固定为 `user`（非 admin/manager）；无公开注册。
- **staff 账号不在 SCIM 的权限范围内。** 对 admin / manager 的 `PUT`、`PATCH`、`DELETE` 一律返回 **403**，除非该账号是 SCIM 自己创建的（或在被提升之前就已由 SCIM 托管）—— 这枚 bearer token 用来推送用户，不等于授予 Signet 的管理权。通过写入来接管普通的本地账号仍然可行。
- **会禁用最后一个活跃管理员的写入会被拒绝**（**400**），理由与管理端 API 的拒绝相同：没有活跃管理员时 `/setup` 会重新开放。
- **组 PATCH 支持 `add` / `remove` / `replace` 三种 `op`**（`members` 属性；`remove` 可带 `members[value eq "<id>"]` 过滤或省略值表示清空，`replace` 表示成员集合整体替换）；对 `displayName` 等其他属性的操作会被忽略而非误当成员变更；删除组会把成员从 `users.groups[]` / `directory_groups[]` 两列都移除。
- `bulk`、`filter`、`sort`、`etag`、`changePassword` 等能力在 `ServiceProviderConfig` 中声明为 `supported: false`。请求若仍带 `filter`，返回 **400** 而不是静默返回整个目录。
- 未配置 token 时整体禁用；token 明文不落库（只存哈希），生成后仅展示一次。

---

## 4. 排错

| 现象 | 原因 |
|------|------|
| 注册返回 `401 missing initial access token` | 未传 token 头/字段 |
| 注册返回 `401 invalid or expired registration token` | token 过期或已被用掉（一次性） |
| webhook 投递无反应 | 看 `webhook_deliveries` 的 `status_code`/`error`；飞书若开了加签而 secret 没填会 93000 系列错误 |
| SCIM 一律 `401 SCIM is not configured` | 尚未生成 token（后台未生成，且无 env 种子） |
| SCIM `401 invalid SCIM bearer token` | `Authorization: Bearer` 值与已配置 token 不一致（或 token 已轮换/吊销） |
| SCIM 建用户 `400 userName already exists` | `users_email_key` 唯一约束命中 |

## 5. 服务间调用（client_credentials）

后端服务 A 调用服务 B 时，可以以**自身**身份（无用户参与）走 client_credentials
授权模式。先把调用方注册为 OAuth 客户端并勾选 `client_credentials` grant
（Dashboard → Clients，或 `POST /api/v1/admin/clients` 时带
`"grant_types": ["authorization_code", "client_credentials"]`），然后按需铸造 token：

```sh
curl -s https://sso.example.com/oauth/token \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d grant_type=client_credentials \
  -d "scope=reports.read"
```

- 响应携带 `access_token`（JWT，`sub` = `client_id`，无用户 claims）与
  `expires_in`；没有 refresh token —— 过期就重新铸造。
- `scope` 只能是客户端注册范围的子集，超出即拒绝。
- 接收方用 JWKS 本地验 JWT（`sub` 是客户端、`aud` 是 issuer），或调
  `POST /oauth/introspect` 用自己的凭证反查。
- scope 让服务主体可审计：在客户端上维护 `reports.read` 风格的命名，并在
  上游按 scope 鉴权，与对待用户一致。
