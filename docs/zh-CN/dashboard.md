# Signet Dashboard（管理台）

> [English](../dashboard.md) · 简体中文

Vue 3 + Vite + Tailwind CSS v4，构建产物嵌入 Rust（`rust-embed`）。  
开发：`dashboard/` 下 `pnpm dev`（代理 `/api` → `:8443`）。

相关：[api-v1.md](./api-v1.md) · [mfa.md](./mfa.md) · [client-integration.md](./client-integration.md)

---

## 1. 角色与导航

侧边栏将 staff 区域分组：**Access**（Directory）、**Identity**（Applications / Providers / Devices / Consents）、**Observability**（Audit logs、Webhooks）与 **System**（My apps、My security、Settings、Directory sync）。侧边栏结构是所有页面头部 trail 的同一数据源：每个页面第一行是 `分组 › 页面名`（如 `Identity › Applications`），独立页面（Overview）只有页面名。顶栏不再命名任何页面：左侧是侧栏折叠按钮与全局搜索（仅 staff），右侧是通知铃铛与账户菜单。页面名归页面头部所有；内容页在头部之后以一行描述与动作开头，不再重复标题。

| 角色 | 可见区域 |
|------|----------|
| `admin` | 全部，包括 admin 专属页：Providers、Settings、Webhooks、Directory sync |
| `manager` | Overview、Directory、Applications、Devices、Consents、Audit logs（无 admin 专属页；审计不含删除类） |
| `member` | My apps、My security；账户菜单（资料 / 密码 / 2FA / 会话） |

**My security**（`/activity`，路由名沿旧）对所有角色可见：非 staff 登录后默认落到该页，展示个人安全摘要 + 当前用户自己的登录与账号/安全操作记录。

### 全局搜索（仅 staff）

staff 在顶栏获得一个搜索框（⌘K / Ctrl+K 聚焦）。它按调用者可打开的列表搜索名称、ID 与邮箱——绝不搜密钥、令牌或审计载荷——范围 chips 由服务端 `searched` 数组渲染，调用者无权访问的类型直接缺席（是权限，不是错误）：manager 可搜用户、组、应用、设备、授权与审计（删除类事件仍隐藏）；admin 另可搜身份源、Webhooks 与目录源。命中项跳到对应列表页并按同一关键词过滤（`?q=`）；组命中则在 Directory 组树中选中该组（`?group=`）。

路由守卫：`meta.staff` / `meta.admin`。

---

## 2. 页面能力

### My security（通用）

- 顶部**个人安全摘要卡**：上次登录（时间 + 浏览器/系统）、活跃会话数、2FA 状态 + passkey 数量、已授权应用数
- 下方为当前用户自己的登录与账号/安全操作记录（`GET /api/v1/me/activity`，按 `actor_user_id` 过滤，所有角色可用，响应含 `summary`）
- 分页浏览，含 IP / 浏览器 / 系统与时间；空状态给出提示
- 定位为「个人视角」，与 Overview 的「全局运营视角」区分
- 下方为**安全告警邮件**：账户侧告警是本人的偏好（`GET/PATCH /api/v1/me/alerts`），常用项直出、其余在 **Advanced** 下。实例总开关与管理侧告警不在此处编辑；任一因素导致不投递时该分区会说明

### 注册（公开，`/signup`）

无需登录即可访问，但只有 **Settings → Public sign-up** 已开启且 SMTP / CAPTCHA 都已配置时才显示表单；否则页面提示注册未开放并返回登录，登录页也不会显示 **Create account**。

- 表单包含可选显示名、邮箱、密码 + 确认密码与 CAPTCHA。提交后统一进入“请查收邮件”，不暴露邮箱是否已注册。
- 邮件链接打开 `/signup/confirm#token=…`（token 放在 fragment，浏览器不会发给服务端，也不会进访问日志），页面需要点击 **Activate account** 才真正建号（避免邮件扫描器预取链接直接消费 token）。激活后回到 `/login?signup=verified`，仍需用刚设置的密码登录。
- 新账号是普通 `member`、无分组；过期/已用链接提供 **Start over**，已注册地址引导回登录。

### My apps（通用，`/my-apps`）

GitHub「Developer settings」式自助注册：**任何登录用户**都可申请 OAuth 客户端并成为其 owner，无需管理员审批。

- **Register an application**：填应用名（必填，展示在 consent 页）+ 回调地址（必填，http(s)、无 fragment）+ 可选 scopes（缺省 `openid profile email`）；提交即得 `client_id`，`client_secret` 只展示一次（附 `.env` / `config.toml` 对接片段）
- 默认形态与 RFC 7591 动态注册一致：`authorization_code` + `refresh_token`、PKCE、无 IP 白名单
- Owner 可自助：**Edit**（改名称 / 回调地址，行内按钮）、**Rotate**（轮换 secret，旧 secret 立即失效）、**Delete**（连带删除该 client 的授权记录与 token）——后两者在行尾 `⋮` 菜单
- 只能看到并操作自己创建的 client；管理员仍在 **Clients** 页全局管理（可看到 **Name** 与 **Owner** 列）
- 后端：`/api/v1/me/clients*`，审计沿用 `client.create / client.update / client.rotate_secret / client.delete`，`detail.via="self_service"`

### Overview

- **Get started 引导（admin 首次登录默认展示，醒目卡片）**：5 项**带校验**的检查 —— 管理员账号、Issuer（是否为默认值 / 是否与当前访问 origin 一致 / 非 localhost 是否用了 https）、邮件中继（host 与 From 是否齐全，而不只是"已配置"）、首个应用（至少一个启用且 redirect URI 合法）、以及建议性的**第二管理员**（`/setup` 每个实例只开放一次，第二个管理员是第一个丢失时的恢复路径）。状态分为 **Done / Needs attention / To do**，分段进度条 + 警告计数；支持 **Re-check** 重新读取服务端状态（面板只读，不修改任何配置）。**必填项（Issuer、首个应用；管理员账号隐含完成）未通过前禁止 Dismiss**（X 与按钮均禁用，并提示原因）；SMTP 与第二管理员为建议项，不阻塞关闭。关闭后通过页头 `Setup guide · n/5` 重新打开
- 用户 / 角色 / 客户端汇总（全局统计卡）
- **目录同步待决策**：上游条目因 email / 用户名冲突等待决策时，页面底部出现一个小事件流——最新在前、最多展示三条，每行带人名、冲突原因与来源，更早的折进「+ n more」；每行都指向 **Directory sync**（决策只在那一处做），没有待决策时整块不出现
- **登录趋势**：近 30 日一张图叠加 **当日 / 7 日滚动 / 30 日滚动** 登录次数；右上角仍显示当前 24h·7d·30d 合计
- **Logins by app**：近 30 天各应用登录次数对比图（Top 10 横向条形；`(direct)` 归并展示）
- **Browsers / OS**：近 30 天登录事件的浏览器与操作系统分布图
- **Security posture（安全摘要）**：实时计数（近 7 天失败登录、锁定中的账号、MFA 覆盖 / 活跃用户、未过期会话）与解释它们的策略开关（全局 MFA、口令有效期、CAPTCHA、审计链覆盖行数）——运营方与测评人员一眼可读的安全态势快照；链的校验器仍是 `signet audit verify`。每个瓦片可点开查看背后的行；面板最多 200 行并显示真实总数（「Showing 200 of 12,400」），并给出通往对应列表页的链接（失败登录 → Audit logs，action 过滤随 `?action=` 带入；锁定 / 未绑 MFA / 会话 → Directory），由列表页负责过滤、分页与导出
- 登录明细统一在 **Audit logs** 查看（Overview 不内嵌最近登录列表，避免与 Audit logs / Activity 重复）

### Directory（staff）

Users 与组织树合并为一页（`/directory`），左侧组织、右侧当前节点的用户表：

- **左侧树**：`All users` / `Ungrouped` 两个虚拟节点 + 部门/组树（`kind = department | group`，来源徽章与直接成员数）；顶部 `+` 新建组/部门，支持改名、移动（拒环）、删除（仅 admin，子节点上移）
- **右侧完整用户表**：沿用原有 Users 能力 —— 搜索、排序、分页、Import JSON / Export CSV（均带当前组过滤）、New User（默认加入当前选中组）、批量 Freeze、行操作 Edit / Freeze·Unfreeze / Reset 2FA / Delete；选中本地组时行菜单额外提供 **Remove from this group**。每行带三个实时计数：
  - **Apps**：点击查看该用户可登录的平台（每条授权一行，含平台启用状态、scopes、授权时间），管理员可逐平台 **Revoke**——撤销授权并吊销该平台持有的此用户 refresh token，平台随即无法再代表其行动
  - **Sessions**：该账号当前活跃会话数；点击打开会话面板——每台设备一行，含平台（与审计行同源解析）、登录时间、最近活跃时间与 Client IP，可对单台设备 **Sign out**（自助语义：该设备需重新登录，不触发 RP back-channel logout——单踢一台不是账号级登出）；底部 **Revoke all sessions** 为账号级操作（RP 全部收到登出通知、令牌一并失效）
  - **SSO**：已绑定的第三方身份；点击徽章打开身份面板，管理员可 **Unlink** 解绑（与自助解绑同一条「至少保留一种登录方式」守卫，且账号方必收解绑告警）
- **过滤**：选中组/部门只显示其直接成员；有子节点时出现 **Include sub-groups** 开关，开启后递归包含后代（仅影响列表，不改变 OIDC claim）
- **来源归属**：`scim` / `directory` 节点可移动，但名称、成员与删除归来源；选中时提供 **Add members**（仅 local）
- 用户字段与操作细节：MFA / SSO 列、实时查重、Edit 角色/状态/Require MFA/Groups/Phone/密码等；Phone 仍可新建/编辑并出现在 CSV 导出中，但列表不再单列展示；`/users`、`/groups` 重定向到 `/directory`

### Identity（staff；Providers 仅 admin）

登录参与方，一页一事：

- **Applications**（`/clients`）——原 Clients 页（OAuth 客户端注册与管理）
- **Providers**（`/providers`，admin）——用户用于登录的上游身份提供方：新增 / 编辑 / 删除 / 启用停用 GitHub / Google / 飞书 / WeChat 开放平台 / 钉钉 / 企业微信 / 通用 OIDC，一个 provider 一行——provider（图标、名称、code、关闭时带 `Disabled` chip）、**Check**（真实状态，见下）、类型（OIDC 附 issuer）、绑定账号数，行内 **Test** 按钮加动作菜单，已启用的排前面。Callback URL 属于配置期产物：页面只在顶部展示一次**共享 URL pattern**，每个 provider 的确切地址在其编辑弹框内（编辑时 secret 留空表示「保持不变」，secret 永不回显）。**Test** 跑真实登录链路的第一腿（与登录同一 adapter）：钉钉/企微/飞书换取 org/app/corp token，GitHub 打 token 端点探测（兼容 classic OAuth app 与 GitHub App 的 OAuth 凭据），Google 发 refresh-grant 探测，微信发探测 code，OIDC 实时跑 discovery——结果落库，Check 显示最近一次结论及时间（绿 `Verified`、红 `Failed`、灰 `Not checked`）。失败时该行下方自动展开完整错误——写明测的是哪条链路（端点、凭据来源）并附上游原话；凭据与 query 串永不回显。弹框按操作顺序组织：类型与名称（名称与 code 由类型自动建议，手改后不再覆盖）、凭据（附各类型控制台指引；企业微信额外必填 `agent_id`）、可直接复制回 provider 控制台的**确切回调地址**；通用 OIDC 额外提供 **Check** 按钮实时拉取 discovery 文档（不走缓存）并展示读到的端点——issuer 写错在这里暴露，而不是第一次登录时。本页只管**登录**；把人从目录同步进来在 **Directory sync** 配置
- **Devices**（`/devices`）——全实例的设备授权流程记录，可对 pending / approved 的授权 **Revoke**（approved 授权对应的 refresh token 一并吊销）；用户侧的批准页仍是 `/device`
- **Consents**（`/consents`）——全实例的账号→应用授权总表（含 scopes），支持搜索，可逐条 **Withdraw**

### Clients

路由保持 `/clients`，即 Identity → Applications 页。

- **Manager 边界**：轮换密钥、启用/停用、修改 redirect 目标/grant/back-channel 登录 URI 均为管理员操作——manager 看到这些字段为只读，行菜单里也没有这些项。名称、scopes、IP 白名单仍可由 manager 编辑
- 注册 / Edit / Enable·Disable / Rotate secret；Delete 仅 admin
- **Register Client 只保留必填**：Client ID、Redirect URIs；其余（Post-logout URIs、Scopes、IP 白名单）收进 **Advanced options** 折叠。**IP 白名单默认关闭**（与 RFC 7591 动态注册一致），需要时再开，避免试用被 CIDR 拦住
- 行内直接展示 **Test drive**、**Edit**；**Rotate secret / Disable·Enable / Delete** 收进行尾 `⋮` 菜单（菜单渲染到 body 并跟随滚动，避免被表格 overflow 裁切）
- Disabled 行视觉标注  
- **Name / Owner 列**：Name 为应用显示名（旧数据为空显示 `—`）；Owner 为自助注册者邮箱（管理员创建或无主显示 `—`），Edit 弹窗内也会提示该归属人可在 My apps 页自行管理
- **Source IP**：默认新建开启白名单；可关闭为 Unrestricted；Edit 可改 CIDR 列表
- 授权码流程始终要求 PKCE S256（无开关）  

### Audit logs

- 搜索（含 IP）、action / 应用（App）/ 浏览器 / OS 过滤、列排序（含 **Login IP**）  
- 展示 actor、IP、应用（`client_id` 徽标）、浏览器/OS（**Device** 列）、action、resource  
- **点击任意行**查看事件详情（含应用、完整 detail JSON 与 User-Agent）  
- **Export CSV**：导出当前过滤结果的 CSV（含 `client_id` 列）  

### Settings（admin only）

左侧子导航按 General / Access / Operations / Developer 分区，一次显示一个分区（窄屏为横向滚动标签）；当前分区记录在 `?section=`，刷新或分享链接会停留在同一分区：

- **Server identity**：issuer（来源标注 `default` / `environment` / `saved here`）。优先级 **数据库 > `SIGNET_ISSUER` > 默认**：本页保存的值覆盖环境变量并即时生效（对端副本 30s 内收敛），首次保存后锁定，需显式 **Unlock to change**（风险确认 + 审计）才能再次修改；**Reset override** 清除保存值、回退到环境变量/默认（审计 `settings.issuer_reset`）。**每次保存前都会弹确认框**，列出影响（旧 token 失效、客户端与第三方 SSO 回调需同步更新）。输入框边输边校验——只接受绝对 http(s) origin，无 path、query、fragment 和凭据，保存值规范化（scheme/host 小写、省略默认端口），`HTTPS://SSO.Example.com` 与 `https://sso.example.com` 落库为同一字符串。允许保存 http issuer 并给出警告；**Require HTTPS**（默认关闭）将其升级为错误，并阻止 Reset 回退到 http 的环境变量/默认值。issuer 为 https 时响应携带 HSTS；Signet 自身不终结 TLS，其前置反向代理应负责重定向明文 http。同一张卡还**只读展示** **WebAuthn relying party**（RP ID / RP origin）：两者都由 issuer 派生、不可配置——WebAuthn 要求 RP origin 等于用户实际登录的 origin，单独存储的一对值会与网页可改的 issuer 漂移、且只有浏览器能发现；若 issuer 是 IP 地址则没有可用的 RP ID，此时 passkey 不可用。
- **Branding**：**Logo 上传**（PNG/JPEG/WebP，≤256 KB，拒绝 SVG；显示于侧栏与所有登录/重置/初始化/同意页，未设置时回退为名称首字母）。替换后 URL 带版本号，立即生效无需强刷。产品名不在此配置，由部署环境决定（`SIGNET_BRAND_NAME`，默认 "Signet"）
- **Security**：全局 **Require MFA for all users**
- **Security alerts**：哪些**管理侧**事件发送邮件（新增管理员、issuer/中继/CAPTCHA/运行时策略、密钥轮换、删除、SCIM，以及告警开关自身）+ 实例总开关。常用项直出，其余折进 **Advanced**，折叠标题标出其中已关闭的条数。个人的账户侧告警在 My security 页，不在此处。清单来自服务端事件目录，新增事件无需改前端。未配置中继（告警只进日志）与没有其他活跃管理员（管理面告警无人可收）时给出警告
- **Sign-in allowlist**（登录域名白名单）：登录/开户域名白名单；保存前提示是否会锁死当前管理员
- **Public sign-up**：默认关闭。单张 **Preflight** 清单展示全部检查：**Email relay**（host、port、可解析的 From）、**CAPTCHA**（provider、site key、secret），以及空域名白名单、验证链接指向 localhost/http 等提醒；每项标注 **Ready** / **Action needed** / **Advisory**，并只给一个去往对应配置分区的链接。存在阻塞项时无法保存为开启。**Re-check** 只重新读取当前配置，不改变开关。开启只会让登录页出现 **Create account** 与注册表单，不改变域名白名单或新账号的角色
- **SSO / federation**：**JIT provision on SSO**（首次第三方登录且已验证邮箱无本地用户时是否自动开户）
- **CAPTCHA**：Turnstile / hCaptcha，作用于登录与密码重置
- **Runtime policies**：会话/token 有效期、登录尝试与锁定、密码长度/历史、审计保留、全局限流；保存即生效，未保存的字段沿用环境变量
- **Email relay (SMTP)**：主机/端口/账号/From，保存后可发送测试邮件；密码只写不回显
- **API tokens**：admin API 机器凭据（PAT）。在此创建/吊销（或走 `/api/v1/admin/tokens`）；明文仅展示一次，库中只存哈希；列表显示属主、最近使用与过期时间

### Directory sync（admin only，`/directory-sync`）

目录用户进入 Signet 的两条路径，同页分卡：

- **Sources（拉取）**：LDAP、HTTP JSON 或组织平台（钉钉 / 企业微信 / 飞书）源，每行展示端点、调度、启停与**内联的最近一次运行**（状态 chip、多久之前、失败时带错误）——不用点开历史就能看出哪个源不健康；**New source** 打开新建/编辑弹窗（LDAP/HTTP 提供映射面板，组织平台为两字段表单），弹窗里的 **Test connection** 用表单当前值发起真实连接，保存之前就能验证；行菜单提供 **Edit**、**Sync now**、**Delete**。两个目录列同一人时优先级低者胜；关闭某源会停止其用户经该源登录，并把账号交还本地管理。同步冲突在列表上方的独立面板中处理（`directory.conflict.opened` / `.resolved`）
- **SCIM v2（推送）**：Okta / Entra ID / HR 系统调用的供给 API，是拉取源的推送对偶面。展示启用状态与端点，并提供 Bearer token 的 **生成 / 轮换 / 吊销**（明文仅展示一次，库中只存哈希）。它创建的账号保持 `scim_managed`：属性由上游写入，且豁免本地口令规则

### Webhooks（admin only，`/webhooks`）

审计链的出站面：每条审计事件都会推送到每个启用的订阅，因此这一页与 **Audit logs** 并列。

- 列出 / 新建 / 编辑 / 删除订阅，类型可选 **飞书（Feishu）**（自定义机器人，卡片渲染 + 签名校验）或 **Generic**（原始 JSON + `x-signet-signature` HMAC 头）
- 编辑弹框可轮换 URL、类型与签名密钥，启停投递，替换事件订阅，并可开启
  **Health alerts**（运维健康告警——同步过期 / 冲突 / outbox 积压，Alertmanager
  webhook 形态；见 deploy.md §4.8）
- 每个订阅有 **投递历史** 弹框：分页，一行一次 outbox 尝试，显示 action、尝试序号、状态与耗时；失败行可展开查看传输层错误与接收端返回的（已截断）响应体
- 旧的 `/integrations` 地址会重定向到本页。SCIM 供给已移入 **Directory sync**，WebAuthn relying party 已移入 **Settings → Server identity**。

### 账户菜单（右上角，全角色）

- Edit profile / Change password / **Two-factor auth** / **Active sessions** / **Passkeys** / **Linked accounts** / Log out  
- Two-factor auth：绑定 / 换绑 / 轮换恢复码；非强制时可 **Disable MFA**（强制时显示策略提示且不可禁用）  
- Edit profile：可改显示名与**联系电话**（手机实时查重、排除自身）  
- Active sessions：查看当前会话（IP、设备、时间），撤销单个或「除当前外全部」  
- Passkeys：列出 / 注册（WebAuthn） / 删除 passkey  
- **Linked accounts**：查看已绑定的第三方账号，可 **Unlink**；下方 **Link a provider** 列出所有已启用且尚未绑定的 provider（GitHub / Google / 飞书 / 微信 / OIDC），点击后跳转上游授权，回调绑到**当前登录用户**。也可在登录页先点第三方 → 未匹配时 15 分钟内用密码登录自动完成绑定（适用于任意已启用 provider）。  
- 恢复码一次性展示页提供 **Copy** 与 **Download**（含 enroll 与 regenerate 两种入口）

---

## 3. 登录 UX

1. 密码（或 **Passkey**，输入邮箱后一键登录）  
2. **第三方登录**：若管理员启用了 provider，密码表单下方出现 "or continue with" 分隔线与按钮（GitHub / Google / 飞书 / 微信 / 自定义 OIDC），点击后跳转上游授权  
3. **绑定结果**（回调后）：  
   - 已绑定或邮箱自动匹配 → 直接签发会话进入系统  
   - 尚无匹配本地账号 → 若开启 JIT 且上游有已验证邮箱，自动开户并登录；否则回登录页 `?sso_error=no_matching_account`（可 15 分钟内密码登录完成绑定）  
   - 已登录状态下走 SSO 回调 → 把该上游身份绑到当前用户  
4. 若 `mfa_required` → TOTP 或恢复码  
5. 若 `enroll_required` → 扫码绑定 → 一次性展示恢复码  
6. OIDC `return_to`（`/oauth/...`）完成后回跳授权  
7. 其他第三方失败同样回登录页并显示 `?sso_error=` 对应文案（`unknown_provider` / `provider_disabled` / `state_mismatch` / `upstream_error` / `access_denied` / `missing_code` / `email_required` 等）。用户在飞书等授权页拒绝时为 `access_denied`（友好提示，非系统故障）。`email_required`：飞书等未返回邮箱时拒绝首次绑定/登录，并提示开通邮箱权限（微信除外；已绑定身份可继续登录）。  
8. 忘记密码：登录页链接 → `/reset-password` 两步重置（请求 → 确认）
9. **Create account**：仅当管理员开启公开注册且 SMTP / CAPTCHA 就绪时，显示在 **Forgot password?** 旁 → `/signup`（见 §2）；激活后回登录页并提示已验证

详情与防接管规则见 [api-v1.md §12](./api-v1.md#12-第三方登录身份联邦)。

---

## 4. 键盘与无障碍

管理台可完全用键盘和读屏软件操作，以下行为是稳定的，可以依赖：

- **弹窗**（Clients、Users、My apps、Directory、Webhooks、账户菜单）：请求进行中时不会关闭；`Esc` 关闭；打开时焦点进入第一个输入框，关闭后回到触发它的控件；`Tab` 不会跑出弹窗，背后的页面不滚动。
- **一次性密钥弹窗是例外**：不绑定 `Esc`，因为密钥只显示一次——**Done** 是唯一出口。
- **确认框**（删除、冻结、轮换、撤销）打开时焦点落在 **Cancel**，`Enter` 不会条件反射地确认破坏性操作；`Esc` 取消。
- **表单字段都有真实 label**：点击 label 聚焦对应输入框，读屏会读出字段名。
- **全局搜索**（staff）：`⌘K` / `Ctrl+K` 聚焦并打开面板；`↑` / `↓` 移动选中，`Enter` 跳转，`Esc` 关闭。
- **只有浅色主题**：管理台不跟随操作系统的深色设置。

---

## 5. API 前缀

Dashboard 只调用 **`/api/v1/...`**。详见 [api-v1.md](./api-v1.md)。
