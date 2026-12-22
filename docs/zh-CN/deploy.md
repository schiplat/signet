# 构建与部署布局

> [English](../deploy.md) · 简体中文

Signet 把「造镜像」和「跑生产」拆在两个目录，避免根目录堆多个 compose。

| 目录 | 职责 |
|------|------|
| [`build/`](../../build/) | Dockerfile + **本地** compose（可选 Postgres） |
| [`deploy/`](../../deploy/) | **生产** compose（只拉镜像）；`.env` 由部署环境提供 |

日常开发仍以 `cargo run` + `pnpm dev` 为主；下面两套 compose 面向容器化联调与上线。

---

## 1. `build/` — 镜像与本地编排

| 文件 | 作用 |
|------|------|
| `Dockerfile` | 多阶段：构建 Dashboard → 编译 `signet` → 精简运行时镜像 |
| `Dockerfile.runtime` | CI 用：把已发布的各架构二进制打进多架构镜像，不在镜像里编译 |
| `docker-compose.yml` | 本地：用 `Dockerfile` 构建 `signet`；`--profile dev` 可选起 Postgres |

在**仓库根目录**执行：

```bash
# 仅本地 Postgres（宿主机端口 5433，库/用户/密码均为 signet）
docker compose -f build/docker-compose.yml --profile dev up -d db

# 构建并启动应用镜像（需仓库根目录 .env，含 SIGNET_DATABASE_URL）
docker compose -f build/docker-compose.yml up -d --build
```

`signet` 服务的 build context 是仓库根；`env_file` 指向 `../.env`。数据卷 `signet_data` 挂到容器内 `/app/data`（JWT / 加密密钥，见下）。

发版流水线（`build-signet-image.yml`）使用 `build/Dockerfile.runtime`，把 GitHub Release 里的 `linux-amd64` 与 `linux-arm64` 二进制打进同一个多架构 manifest，再推送到 ACR / Docker Hub；`docker pull` 会自动选择匹配架构。

---

## 2. `deploy/` — 生产编排

| 文件 | 作用 |
|------|------|
| `docker-compose.yml` | **只 pull** 镜像，不 build；加入外部网络 `manager-net` |
| `docker-compose.env-file.yml` | 可选 overlay：额外把 `deploy/.env` 注入容器 |

生产不在本 stack 内起数据库：通过 `SIGNET_DATABASE_URL` 连接已有 Postgres，主机名为 `manager-net` 上的 `postgres`。

环境变量是主路径：由部署系统注入，且 `SIGNET_DATABASE_URL` 为必填（不再回退到内置 localhost 默认值）：

```bash
cd deploy
export SIGNET_IMAGE="<registry>/<namespace>/signet:<tag>"
export SIGNET_DATABASE_URL="postgres://signet:<password>@postgres:5432/signet"
docker compose pull
docker compose up -d
```

dotenv 文件仍作为可选的兼容方式支持：

```bash
cd deploy
cp ../.env.example .env   # 设置 SIGNET_IMAGE 与 SIGNET_DATABASE_URL
docker compose -f docker-compose.yml -f docker-compose.env-file.yml up -d
```

base 文件 `environment:` 中的值优先于 `.env` 同名项；需要从文件加载更完整的配置（SMTP、metrics、可选集成）时使用 overlay。Buz 或其他流水线可以用自己的 secret store 提供任意一种形式。镜像 workflow 只发布镜像，不再上传任何配置包。

首次部署：打开 Issuer URL，Dashboard 跳转 `/setup` 创建首位管理员。

---

## 3. 密钥目录 `/app/data`

容器（以及本地默认路径 `./data/`）持久化两份密钥：

| 文件 | 用途 |
|------|------|
| `jwt_private.pem` | RS256，签发 / 校验 OIDC JWT |
| `encryption.key` | AES-256-GCM，加密落库敏感字段（如 TOTP secret） |

- 首次启动若不存在则自动生成。
- 生产挂载 Docker volume `signet_data` → `/app/data`；**丢失或轮换会使已发 token 失效、已存 TOTP 无法解密**。
- 仓库里的 `./data/` 仅本地产物，不随镜像分发。详见 [security.md §7](./security.md#7-密钥与配置)。

> **多实例共库必须共享同一把 `encryption.key`**：TOTP secret、webhook secret 都是按该 key 的 AES-GCM 密文落库。两个实例指向同一数据库但各持一把 key 时，会互相写出对方解不开的密文（症状：在实例 A 登记的 TOTP 在实例 B 报 base32 解码失败）。生产 compose 通过共享 `signet_data` volume 天然满足；自行分拆部署时务必让所有实例的 `SIGNET_ENCRYPTION_KEY_PATH` 指向同一份内容。启动时会把 key 指纹写入 `app_settings`（`crypto.encryption_key_fingerprint`）并校验，不一致直接拒绝启动——确属有意重新起 key 时，删除该行可重新武装检查（旧密文仍需自行处理）。`jwt_private.pem` 无此约束：各实例可用各自密钥签发（issuer 不同即可），JWKS 按 issuer 分发。

---

## 4. 容器内执行目录同步 CLI

`signet sync …` 复用与 server 相同的 `build_state`，因此它**不是**一个轻量客户端：启动时会连库、跑迁移、加载（必要时**生成**）`jwt_private.pem` 与 `encryption.key`、重加密 webhook secret，并修剪审计日志。

```bash
# 在目标容器内执行，工作目录与 server 一致，env / 密钥卷完全相同
docker compose -f deploy/docker-compose.yml exec signet \
  signet sync sources

docker compose -f deploy/docker-compose.yml exec signet \
  signet sync run --source corp-ldap --dry-run
```

要点：

- **必须在 server 容器内执行**（或至少保证 `SIGNET_DATABASE_URL` 与 `SIGNET_ENCRYPTION_KEY_PATH` 指向同一份）。在别处用不同密钥路径执行，会在当前目录生成一份**新**密钥文件，然后因解不开已有密文而失败——即使侥幸通过，也会留下与 server 不一致的密钥产物。
- 容器内 cwd 固定为 `/app`、env 由 compose 的 `env_file` 注入（镜像里没有 `.env`），密钥卷挂在 `/app/data`，三点都与 server 一致——所以用 `exec` 即可，不要自己拼环境变量。
- 在宿主机直接跑二进制时，`dotenvy` 会读**当前工作目录**的 `.env`；务必先 `cd` 到放 env 的目录，否则会静默退回内置默认值（例如默认 DB、默认 `./data/` 密钥路径）。
- 日志走 stdout，管道消费需 `RUST_LOG=off`：

```bash
docker compose -f deploy/docker-compose.yml exec -T signet \
  env RUST_LOG=off signet sync sources --json | jq -r '.[].code'
```

- 与调度器/手动触发并发时由单运行部分唯一索引兜底，后来者报 `another sync run for this source is already in progress`。
- 完整命令、输出、退出码与 `--dry-run` 语义见 [directory-sync.md §9](./directory-sync.md#9-命令行)。

---

## 4.5 签名密钥轮换

`signet keys rotate` 生成新密钥、把旧密钥的**公钥**写入 `SIGNET_JWT_RETIRED_KEY_DIR`（默认 `./data/retired_keys`），并原子替换 `SIGNET_JWT_PRIVATE_KEY_PATH`。运行中的实例每 30 秒轮询密钥文件指纹，**无需重启**即可热加载新密钥环：

- 新签发的 access/id token 用新 `kid` 签名；
- 旧密钥签发的 token 仍能验签，直到自然过期（JWKS 同时发布两把公钥，客户端按 `kid` 跟随）；
- 旧私钥不再保留（只写公钥），轮换后的私钥暴露面不增加；
- 密钥文件短暂缺失时热加载器**不会**生成替代密钥，保持当前密钥环并等待文件恢复。

```bash
# 容器内（数据卷 /app/data 持久化两处路径）
docker compose -f deploy/docker-compose.yml exec -T signet signet keys rotate
# 无需 restart；约 30 秒内生效（也可立即重启加载）
curl -s https://<issuer>/.well-known/jwks.json | jq '.keys[].kid'   # 应看到新旧两把
```

可以重复执行：每次都会把当前密钥退役、生成新密钥；退役目录按 `kid` 命名，重复轮换的旧公钥幂等覆盖。

退役目录不会自动清理（公钥，无泄露风险）。确认旧 token 已过期后可收缩：

```bash
signet keys prune --keep 3   # 只保留最近 3 把退役公钥
```

两条命令都会写审计行（`keys.rotate` / `keys.prune`，actor `cli`）——命令行操作与其他操作一样留痕。

---

## 4.6 找回丢失的管理员

`/setup` 每个实例只开放一次；当所有管理员都不在了（被停用，或元老账号丢失），恢复方式是在主机上创建一个新账号：

```bash
# 容器内执行（需要数据库连接，且登录白名单放行该地址）
docker compose -f deploy/docker-compose.yml exec -T signet \
  signet admin create --email admin@<domain>
```

命令会打印一次性链接，用于设置新管理员的首个密码（30 分钟、单次使用；未使用的链接再次调用会重发）。链接使用之前该账号没有可用密码。创建写入审计（`admin.create`，actor `cli`）。已初始化的实例无法重跑 `/setup`——模型见 [security.md §2.10](./security.md)。

---

## 4.7 支持的部署拓扑：单活动实例

Signet 当前按**单活动实例**设计与验证：三块进程内状态——限流桶（可共享，见下）、passkey 挑战存储、
运行时设置快照（后两者中挑战已落库的除外）——默认不做跨副本共享。多副本负载均衡下
会出现：限流预算按副本数放大（直到 `SIGNET_RATE_LIMIT_SHARED=1` 开启共享窗口）、passkey 登录在无粘性会话时必失败、设置变更最长
30 秒才被其他副本读到（其余所有状态——会话、SCIM、审计、同步互斥、outbox（worker 用
`FOR UPDATE SKIP LOCKED` 认领行，多副本分片队列而非重复投递）——都在数据库，
天然多副本安全）。

运行时设置与签名密钥环都已内置 30 秒后台重读：跨副本传播上限即该间隔（`signet keys rotate` 同样逐副本自动热加载，无需重启）。需要水平扩展时，先把限流切到共享存储（见下）并为 passkey 挑战设计共享存储，不要直接挂 LB。

联邦 OIDC 的 discovery 缓存同样是进程内的（见下文）；与上面几块不同，它未命中
只是多一次上游请求，不会改变任何协议判定。

这些"进程内状态"是有意的取舍，不是疏忽：

- **passkey 仪式状态**留在内存。上游 `webauthn-rs` 把该状态的序列化放在
  `danger-allow-state-serialisation` 特性后并明确警告不要使用——把 CeremonyState
  落库需要开启这个"danger"开关，违背 fail-closed 原则。多副本 passkey 登录需要
  LB 粘性会话，或等上游提供受支持的状态导出。
- **限流桶****默认**留在内存（单实例零额外成本）。多副本部署可用
  `SIGNET_RATE_LIMIT_SHARED=1` 显式开启共享窗口：此后每个副本的放行判定都取自
  Postgres 里每个客户端 IP 一行的 `rate_limit_buckets`，N 个副本共享同一预算而非
  N 份。代价是每个被放行请求多一次条件 upsert，且窗口在数据库不可用时**失败放行**
  （限流是抑制滥用之道，不能把降级依赖放大成全站不可用——每次跳过都会记日志）。
  超过一天的行由维护任务清扫。每副本内存限流仍是默认值：只有副本真正共库时才打开
  共享开关。
- **联邦 OIDC 的 discovery 缓存**（TTL 5 分钟）留在内存。它只是延迟优化，不是
  正确性状态：缓存未命中只会让那个副本多一次上游请求，不影响任何协议校验。

### 反向代理与客户端 IP

直连 peer 只有命中 `SIGNET_TRUSTED_PROXIES` 时才采信 `X-Forwarded-For` /
`X-Real-IP`；未配置（空）时一律取对端地址，转发头被忽略。这条安全默认值也意味着
**反向代理部署必须显式配置**，否则所有客户端 IP 都会塌缩成代理地址——审计、IP
白名单与按 IP 限流看到的是同一个"客户端"。

为让这种漏配在日志里可见而不是静默：

- 启动时 `SIGNET_TRUSTED_PROXIES` 为空会记一条 `warn`，说明当前取对端地址以及
  代理部署应如何配置；
- 运行中若有请求带着 `X-Forwarded-For` / `X-Real-IP` 但直连 peer 不在信任列表，
  每进程记**一次** `warn`（含 peer 地址），不会按请求刷屏。

`SIGNET_TRUSTED_PROXIES` 支持逗号分隔的 IP 或 CIDR（如 `10.0.0.0/8,172.17.0.5`），
在进程启动时解析一次，格式错误会让进程起来失败。

## 4.8 告警（Alertmanager）

告警由互补的两半组成：

**拉取**——`deploy/prometheus-alerts.yml` 内置了实例指标的规则集：同步过期、
未决冲突、outbox 积压与丢弃、同步失败。复制进你的 Prometheus 规则目录并在
`rule_files` 中引用；表达式假定抓取任务标签为 `signet`。对安全告警而言最
重要的是 dropped 与 backlog 两条——它们在通知停止到达时触发，这是任何站内
信号都无法自报的情况。

**推送**——没有抓取器的部署，Signet 自己每 5 分钟评估同一组条件（计划同步源
超过 24 小时没有完全成功、存在未决同步冲突、outbox 积压超过 50 行），并经
持久化 outbox 投递 **Alertmanager webhook 形态的载荷**（version-4 JSON），
接收方抖动或实例重启都不会丢失通知。按接收方逐个开启——Webhooks 弹窗的
**Health alerts** 开关（API 字段 `health_alerts`）；审计事件的接收方不受
影响，除非自己要求。触发遵循规则集的 `for:` 语义：条件满足保持时长后的
一次评估时发出首条通知（同步过期立即、冲突 1 小时、积压 15 分钟），持续
未恢复的条件每 12 小时重发一次，恢复时发送一条 `resolved`。generic HMAC
签名对这些投递与其他投递一视同仁；其投递历史行不携带审计事件。

---

## 4.9 保护内网服务（forward-auth）

Signet 提供 `GET /api/v1/verify`，让反向代理用 Signet 的会话保护任意内部服务
（Grafana、Prometheus、Portainer、遗留后台）——即 Authelia 引领的
`nginx auth_request` / Traefik `ForwardAuth` / Caddy `forward_auth` 模式。
有效会话返回 `200` 并携带 `X-Forwarded-User` / `X-Forwarded-Email` /
`X-Forwarded-Groups` / `X-Forwarded-Name`；无会话返回 `401`，或当代理传入
`?rd=`（原始地址）时 `302` 跳转登录页并携带**签名**的回跳目标。

配置：

1. 设置会话 Cookie 域：Settings → Server identity → **Session cookie
   domain**（默认取 `SIGNET_SESSION_COOKIE_DOMAIN`）—— Signet 位于
   `sso.corp.example` 时即 `corp.example`。会话 Cookie 必须能到达受保护的
   兄弟主机，其校验才能看到它。**这会把 Cookie 放宽到所有子域 —— 仅在你
   掌控全部子域时启用。** 空（仅限本机域）时端点照常存在，但兄弟主机永远
   看不到会话，`rd` 跳转保持关闭。
2. 将代理指向 `https://<signet>/api/v1/verify`。nginx 示例：

   ```nginx
   location /protected/ {
       auth_request /_signet_verify;
       auth_request_set $user $upstream_http_x_forwarded_user;
       auth_request_set $groups $upstream_http_x_forwarded_groups;
       proxy_set_header X-Forwarded-User $user;
       proxy_set_header X-Forwarded-Groups $groups;
       proxy_pass http://grafana.internal:3000/;
   }
   location = /_signet_verify {
       internal;
       proxy_pass https://sso.corp.example/api/v1/verify;
       proxy_pass_header X-Forwarded-User;
       proxy_set_header X-Forwarded-For $remote_addr;
   }
   ```

   Traefik（labels）：

   ```yaml
   labels:
     - "traefik.http.routers.grafana.middlewares=signet@file"
     - "traefik.http.middlewares.signet.forwardauth.address=https://sso.corp.example/api/v1/verify?rd=%2F"
     - "traefik.http.middlewares.signet.forwardauth.authResponseHeaders=X-Forwarded-User,X-Forwarded-Email,X-Forwarded-Groups,X-Forwarded-Name"
   ```

3. **头部卫生是强制要求**：代理必须在上游看到请求之前剥离客户端自带的
   `X-Forwarded-User` / `X-Forwarded-Groups` —— Signet 的响应头只会复制到
   *代理发起的*上游请求上，直接伪造头部的客户端可以冒充任何人。nginx 的
   `auth_request` + `auth_request_set` 组合天然如此；Traefik 会替换所列头部。
4. `rd` 回跳经过签名（应用密钥下的 HMAC，10 分钟有效，host 限定在 cookie
   域内）并在登录后复验，手改 URL 不能变成开放重定向。

---

## 5. 和日常开发的关系

| 场景 | 推荐方式 |
|------|----------|
| 改 Rust / Dashboard 代码 | `cargo run -p signet` + `dashboard/` 下 `pnpm dev` |
| 需要容器化 Postgres | `build/docker-compose.yml` 的 `db` profile |
| 验证完整镜像 | `build/docker-compose.yml` 的 `signet` 服务 `--build` |
| 跑目录同步 CLI | 本机 `cargo run -p signet -- sync …`；线上见 [§4](#4-容器内执行目录同步-cli) |
| 上线 / 自托管环境 | `deploy/` + 镜像 tag + 渲染后的 `.env` |
