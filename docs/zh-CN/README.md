# Signet 文档目录

> [English](../README.md) · 简体中文

Signet 是面向内部系统的统一身份认证服务（OIDC IdP）。本页按"你想做什么"组织文档。

英文文档是源版本（[docs/](../)）；中文译本随版本更新可能滞后。

## 从这里开始

| 文档 | 内容 |
|---|---|
| [本地开发](../local-development.md) | 源码搭建、Dashboard 热更新、账号模型、可观测性 |
| [设计总览](../design.md) | 目标与非目标、部署拓扑、协议与端点、数据模型、核心流程 |
| [客户端对接](../client-integration.md) | 业务系统接入：Discovery、authorize、token、id_token 校验、userinfo、登出、M2M、排错 |
| [部署布局](../deploy.md) | `build/` 与 `deploy/`、Dockerfile 与 compose、`/app/data` 密钥、密钥轮换、单活动实例拓扑 |

## 日常运维

| 文档 | 内容 |
|---|---|
| [管理台](../dashboard.md) | 页面与权限、Settings、My apps、Identity 分区（Applications / Providers / Devices / Consents）、Directory、键盘与无障碍 |
| [MFA](../mfa.md) | TOTP + 恢复码、强制策略、会话模型、API 与审计动作 |
| [目录同步](../directory-sync.md) | LDAP / HTTP JSON 拉取、bind 直通登录、定时调度、`signet sync` CLI、SCIM push 加固 |
| [目录映射交互](../directory-mapping-ux.md) | 两种 pull 源共用的字段映射交互规范（英文） |

## 集成

| 文档 | 内容 |
|---|---|
| [集成对接](../integrations.md) | RFC 7591 动态客户端注册、Webhook 投递（含飞书）、SCIM v2 |
| [HTTP API（`/api/v1`）](../api-v1.md) | Dashboard、会话与管理接口，含自助客户端与第三方登录联邦 |

## 安全与组

| 文档 | 内容 |
|---|---|
| [安全设计](../security.md) | 凭证存储、认证、会话、MFA、OIDC 加固、审计、密钥与配置 |
| [等保 2.0 三级对照（GB/T 22239）](../compliance.md) | **合规映射**——每条三级要求对应到 Signet 的能力、配置位置与审计证据 |
| [组与部门](../groups.md) | 组织树、按来源归属、`groups` claim、API 与权限 |

## 尚未实现

文档描述的是已发布行为；下列功能尚未实现，集中列在这里，避免各页出现"已支持"的误解：

| 项目 | 说明 |
|---|---|
| 手机号短信验证绑定 | `phone` 目前是未验证的联系信息；绑定需要短信网关与发送限流/防重放 |
| SCIM 组写入 `directory_groups`：目录树的成员编辑 | SCIM 成员关系走 `directory_groups`，计数与 claim 均已生效；但目录树对 SCIM 组的成员编辑仍写本地列，从树上移除 SCIM 成员会同时清理两列 |
| 上游样例 probe 的原始属性视图 | probe 返回规范化条目（同步实际读到的字段）；原始上游属性文档仍需粘贴 |
| Webhook 接收方管理 | 订阅在创建时设置，`PATCH /admin/webhooks/{id}` 可改；URL/kind 的就地编辑表单未实现 |
| 审计哈希链校验 | 审计行 append-only、无删除路径；数据库权限之外的防篡改（逐行哈希链 + `signet audit verify`）已规划、未实现 |
| 口令最长有效期策略 | `password_changed_at` 已记录、强制改密已有，但「过期后登录即拦截要求改密」的开关尚未实现 |

有意不做：SAML、钉钉/企微连接器、多活动实例水平扩展、部门层级前缀匹配，
以及 WebAuthn attestation 绑定（接受任何 WebAuthn 认证器）。

## 文档约定

- `$ISSUER`（或 `{issuer}`）是部署的公开 origin，例如 `https://sso.example.com`；
  开发默认值为 `http://localhost:8443`。
- 环境变量使用 `SIGNET_*`；后台保存的设置优先于环境变量，除非章节另有说明。
- `/api/v1` 开头的是管理台/管理 API；`/oauth/*` 是标准 OIDC 协议面。
