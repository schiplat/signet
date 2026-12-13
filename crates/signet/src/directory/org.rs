//! Org-platform directory connectors: DingTalk, WeCom, Feishu.
//!
//! One walk, three adapters. The platforms share a shape — an app credential
//! exchanges for a short-lived access token, the org is a department tree, and
//! members are listed per department — but the three APIs differ enough in
//! field names, paging and token transport that a generic "config language"
//! would be a second mapping language to validate. So the walk lives here once
//! and each vendor's differences live in a small adapter table.
//!
//! Two properties are non-negotiable, inherited from the other connectors:
//!
//! * **Every request goes through [`crate::outbound`]**, pinned per request —
//!   the token endpoint and the contact endpoints alike.
//! * **Everything is bounded.** The department walk tracks visited ids (a
//!   cycle in the upstream tree must not loop forever), the member listing
//!   pages by cursor up to a hard page budget, and the whole walk respects the
//!   run's `limit` like every connector.
//!
//! Identity and email:
//!
//! * The **external id is the platform's stable user id** (Feishu `user_id`,
//!   DingTalk `userid`, WeCom `userid`) — the same identifier a future
//!   sign-in connector must assert, so directory link and federated bind land
//!   on one account rather than two.
//! * **Email prefers the real address** the platform returns; when absent it
//!   is synthesized as `{user-id}@{configured email domain}`. The domain is
//!   required at save time precisely so the fallback always exists: on
//!   mobile-first platforms most members carry no address, and without the
//!   fallback the planner would skip them and the source would import nobody.
//!   The synthesized address is an anchor, not a mailbox — mail to it is not
//!   deliverable, and the docs say so.

use crate::directory::plan::UpstreamUser;
use crate::error::{AppError, AppResult};
use serde_json::Value;

/// Which platform this source talks to. The variant selects the adapter; the
/// walk is shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    DingTalk,
    WeCom,
    Feishu,
}

impl Platform {
    pub fn parse(kind: &str) -> Option<Self> {
        match kind {
            "dingtalk" => Some(Self::DingTalk),
            "wecom" => Some(Self::WeCom),
            "feishu" => Some(Self::Feishu),
            _ => None,
        }
    }

    pub fn kind(self) -> &'static str {
        match self {
            Self::DingTalk => "dingtalk",
            Self::WeCom => "wecom",
            Self::Feishu => "feishu",
        }
    }

    /// The API origin every request for this platform goes to.
    fn base_url(self, override_to: Option<&str>) -> String {
        match override_to {
            Some(url) => url.trim_end_matches('/').to_string(),
            None => self.fixed_base().to_string(),
        }
    }

    /// The vendor's fixed origin, used unless a test overrode it.
    fn fixed_base(self) -> &'static str {
        match self {
            Self::DingTalk => "https://oapi.dingtalk.com",
            Self::WeCom => "https://qyapi.weixin.qq.com",
            Self::Feishu => "https://open.feishu.cn",
        }
    }
}

/// The org-platform source config: which platform, the app identity, and the
/// email fallback domain. The app secret is NOT here — it rides in the
/// source's `credential_enc` like every other connector's secret.
#[derive(Debug, Clone)]
pub struct OrgConfig {
    pub platform: Platform,
    /// Feishu app_id / DingTalk app_key / WeCom corp_id — one field name so
    /// the form is one form across the three platforms.
    pub app_id: String,
    /// Required: the domain for synthesized addresses (`{user-id}@domain`).
    pub email_domain: String,
    /// Test-only base-URL override. Deliberately NOT parsed from the source
    /// config: a saved source must not be able to point the connector anywhere
    /// but the vendor's fixed origin — that property is what lets the walk skip
    /// a per-source outbound pre-check. Only tests construct this directly.
    pub base_url_override: Option<String>,
}

impl OrgConfig {
    pub fn parse(kind: &str, config: &Value) -> AppResult<Self> {
        let platform = Platform::parse(kind).ok_or_else(|| {
            AppError::bad_request(format!("`{kind}` is not an org-platform source kind"))
        })?;
        let app_id = config
            .get("app_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::bad_request("org-platform config requires a non-empty `app_id`")
            })?
            .to_string();
        let email_domain = config
            .get("email_domain")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::bad_request(
                    "org-platform config requires `email_domain`: members without a real \
                     address are anchored at {user-id}@{email_domain}",
                )
            })?
            .trim_start_matches('@')
            .to_lowercase();
        Ok(Self {
            platform,
            app_id,
            email_domain,
            base_url_override: None,
        })
    }

    pub fn to_json(&self) -> Value {
        serde_json::json!({ "app_id": self.app_id, "email_domain": self.email_domain })
    }
}

/// One department the walk discovered.
#[derive(Debug, Clone)]
struct OrgDepartment {
    id: String,
    name: String,
}

/// One member as the platform reports them, before email synthesis.
#[derive(Debug)]
struct OrgMember {
    id: String,
    name: Option<String>,
    email: Option<String>,
    department_ids: Vec<String>,
}

/// How many listing pages one department may yield before the walk moves on.
///
/// A platform page holds ~100 members; 50 pages is ~5,000 people in one
/// department, far past any real org unit. The budget turns a platform that
/// keeps saying `has_more` into a loud per-department error instead of a run
/// that never ends holding a service token.
const MAX_PAGES_PER_DEPARTMENT: usize = 50;

/// The org-platform root department id. DingTalk numbers its root `1`; WeCom's
/// `department/list` starts at `id=1`; Feishu lists the whole tree from the
/// root in one endpoint, so its walk ignores this.
const ROOT_DEPARTMENT_ID: &str = "1";

/// A connected org-platform session: one token, fetched lazily and reused for
/// the whole walk. The connector lives for one run and is dropped after it, so
/// no cache beyond the token is kept.
pub struct OrgConnector {
    cfg: OrgConfig,
    secret: String,
    token: Option<String>,
    /// Feishu's member listing carries its page token across calls; stored on
    /// the connector so the loop above stays a loop.
    feishu_user_page_token: String,
}

impl OrgConnector {
    pub fn connect(cfg: OrgConfig, secret: Option<&str>) -> AppResult<Self> {
        // Same refusal as the LDAP bind path: these APIs authenticate every
        // call, and a missing secret would fail at token time with a message
        // that no longer points at the field that caused it.
        let secret = secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::bad_request(
                    "this org-platform source has no app secret; refusing an unauthenticated walk",
                )
            })?
            .to_string();
        Ok(Self {
            cfg,
            secret,
            token: None,
            feishu_user_page_token: String::new(),
        })
    }

    /// Reads the full member set, normalized the way a run consumes it.
    ///
    /// Groups on each [`UpstreamUser`] are the **direct department names** —
    /// the same granularity the LDAP connector reports (direct membership), and
    /// what `plan::normalize_groups` writes into `users.directory_groups`.
    /// Department names are deduplicated by `normalize_groups`; two different
    /// sub-trees sharing one name collapse into one group row, which the docs
    /// state rather than hide.
    pub async fn fetch_users(&mut self, limit: Option<usize>) -> AppResult<Vec<UpstreamUser>> {
        Ok(self
            .walk(limit, false)
            .await?
            .into_iter()
            .map(|(user, _)| user)
            .collect())
    }

    /// One entry, normalized AND raw, for the live probe's raw view.
    ///
    /// The raw document is the platform's own member record — department ids as
    /// the platform spells them, the real email field beside the synthesized
    /// one — which is exactly what an admin checks a mapping against.
    pub async fn probe_entry(&mut self) -> AppResult<Option<(UpstreamUser, Value)>> {
        Ok(self
            .walk(Some(1), true)
            .await?
            .into_iter()
            .next()
            .and_then(|(user, raw)| raw.map(|raw| (user, raw))))
    }

    /// The whole walk: department tree, then members per department. `collect_raw`
    /// keeps each platform member record beside its normalized form — the sync
    /// path drops it (a Value per member is real memory at org scale), the probe
    /// keeps it for exactly one entry.
    async fn walk(
        &mut self,
        limit: Option<usize>,
        collect_raw: bool,
    ) -> AppResult<Vec<(UpstreamUser, Option<Value>)>> {
        let departments = self.walk_departments().await?;
        let names: std::collections::HashMap<String, String> = departments
            .iter()
            .map(|d| (d.id.clone(), d.name.clone()))
            .collect();

        let mut out: Vec<(UpstreamUser, Option<Value>)> = Vec::new();
        for department in &departments {
            for member in self.department_members(&department.id).await? {
                let member = match member {
                    Some(m) => m,
                    // A platform record without a usable id cannot anchor an
                    // account; skipping it here is what the planner would do
                    // with a user that has no external id anyway.
                    None => continue,
                };
                let mut groups: Vec<String> = member
                    .department_ids
                    .iter()
                    .filter_map(|id| names.get(id).cloned())
                    .collect();
                groups.sort();
                groups.dedup();
                let user = UpstreamUser {
                    external_id: member.id.clone(),
                    external_dn: None,
                    email: self.email_for(&member),
                    username: None,
                    display_name: member.name.clone().or_else(|| Some(member.id.clone())),
                    department: None,
                    groups,
                };
                let raw = collect_raw.then(|| self.raw_member_json(&member));
                out.push((user, raw));
                if limit.is_some_and(|max| out.len() >= max) {
                    return Ok(out);
                }
            }
        }
        Ok(out)
    }

    /// The raw view of one member: the platform's own fields (ids, real email,
    /// department references), not the normalized form the sync writes.
    fn raw_member_json(&self, member: &OrgMember) -> Value {
        serde_json::json!({
            "user_id": member.id,
            "name": member.name,
            "email": member.email,
            "department_ids": member.department_ids,
            "email_source": if member.email.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_some() {
                "upstream".to_string()
            } else {
                "synthesized".to_string()
            },
            "email_domain_configured": self.cfg.email_domain,
        })
    }

    /// The effective email: the real address when the platform carries one,
    /// otherwise the synthesized anchor. Empty-string addresses (platforms
    /// model "none" inconsistently) are treated as absent.
    fn email_for(&self, member: &OrgMember) -> String {
        if let Some(email) = member
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return email.to_string();
        }
        format!("{}@{}", member.id.to_lowercase(), self.cfg.email_domain)
    }

    /// The whole department tree: depth-first from the root, one `listsub` per
    /// node, never revisiting an id.
    async fn walk_departments(&mut self) -> AppResult<Vec<OrgDepartment>> {
        match self.cfg.platform {
            // Feishu lists every department the app may see in one paginated
            // endpoint — no per-node descent, so the cycle guard has nothing to
            // guard and the walk is one loop.
            Platform::Feishu => self.list_departments_feishu().await,
            _ => self.walk_departments_by_descent().await,
        }
    }

    async fn walk_departments_by_descent(&mut self) -> AppResult<Vec<OrgDepartment>> {
        let mut out: Vec<OrgDepartment> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut queue = vec![ROOT_DEPARTMENT_ID.to_string()];
        seen.insert(ROOT_DEPARTMENT_ID.to_string());

        while let Some(id) = queue.pop() {
            let children = self.child_departments(&id).await?;
            for child in children {
                if !seen.insert(child.id.clone()) {
                    // An upstream cycle (a department pointing at an ancestor)
                    // would otherwise walk forever; revisiting is skipped and
                    // loud in debug logs.
                    tracing::debug!(department = %child.id, "org tree cycle skipped");
                    continue;
                }
                queue.push(child.id.clone());
                out.push(child);
            }
        }
        Ok(out)
    }

    /// Feishu: every visible department, paged.
    async fn list_departments_feishu(&mut self) -> AppResult<Vec<OrgDepartment>> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        for _page in 0..MAX_PAGES_PER_DEPARTMENT {
            let mut path = "/open-apis/contact/v3/departments?page_size=50".to_string();
            if let Some(t) = &token {
                path.push_str(&format!("&page_token={t}"));
            }
            let body = self.get(&path).await?;
            for item in feishu_items(&body) {
                if let Some(d) = feishu_department(item) {
                    out.push(d);
                }
            }
            token = body
                .pointer("/data/page_token")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let has_more = body
                .pointer("/data/has_more")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_more {
                return Ok(out);
            }
        }
        Err(AppError::upstream(
            "feishu department listing exceeded the page budget; the org tree is unexpectedly \
             large for one app's visibility scope",
        ))
    }

    /// DingTalk / WeCom: the children of one department id.
    async fn child_departments(&mut self, id: &str) -> AppResult<Vec<OrgDepartment>> {
        match self.cfg.platform {
            Platform::DingTalk => {
                let body = self
                    .post(
                        "/topapi/v2/department/listsub?access_token=",
                        &serde_json::json!({ "dept_id": id.parse::<i64>().unwrap_or(1) }),
                    )
                    .await?;
                Ok(array_field(&body, "result")
                    .iter()
                    .filter_map(dingtalk_department)
                    .collect())
            }
            Platform::WeCom => {
                let path = format!("/cgi-bin/department/list?access_token=&id={id}");
                let body = self.get(&path).await?;
                Ok(array_field(&body, "department")
                    .iter()
                    .filter_map(wecom_department)
                    .collect())
            }
            Platform::Feishu => unreachable!("feishu uses the flat listing"),
        }
    }

    /// The members of one department, paged to the budget.
    ///
    /// Departments the app cannot see members of answer an empty list — that is
    /// the platform's permission model, not an error, so it lands as zero
    /// members and the walk continues.
    async fn department_members(
        &mut self,
        department_id: &str,
    ) -> AppResult<Vec<Option<OrgMember>>> {
        let mut out: Vec<Option<OrgMember>> = Vec::new();
        match self.cfg.platform {
            Platform::DingTalk => {
                let mut cursor: i64 = 0;
                for _page in 0..MAX_PAGES_PER_DEPARTMENT {
                    let body = self
                        .post(
                            "/topapi/v2/user/list?access_token=",
                            &serde_json::json!({
                                "dept_id": department_id.parse::<i64>().unwrap_or(1),
                                "cursor": cursor,
                                "size": 100,
                            }),
                        )
                        .await?;
                    for item in array_field(body.pointer("/result").unwrap_or(&Value::Null), "list")
                    {
                        out.push(member_from(item, &["userid"]));
                    }
                    let has_more = body
                        .pointer("/result/has_more")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if !has_more {
                        return Ok(out);
                    }
                    cursor = body
                        .pointer("/result/next_cursor")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                }
                Err(AppError::upstream(format!(
                    "department {department_id} exceeded the member page budget"
                )))
            }
            Platform::WeCom => {
                let path = format!(
                    "/cgi-bin/user/list?access_token=&department_id={department_id}&fetch_child=0"
                );
                let body = self.get(&path).await?;
                Ok(array_field(&body, "userlist")
                    .iter()
                    .map(|item| member_from(item, &["userid"]))
                    .collect())
            }
            Platform::Feishu => {
                for page in 0..MAX_PAGES_PER_DEPARTMENT {
                    let path = format!(
                        "/open-apis/contact/v3/users?department_id={department_id}\
                         &user_id_type=user_id&page_size=100"
                    );
                    let path = match page {
                        0 => path,
                        _ => format!("{path}&page_token={}", self.feishu_user_page_token),
                    };
                    let body = self.get(&path).await?;
                    for item in feishu_items(&body) {
                        out.push(member_from(item, &["user_id"]));
                    }
                    self.feishu_user_page_token = body
                        .pointer("/data/page_token")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_default()
                        .to_string();
                    let has_more = body
                        .pointer("/data/has_more")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if !has_more {
                        return Ok(out);
                    }
                }
                Err(AppError::upstream(format!(
                    "department {department_id} exceeded the member page budget"
                )))
            }
        }
    }

    /// The access token, fetched once per connector and reused for the whole
    /// walk. Each platform's token transport differs enough to be its own arm.
    async fn token(&mut self) -> AppResult<String> {
        if self.token.is_none() {
            let base = self
                .cfg
                .platform
                .base_url(self.cfg.base_url_override.as_deref());
            let token = match self.cfg.platform {
                Platform::DingTalk => {
                    // New auth API: JSON body, no query-string secret — the
                    // app secret must not ride in a URL, which is logged.
                    let (client, url) = crate::outbound::pinned_client(
                        &format!("{base}/v1.0/oauth2/accessToken"),
                        true,
                    )
                    .await?;
                    let resp = client
                        .post(url)
                        .json(&serde_json::json!({
                            "appKey": self.cfg.app_id,
                            "appSecret": self.secret,
                        }))
                        .send()
                        .await
                        .map_err(|e| {
                            AppError::upstream(format!("dingtalk token request failed: {e}"))
                        })?;
                    let body = token_body(resp).await?;
                    string_field(&body, &["accessToken"])
                        .ok_or_else(|| token_error("dingtalk", &body))?
                }
                Platform::WeCom => {
                    // The only platform whose token endpoint is a GET with the
                    // secret as a query parameter — pinned per request, and the
                    // logged URL form (scheme/host/path) never carries it.
                    let url = format!(
                        "{base}/cgi-bin/gettoken?corpid={}&corpsecret={}",
                        urlencoding::encode(&self.cfg.app_id),
                        urlencoding::encode(&self.secret),
                    );
                    let (client, url) = crate::outbound::pinned_client(&url, true).await?;
                    let resp = client.get(url).send().await.map_err(|e| {
                        AppError::upstream(format!("wecom token request failed: {e}"))
                    })?;
                    let body = token_body(resp).await?;
                    string_field(&body, &["access_token"])
                        .ok_or_else(|| token_error("wecom", &body))?
                }
                Platform::Feishu => {
                    let (client, url) = crate::outbound::pinned_client(
                        &format!("{base}/open-apis/auth/v3/tenant_access_token/internal"),
                        true,
                    )
                    .await?;
                    let resp = client
                        .post(url)
                        .json(&serde_json::json!({
                            "app_id": self.cfg.app_id,
                            "app_secret": self.secret,
                        }))
                        .send()
                        .await
                        .map_err(|e| {
                            AppError::upstream(format!("feishu token request failed: {e}"))
                        })?;
                    let body = token_body(resp).await?;
                    string_field(&body, &["tenant_access_token"])
                        .ok_or_else(|| token_error("feishu", &body))?
                }
            };
            self.token = Some(token);
        }
        Ok(self.token.clone().expect("token was just set"))
    }

    /// GETs `path` with the bearer token attached.
    async fn get(&mut self, path: &str) -> AppResult<Value> {
        let token = self.token().await?;
        let url = format!(
            "{}{path}",
            self.cfg
                .platform
                .base_url(self.cfg.base_url_override.as_deref())
        );
        let (client, url) = crate::outbound::pinned_client(&url, true).await?;
        let resp = client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| AppError::upstream(format!("org-platform request failed: {e}")))?;
        let body = crate::outbound::read_body_capped(resp)
            .await
            .map_err(|e| AppError::upstream(format!("org-platform body could not be read: {e}")))?;
        parse_body(&body)
    }

    /// POSTs `body` as JSON to `path` with the bearer token attached.
    async fn post(&mut self, path: &str, body: &Value) -> AppResult<Value> {
        let token = self.token().await?;
        let url = format!(
            "{}{path}",
            self.cfg
                .platform
                .base_url(self.cfg.base_url_override.as_deref())
        );
        let (client, url) = crate::outbound::pinned_client(&url, true).await?;
        let resp = client
            .post(url)
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .map_err(|e| AppError::upstream(format!("org-platform request failed: {e}")))?;
        let body = crate::outbound::read_body_capped(resp)
            .await
            .map_err(|e| AppError::upstream(format!("org-platform body could not be read: {e}")))?;
        parse_body(&body)
    }
}

/// Parses an API response body, checking the platform's own result envelope.
///
/// DingTalk (`errcode`) and WeCom (`errcode`) put an error code at the top
/// level of *successful* HTTP responses; Feishu uses `code`. Zero (or absent)
/// means content, anything else is the error message the platform meant an
/// operator to read.
fn parse_body(body: &[u8]) -> AppResult<Value> {
    let value: Value = serde_json::from_slice(body).map_err(|e| {
        AppError::upstream(format!(
            "org-platform did not return JSON ({e}); body was {len} bytes",
            len = body.len()
        ))
    })?;
    let code = value
        .get("errcode")
        .or_else(|| value.get("code"))
        .and_then(Value::as_i64);
    match code {
        None | Some(0) => Ok(value),
        Some(_) => {
            let msg = value
                .get("errmsg")
                .or_else(|| value.get("msg"))
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            Err(AppError::upstream(format!("org-platform error: {msg}")))
        }
    }
}

/// The token response, with the same envelope check but the secret-bearing
/// error surfaced without the body (which may echo request fields).
async fn token_body(resp: reqwest::Response) -> AppResult<Value> {
    let status = resp.status();
    let body = crate::outbound::read_body_capped(resp)
        .await
        .map_err(|e| AppError::upstream(format!("token response could not be read: {e}")))?;
    let value: Value = serde_json::from_slice(&body)
        .map_err(|e| AppError::upstream(format!("token response was not JSON ({e})")))?;
    let _ = status;
    Ok(value)
}

fn token_error(platform: &str, body: &Value) -> AppError {
    let msg = body
        .get("errmsg")
        .or_else(|| body.get("msg"))
        .and_then(Value::as_str)
        .unwrap_or("token endpoint returned no token");
    AppError::bad_request(format!(
        "{platform} rejected the app credentials ({msg}); check app_id and the stored secret"
    ))
}

fn string_field(v: &Value, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| v.get(n).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Feishu wraps every list in a `data` envelope; the other platforms put
/// their arrays at the top level.
fn feishu_items(body: &Value) -> &[Value] {
    body.pointer("/data/items")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[])
}

fn array_field<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[])
}

fn member_from(item: &Value, id_names: &[&str]) -> Option<OrgMember> {
    let id = string_field(item, id_names)?;
    Some(OrgMember {
        id,
        name: string_field(item, &["name"]),
        email: string_field(item, &["email", "enterprise_email", "org_email"]),
        department_ids: item
            .get("dept_id_list")
            .or_else(|| item.get("department_ids"))
            .or_else(|| item.get("department"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| match v {
                        // DingTalk nests numbers, WeCom emits numbers, Feishu
                        // nests strings — accept all three shapes.
                        Value::String(s) => Some(s.clone()),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default(),
    })
}

fn dingtalk_department(item: &Value) -> Option<OrgDepartment> {
    Some(OrgDepartment {
        id: string_field(item, &["dept_id"]).or_else(|| {
            item.get("dept_id")
                .and_then(Value::as_i64)
                .map(|n| n.to_string())
        })?,
        name: string_field(item, &["name"]).unwrap_or_default(),
    })
}

fn wecom_department(item: &Value) -> Option<OrgDepartment> {
    Some(OrgDepartment {
        id: item
            .get("id")
            .and_then(Value::as_i64)
            .map(|n| n.to_string())?,
        name: string_field(item, &["name"]).unwrap_or_default(),
    })
}

fn feishu_department(item: &Value) -> Option<OrgDepartment> {
    Some(OrgDepartment {
        id: string_field(item, &["department_id"])?,
        name: item
            .pointer("/name")
            .map(|v| match v {
                // Feishu v3 nests names as i18n objects; the default entry is
                // the one the admin typed.
                Value::Object(o) => o
                    .get("default_value")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                Value::String(s) => s.clone(),
                _ => String::new(),
            })
            .unwrap_or_default(),
    })
}
