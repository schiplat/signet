use super::{jstr, ready_url};
use crate::federation::provider::{
    probe_body, redact_url, swap_origin, upstream_excerpt, ProviderConfig, TokenSet,
    UpstreamProfile, UpstreamProvider,
};
use anyhow::{anyhow, Result};
use serde_json::Value;

pub struct DingTalk;

impl DingTalk {
    pub(crate) const AUTHORIZE: &'static str = "https://login.dingtalk.com/oauth2/auth";
    /// The user-token endpoint of the new unified auth.
    const USER_TOKEN: &'static str = "https://api.dingtalk.com/v1.0/oauth2/token";
    /// The signed-in person, as the new auth sees them.
    const ME: &'static str = "https://api.dingtalk.com/v1.0/contact/users/me";
    /// The org token (appKey + appSecret), for the contact lookups that turn a
    /// unionid into the directory's userid.
    const ORG_TOKEN: &'static str = "https://api.dingtalk.com/v1.0/oauth2/accessToken";
    /// unionid → userid, the same contact API the directory sync walks.
    const GET_BY_UNIONID: &'static str = "https://oapi.dingtalk.com/topapi/user/getbyunionid";

    /// The request URL for `fixed`, with the issuer's origin swapped in when
    /// the provider carries one (tests point the adapter at a loopback stub).
    /// The issuer's PATH is ignored: the vendor's endpoint paths are part of
    /// the adapter's contract.
    fn url(cfg: &ProviderConfig, fixed: &str) -> String {
        swap_origin(cfg, fixed)
    }
}

impl UpstreamProvider for DingTalk {
    fn scopes(&self, cfg: &ProviderConfig) -> String {
        // openid authenticates the person; corpid scopes it to the org — the
        // unionid that comes back is what the directory lookup keys on.
        cfg.effective_scopes("openid corpid")
    }

    fn authorize_url<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        redirect_uri: &'a str,
        state: &'a str,
        _nonce: &'a str,
        _code_challenge: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String>> + Send + 'a>> {
        let query = format!(
            "client_id={}&redirect_uri={}&response_type=code&scope={}&state={}",
            urlencoding::encode(&cfg.client_id),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(&self.scopes(cfg)),
            urlencoding::encode(state),
        );
        ready_url(format!("{}?{}", Self::AUTHORIZE, query))
    }

    fn exchange<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        redirect_uri: &'a str,
        code: &'a str,
        _code_verifier: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TokenSet>> + Send + 'a>> {
        Box::pin(async move {
            let _ = redirect_uri;
            // New unified auth takes a JSON body — the client secret must not
            // ride in a URL that ends up logged.
            let client = crate::outbound::client();
            let resp: Value = client
                .post(Self::url(cfg, Self::USER_TOKEN))
                .json(&serde_json::json!({
                    "client_id": cfg.client_id,
                    "client_secret": cfg.client_secret,
                    "code": code,
                    "grant_type": "authorization_code",
                }))
                .send()
                .await?
                .json()
                .await?;
            let access = jstr(&resp, "accessToken")
                .ok_or_else(|| anyhow!("dingtalk accessToken missing"))?
                .to_string();
            Ok(TokenSet {
                access_token: Some(access),
                id_token: None,
                extra: resp.as_object().cloned().unwrap_or_default(),
            })
        })
    }

    fn profile<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        tokens: &'a TokenSet,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<UpstreamProfile>> + Send + 'a>>
    {
        Box::pin(async move {
            let access = tokens.require_access()?;
            let client = crate::outbound::client();
            let me: Value = client
                .get(Self::url(cfg, Self::ME))
                .header("x-dingtalk-access-token", access)
                .send()
                .await?
                .json()
                .await?;

            // The subject is the unionid — stable across the org's apps, and
            // the input the contact lookup accepts.
            let union_id = jstr(&me, "unionId").or_else(|| jstr(&me, "openId"));

            // The directory sync keys members by the contact API's userid, so
            // the sign-in resolves unionid → userid through the same app. A
            // failure here is graceful: the person falls to the email/pending
            // paths instead of the directory link, which is strictly better
            // than failing a sign-in over a permission the admin never granted.
            let directory_subject = match union_id.as_deref() {
                Some(union) => self.org_userid(cfg, union).await.unwrap_or(None),
                None => None,
            };

            Ok(UpstreamProfile {
                subject: union_id.ok_or_else(|| anyhow!("dingtalk profile missing unionId"))?,
                email: jstr(&me, "email"),
                // DingTalk reports no verified flag; the row's email_trust
                // decides (the directory link usually decides first anyway).
                email_verified: false,
                display_name: jstr(&me, "nickName"),
                directory_subject,
                raw: me,
            })
        })
    }

    fn verify_credentials<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::result::Result<String, String>> + Send + 'a>,
    > {
        Box::pin(async move {
            // The org access token is the exact first leg the live flow takes
            // (profile → getbyunionid needs it), so its issuance proves the
            // app key and secret, not just that the endpoint is up. Every
            // failure names the call it made — endpoint path only, never the
            // query — because the string is stored on the row and shown
            // verbatim in the table.
            let url = Self::url(cfg, Self::ORG_TOKEN);
            let call = format!("POST {}", redact_url(&url));
            let resp = crate::outbound::client()
                .post(&url)
                .json(&serde_json::json!({
                    "appKey": cfg.client_id,
                    "appSecret": cfg.client_secret,
                }))
                .send()
                .await
                .map_err(|e| format!("{call} — request failed: {e}"))?;
            let body = probe_body(resp)
                .await
                .map_err(|e| format!("{call} — {e}"))?;
            let org: Value = serde_json::from_str(&body).map_err(|_| {
                format!(
                    "{call} — dingtalk answered a non-JSON body: {}",
                    upstream_excerpt(&body)
                )
            })?;
            let errcode = org.get("errcode").and_then(Value::as_i64).unwrap_or(0);
            if errcode != 0 {
                return Err(format!(
                    "{call} (app key and secret from the row) — dingtalk rejected the \
                     credentials: {} (errcode {})",
                    org.get("errmsg")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                    errcode
                ));
            }
            match jstr(&org, "accessToken") {
                Some(_) => Ok("org access token issued — app key and secret accepted".into()),
                None => Err(format!(
                    "{call} — dingtalk answered without an access token (scope not granted?)"
                )),
            }
        })
    }
}

impl DingTalk {
    /// The userid the directory sync stores for this unionid, if the app can
    /// see contacts at all. `getbyunionid` runs on the old oapi transport:
    /// token in the query, unionid in the body.
    async fn org_userid(&self, cfg: &ProviderConfig, union_id: &str) -> Result<Option<String>> {
        let client = crate::outbound::client();
        let org: Value = client
            .post(Self::url(cfg, Self::ORG_TOKEN))
            .json(&serde_json::json!({
                "appKey": cfg.client_id,
                "appSecret": cfg.client_secret,
            }))
            .send()
            .await?
            .json()
            .await?;
        let org_token = jstr(&org, "accessToken").ok_or_else(|| {
            anyhow!("dingtalk org accessToken missing (contact scope not granted?)")
        })?;

        let body: Value = client
            .post(format!(
                "{}?access_token={}",
                Self::url(cfg, Self::GET_BY_UNIONID),
                urlencoding::encode(&org_token)
            ))
            .json(&serde_json::json!({ "unionid": union_id }))
            .send()
            .await?
            .json()
            .await?;
        if body.get("errcode").and_then(Value::as_i64).unwrap_or(0) != 0 {
            return Ok(None);
        }
        Ok(body
            .pointer("/result/userid")
            .and_then(Value::as_str)
            .map(str::to_string))
    }
}
