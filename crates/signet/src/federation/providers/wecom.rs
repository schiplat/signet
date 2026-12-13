use crate::federation::provider::{
    probe_body, redact_url, swap_origin, upstream_excerpt, ProviderConfig, TokenSet,
    UpstreamProfile, UpstreamProvider,
};
use anyhow::{anyhow, Result};
use serde_json::Value;

pub struct WeCom;

impl WeCom {
    pub(crate) const AUTHORIZE: &'static str = "https://login.work.weixin.qq.com/wwlogin/sso/login";
    /// The corp app token, from corpid + corpsecret.
    const CORP_TOKEN: &'static str = "https://qyapi.weixin.qq.com/cgi-bin/gettoken";
    /// Code → which enterprise member scanned. Needs the corp token beside it.
    const USERINFO: &'static str = "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserinfo";

    /// The request URL for `fixed`, with the issuer's origin swapped in when
    /// the provider carries one (tests point the adapter at a loopback stub).
    fn url(cfg: &ProviderConfig, fixed: &str) -> String {
        swap_origin(cfg, fixed)
    }
}

impl UpstreamProvider for WeCom {
    fn scopes(&self, _cfg: &ProviderConfig) -> String {
        // wwlogin carries no scope= parameter; visibility is the agent's own
        // permission scope on the WeCom side.
        String::new()
    }

    fn authorize_url<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        redirect_uri: &'a str,
        state: &'a str,
        _nonce: &'a str,
        _code_challenge: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String>> + Send + 'a>> {
        Box::pin(async move {
            let agent_id = cfg
                .agent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow!("wecom providers require agent_id (the scan login is agent-scoped)")
                })?;
            let query = format!(
                "login_type=CorpApp&appid={}&agentid={}&redirect_uri={}&response_type=code&state={}",
                urlencoding::encode(&cfg.client_id),
                urlencoding::encode(agent_id),
                urlencoding::encode(redirect_uri),
                urlencoding::encode(state),
            );
            Ok(format!("{}?{}", Self::AUTHORIZE, query))
        })
    }

    fn exchange<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        redirect_uri: &'a str,
        code: &'a str,
        _code_verifier: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TokenSet>> + Send + 'a>> {
        Box::pin(async move {
            let _ = (redirect_uri, code);
            // The corp token authenticates the getuserinfo call; the login
            // code rides in `extra` so the profile step can spend it.
            let url = format!(
                "{}?corpid={}&corpsecret={}",
                Self::CORP_TOKEN,
                urlencoding::encode(&cfg.client_id),
                urlencoding::encode(&cfg.client_secret),
            );
            let client = crate::outbound::client();
            let body: Value = client.get(url).send().await?.json().await?;
            if body.get("errcode").and_then(|v| v.as_i64()).unwrap_or(0) != 0 {
                return Err(anyhow!(
                    "wecom token error: {}",
                    body.get("errmsg")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                ));
            }
            let access = body
                .get("access_token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("wecom access_token missing"))?
                .to_string();
            Ok(TokenSet {
                access_token: Some(access),
                id_token: None,
                extra: serde_json::json!({ "code": code })
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
            })
        })
    }

    fn profile<'a>(
        &'a self,
        _cfg: &'a ProviderConfig,
        tokens: &'a TokenSet,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<UpstreamProfile>> + Send + 'a>>
    {
        Box::pin(async move {
            let access = tokens.require_access()?;
            let code = tokens
                .extra
                .get("code")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("wecom login code missing from token set"))?;

            let url = format!(
                "{}?access_token={}&code={}",
                Self::USERINFO,
                urlencoding::encode(access),
                urlencoding::encode(code),
            );
            let client = crate::outbound::client();
            let body: Value = client.get(url).send().await?.json().await?;
            if body.get("errcode").and_then(|v| v.as_i64()).unwrap_or(0) != 0 {
                return Err(anyhow!(
                    "wecom getuserinfo error: {}",
                    body.get("errmsg")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                ));
            }

            // An enterprise member's userid — the same id the directory sync
            // stores, which is what makes the directory-link-first binding
            // exact for this platform.
            let subject = body
                .get("userid")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| {
                    anyhow!("wecom getuserinfo returned no userid (not an org member?)")
                })?;

            // The corp access token is a credential: strip it before the raw
            // payload is persisted on the identity row.
            Ok(UpstreamProfile {
                subject: subject.clone(),
                email: None,
                email_verified: false,
                display_name: None,
                directory_subject: Some(subject.clone()),
                raw: serde_json::json!({ "userid": subject }),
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
            // The corp token is the exact first leg the live flow takes
            // (getuserinfo runs under it), so issuing it proves corp id and
            // secret. Agent id is validated on the row save, not here.
            let url = format!(
                "{}?corpid={}&corpsecret={}",
                Self::url(cfg, Self::CORP_TOKEN),
                urlencoding::encode(&cfg.client_id),
                urlencoding::encode(&cfg.client_secret),
            );
            let call = format!("GET {}", redact_url(&url));
            let resp = crate::outbound::client()
                .get(&url)
                .send()
                .await
                .map_err(|e| format!("{call} — request failed: {e}"))?;
            let body = probe_body(resp)
                .await
                .map_err(|e| format!("{call} — {e}"))?;
            let parsed: Value = serde_json::from_str(&body).map_err(|_| {
                format!(
                    "{call} — wecom answered a non-JSON body: {}",
                    upstream_excerpt(&body)
                )
            })?;
            let errcode = parsed.get("errcode").and_then(Value::as_i64).unwrap_or(0);
            if errcode != 0 {
                return Err(format!(
                    "{call} (corp id and secret from the row) — wecom rejected the credentials: \
                     {} (errcode {})",
                    parsed
                        .get("errmsg")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                    errcode
                ));
            }
            match parsed.get("access_token").and_then(Value::as_str) {
                Some(_) => Ok("corp access token issued — corp id and secret accepted".into()),
                None => Err(format!("{call} — wecom answered without an access token")),
            }
        })
    }
}
