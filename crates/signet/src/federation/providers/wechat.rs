use super::{jstr, jstr_map, ready_url};
use crate::federation::provider::{
    get_json_plain, probe_body, redact_url, swap_origin, upstream_excerpt, ProviderConfig,
    TokenSet, UpstreamProfile, UpstreamProvider,
};
use anyhow::{anyhow, Result};
use serde_json::Value;

pub struct WeChat;

impl WeChat {
    pub(crate) const AUTHORIZE: &'static str = "https://open.weixin.qq.com/connect/qrconnect";
    const TOKEN: &'static str = "https://api.weixin.qq.com/sns/oauth2/access_token";

    /// The request URL for `fixed`, with the issuer's origin swapped in when
    /// the provider carries one (tests point the adapter at a loopback stub).
    fn url(cfg: &ProviderConfig, fixed: &str) -> String {
        swap_origin(cfg, fixed)
    }
}

impl UpstreamProvider for WeChat {
    fn scopes(&self, cfg: &ProviderConfig) -> String {
        cfg.effective_scopes("snsapi_login")
    }

    fn authorize_url<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        redirect_uri: &'a str,
        state: &'a str,
        _nonce: &'a str,
        _code_challenge: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String>> + Send + 'a>> {
        // WeChat website QR login requires the `#wechat_redirect` fragment.
        let query = format!(
            "appid={}&redirect_uri={}&response_type=code&scope={}&state={}#wechat_redirect",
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
            let url = format!(
                "{}?appid={}&secret={}&code={}&grant_type=authorization_code",
                Self::TOKEN,
                urlencoding::encode(&cfg.client_id),
                urlencoding::encode(&cfg.client_secret),
                urlencoding::encode(code),
            );
            // WeChat token endpoint rejects Authorization headers — plain GET.
            let tokens = get_json_plain(&url).await?;
            if let Some(errcode) = tokens.get("errcode").and_then(|v| v.as_i64()) {
                if errcode != 0 {
                    return Err(anyhow!(
                        "wechat token error {}: {}",
                        errcode,
                        jstr(&tokens, "errmsg").unwrap_or_default()
                    ));
                }
            }
            Ok(TokenSet {
                access_token: jstr(&tokens, "access_token"),
                id_token: None,
                extra: tokens.as_object().cloned().unwrap_or_default(),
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
            // unionid is the stable cross-app id; openid alone is per-app.
            // WeChat Open Platform often returns both on the token response;
            // no separate userinfo call is required for subject binding.
            let extra = &tokens.extra;
            let subject = jstr_map(extra, "unionid")
                .or_else(|| jstr_map(extra, "openid"))
                .ok_or_else(|| anyhow!("wechat profile missing unionid/openid"))?;
            // `raw` is persisted on `user_identities` and on the pending-link
            // row, so the token material is stripped first: the WeChat
            // access token is a 30-day-lived credential, and the sign-in flow
            // never consumes it again after this point. Unlike the other
            // adapters, WeChat's token response *is* the profile payload,
            // which is why the credential fields ride along at all.
            let mut raw = extra.clone();
            raw.remove("access_token");
            raw.remove("refresh_token");
            Ok(UpstreamProfile {
                subject,
                email: None,
                email_verified: false,
                display_name: jstr_map(extra, "nickname"),
                directory_subject: None,
                raw: serde_json::to_value(raw)?,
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
            // The sns token endpoint has no app-only credential probe, so the
            // check sends a deliberately invalid code: errcode 40029 means the
            // endpoint got past appid/secret validation and rejected only the
            // code — i.e. the credentials themselves are accepted. Anything
            // else surfaces verbatim (invalid appid, wrong secret, tenant IP
            // allowlist rejections, ...).
            let url = format!(
                "{}?appid={}&secret={}&code={}&grant_type=authorization_code",
                Self::url(cfg, Self::TOKEN),
                urlencoding::encode(&cfg.client_id),
                urlencoding::encode(&cfg.client_secret),
                urlencoding::encode("signet-credential-probe"),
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
                    "{call} — wechat answered a non-JSON body: {}",
                    upstream_excerpt(&body)
                )
            })?;
            let errcode = parsed.get("errcode").and_then(Value::as_i64).unwrap_or(0);
            match errcode {
                0 => Err(format!(
                    "{call} — unexpected response: the token endpoint issued a token for a \
                     probe code"
                )),
                40029 => Ok(format!(
                    "credentials accepted — the token endpoint rejected only the probe code \
                     (errcode {errcode})"
                )),
                _ => Err(format!(
                    "{call} (app id and secret from the row) — wechat rejected the credentials: \
                     {} (errcode {})",
                    parsed
                        .get("errmsg")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                    errcode
                )),
            }
        })
    }
}
