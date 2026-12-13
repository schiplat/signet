use super::{jstr, ready_url};
use crate::federation::provider::{
    probe_body, redact_url, swap_origin, upstream_excerpt, ProviderConfig, TokenSet,
    UpstreamProfile, UpstreamProvider,
};
use anyhow::{anyhow, Result};
use serde_json::Value;

pub struct Feishu;

impl Feishu {
    pub(crate) const AUTHORIZE: &'static str =
        "https://accounts.feishu.cn/open-apis/authen/v1/authorize";
    const APP_TOKEN: &'static str =
        "https://open.feishu.cn/open-apis/auth/v3/app_access_token/internal";

    /// The request URL for `fixed`, with the issuer's origin swapped in when
    /// the provider carries one (tests point the adapter at a loopback stub).
    fn url(cfg: &ProviderConfig, fixed: &str) -> String {
        swap_origin(cfg, fixed)
    }
    const USER_TOKEN: &'static str = "https://open.feishu.cn/open-apis/authen/v1/oidc/access_token";
    const USERINFO: &'static str = "https://open.feishu.cn/open-apis/authen/v1/user_info";
}

impl UpstreamProvider for Feishu {
    fn scopes(&self, cfg: &ProviderConfig) -> String {
        // App console must grant these; Feishu authorize URL does not send scope=.
        // email → contact:user.email:readonly; enterprise_email → contact:user.employee:readonly.
        cfg.effective_scopes(
            "contact:user.base:readonly contact:user.email:readonly contact:user.employee:readonly",
        )
    }

    fn authorize_url<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        redirect_uri: &'a str,
        state: &'a str,
        _nonce: &'a str,
        _code_challenge: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String>> + Send + 'a>> {
        // Feishu still accepts `app_id` (App ID); `client_id` is the newer alias.
        let query = format!(
            "app_id={}&redirect_uri={}&response_type=code&state={}",
            urlencoding::encode(&cfg.client_id),
            urlencoding::encode(redirect_uri),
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
            // Feishu needs an app_access_token before exchanging the code.
            let client = crate::outbound::client();
            let app: Value = client
                .post(Self::APP_TOKEN)
                .json(&serde_json::json!({
                    "app_id": cfg.client_id,
                    "app_secret": cfg.client_secret,
                }))
                .send()
                .await?
                .json()
                .await?;
            let app_access = app
                .pointer("/app_access_token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("feishu app_access_token missing"))?
                .to_string();

            // Prefer the OIDC token endpoint (current Feishu docs); fall back
            // shape is still `{ data: { access_token } }`.
            let resp: Value = client
                .post(Self::USER_TOKEN)
                .header("Authorization", format!("Bearer {app_access}"))
                .json(&serde_json::json!({
                    "grant_type": "authorization_code",
                    "code": code,
                }))
                .send()
                .await?
                .json()
                .await?;
            let access = resp
                .pointer("/data/access_token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("feishu access_token missing"))?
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
            let resp: Value = client
                .get(Self::USERINFO)
                .header("Authorization", format!("Bearer {access}"))
                .send()
                .await?
                .json()
                .await?;
            let data = resp
                .get("data")
                .cloned()
                .ok_or_else(|| anyhow!("feishu userinfo missing data"))?;

            let open_id = jstr(&data, "open_id")
                .or_else(|| jstr(&data, "user_id"))
                .or_else(|| jstr(&data, "union_id"))
                .ok_or_else(|| anyhow!("feishu profile missing open_id"))?;

            // The directory sync keys members by the contact API's user_id,
            // while the sign-in subject is the open_id this app issued — so
            // the directory-link-first binding resolves one into the other.
            // A failure is graceful (the person falls to the email/pending
            // paths); base:readonly, already in the default scopes, is what
            // this call needs.
            let directory_subject = self.resolve_user_id(cfg, access, &open_id).await;

            Ok(UpstreamProfile {
                subject: open_id,
                email: jstr(&data, "email").or_else(|| jstr(&data, "enterprise_email")),
                // Feishu's contact API exposes no verified flag, so report the
                // honest `false`; whether an address still counts as verified
                // is the row's `email_trust` decision (`any` — what migration
                // 033 pinned for existing Feishu providers — vs `verified`,
                // which turns the provider pending-link-only).
                email_verified: false,
                display_name: jstr(&data, "name"),
                directory_subject,
                raw: data,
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
            // The app_access_token is the exact first leg the live flow takes
            // (code exchange runs under it), so issuing it proves app id and
            // secret on the internal-app endpoint.
            let url = Self::url(cfg, Self::APP_TOKEN);
            let call = format!("POST {}", redact_url(&url));
            let resp = crate::outbound::client()
                .post(&url)
                .json(&serde_json::json!({
                    "app_id": cfg.client_id,
                    "app_secret": cfg.client_secret,
                }))
                .send()
                .await
                .map_err(|e| format!("{call} — request failed: {e}"))?;
            let body = probe_body(resp)
                .await
                .map_err(|e| format!("{call} — {e}"))?;
            let app: Value = serde_json::from_str(&body).map_err(|_| {
                format!(
                    "{call} — feishu answered a non-JSON body: {}",
                    upstream_excerpt(&body)
                )
            })?;
            let code = app.get("code").and_then(Value::as_i64).unwrap_or(0);
            if code != 0 {
                return Err(format!(
                    "{call} (app id and secret from the row) — feishu rejected the credentials: \
                     {} (code {})",
                    app.get("msg").and_then(Value::as_str).unwrap_or("unknown"),
                    code
                ));
            }
            match app.pointer("/app_access_token").and_then(Value::as_str) {
                Some(_) => Ok("app access token issued — app id and secret accepted".into()),
                None => Err(format!(
                    "{call} — feishu answered without an app access token"
                )),
            }
        })
    }
}

impl Feishu {
    /// The contact API's user_id for an open_id, via the app token.
    async fn resolve_user_id(
        &self,
        cfg: &ProviderConfig,
        _user_access: &str,
        open_id: &str,
    ) -> Option<String> {
        let client = crate::outbound::client();
        let app: Value = client
            .post(Self::APP_TOKEN)
            .json(&serde_json::json!({
                "app_id": cfg.client_id,
                "app_secret": cfg.client_secret,
            }))
            .send()
            .await
            .ok()?
            .json()
            .await
            .ok()?;
        let app_access = app.get("app_access_token").and_then(|v| v.as_str())?;

        let url = format!(
            "https://open.feishu.cn/open-apis/contact/v3/users/{}?user_id_type=user_id",
            urlencoding::encode(open_id)
        );
        let resp: Value = client
            .get(url)
            .header("Authorization", format!("Bearer {app_access}"))
            .send()
            .await
            .ok()?
            .json()
            .await
            .ok()?;
        resp.pointer("/data/user/user_id")
            .and_then(|v| v.as_str())
            .map(str::to_string)
    }
}
