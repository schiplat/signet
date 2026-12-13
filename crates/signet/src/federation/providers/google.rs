use super::{jbool, jstr, oauth2_profile, ready_url};
use crate::federation::provider::{
    post_token_form, probe_body, redact_url, swap_origin, upstream_excerpt, ProviderConfig,
    TokenSet, UpstreamProfile, UpstreamProvider,
};
use anyhow::{anyhow, Result};
use serde_json::Value;

pub struct Google;

impl Google {
    pub(crate) const AUTHORIZE: &'static str = "https://accounts.google.com/o/oauth2/v2/auth";
    const TOKEN: &'static str = "https://oauth2.googleapis.com/token";
    const USERINFO: &'static str = "https://openidconnect.googleapis.com/v1/userinfo";
}

impl UpstreamProvider for Google {
    fn scopes(&self, cfg: &ProviderConfig) -> String {
        cfg.effective_scopes("openid email profile")
    }

    fn authorize_url<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        redirect_uri: &'a str,
        state: &'a str,
        _nonce: &'a str,
        _code_challenge: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String>> + Send + 'a>> {
        let scope = self.scopes(cfg);
        // No `nonce`: this flow never consumes Google's id_token (identity is
        // resolved server-side from userinfo via the access token), so a nonce
        // we would not check is dead weight, not protection.
        let query = format!(
            "client_id={}&redirect_uri={}&response_type=code&state={}&scope={}&access_type=online&include_granted_scopes=true",
            urlencoding::encode(&cfg.client_id),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(state),
            urlencoding::encode(&scope),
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
            post_token_form(
                Self::TOKEN,
                &[
                    ("client_id", &cfg.client_id),
                    ("client_secret", &cfg.client_secret),
                    ("code", code),
                    ("redirect_uri", redirect_uri),
                    ("grant_type", "authorization_code"),
                ],
            )
            .await
        })
    }

    fn profile<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        tokens: &'a TokenSet,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<UpstreamProfile>> + Send + 'a>>
    {
        Box::pin(async move {
            let info = oauth2_profile(cfg, tokens, Self::USERINFO).await?;
            Ok(UpstreamProfile {
                subject: jstr(&info, "sub").ok_or_else(|| anyhow!("google profile missing sub"))?,
                email: jstr(&info, "email"),
                email_verified: jbool(&info, "email_verified"),
                display_name: jstr(&info, "name"),
                directory_subject: None,
                raw: info,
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
            // Google validates the client pair before whatever grant rides on
            // the request, and the refresh grant involves no redirect_uri — so
            // a refresh attempt with a probe token gives a clean split:
            // `invalid_client` names the credentials, `invalid_grant` proves
            // they were accepted and only the probe token was rejected.
            let url = swap_origin(cfg, Self::TOKEN);
            let call = format!("POST {}", redact_url(&url));
            let resp = crate::outbound::client()
                .post(&url)
                .form(&[
                    ("client_id", cfg.client_id.as_str()),
                    ("client_secret", cfg.client_secret.as_str()),
                    ("refresh_token", "signet-credential-probe"),
                    ("grant_type", "refresh_token"),
                ])
                .header("Accept", "application/json")
                .send()
                .await
                .map_err(|e| format!("{call} — request failed: {e}"))?;
            let body = probe_body(resp)
                .await
                .map_err(|e| format!("{call} — {e}"))?;
            let parsed: Value = serde_json::from_str(&body).map_err(|_| {
                format!(
                    "{call} — google answered a non-JSON body: {}",
                    upstream_excerpt(&body)
                )
            })?;
            match parsed.get("error").and_then(Value::as_str) {
                Some("invalid_client") => Err(format!(
                    "{call} (client id and secret from the row) — Google rejected the client id \
                     or secret (invalid_client)"
                )),
                Some("invalid_grant") => Ok(
                    "credentials accepted — the token endpoint rejected only the probe token \
                     (invalid_grant)"
                        .into(),
                ),
                Some(other) => Err(format!(
                    "{call} — google answered {}: {}",
                    other,
                    parsed
                        .get("error_description")
                        .and_then(Value::as_str)
                        .unwrap_or("no description")
                )),
                None => Err(format!(
                    "{call} — google answered without an error field: {}",
                    upstream_excerpt(&body)
                )),
            }
        })
    }
}
