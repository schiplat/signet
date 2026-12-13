use super::{jbool, jstr, oauth2_profile, ready_url};
use crate::federation::provider::{
    post_token_form, swap_origin, ProviderConfig, TokenSet, UpstreamProfile, UpstreamProvider,
};
use anyhow::{anyhow, Result};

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
            let form = post_token_form(
                &swap_origin(cfg, Self::TOKEN),
                &[
                    ("client_id", &cfg.client_id),
                    ("client_secret", &cfg.client_secret),
                    ("refresh_token", "signet-credential-probe"),
                    ("grant_type", "refresh_token"),
                ],
            )
            .await;
            match form {
                // A probe refresh_token must never succeed; treat a token
                // response as a misconfigured stub, not as success.
                Ok(_) => Err(
                    "unexpected response: the token endpoint issued a token for a probe request"
                        .into(),
                ),
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("invalid_client") {
                        Err("Google rejected the client id or secret (invalid_client)".into())
                    } else if msg.contains("invalid_grant") {
                        Ok(
                            "credentials accepted — the token endpoint rejected only the probe \
                             token (invalid_grant)"
                                .into(),
                        )
                    } else {
                        Err(format!(
                            "google answered unexpectedly: {}",
                            msg.lines().next().unwrap_or("unknown error")
                        ))
                    }
                }
            }
        })
    }
}
