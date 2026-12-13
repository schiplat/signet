use super::{jbool, jstr, oauth2_profile, ready_url};
use crate::federation::provider::{
    get_json, post_token_form, probe_body, redact_url, swap_origin, upstream_excerpt,
    ProviderConfig, TokenSet, UpstreamProfile, UpstreamProvider,
};
use anyhow::{anyhow, Result};
use serde_json::Value;

pub struct GitHub;

impl GitHub {
    pub(crate) const AUTHORIZE: &'static str = "https://github.com/login/oauth/authorize";
    const TOKEN: &'static str = "https://github.com/login/oauth/access_token";
    const USER: &'static str = "https://api.github.com/user";
    const EMAILS: &'static str = "https://api.github.com/user/emails";
}

impl UpstreamProvider for GitHub {
    fn scopes(&self, cfg: &ProviderConfig) -> String {
        cfg.effective_scopes("read:user user:email")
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
            "client_id={}&redirect_uri={}&response_type=code&state={}&scope={}",
            urlencoding::encode(&cfg.client_id),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(state),
            urlencoding::encode(&self.scopes(cfg)),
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
            let user = oauth2_profile(cfg, tokens, Self::USER).await?;
            // GitHub returns `id` as a JSON number — coerce via jstr().
            let subject = jstr(&user, "id").ok_or_else(|| anyhow!("github profile missing id"))?;

            // GitHub does not surface emails on /user; ask /user/emails and
            // prefer the primary+verified address. Without a verified email
            // the auto-link path stays disabled (by design).
            let access = tokens.require_access()?;
            let emails = get_json(Self::EMAILS, access).await.unwrap_or_default();
            let email = emails
                .as_array()
                .and_then(|list| {
                    list.iter()
                        .find(|e| jbool(e, "primary") && jbool(e, "verified"))
                        .or_else(|| list.iter().find(|e| jbool(e, "verified")))
                })
                .and_then(|e| jstr(e, "email"));

            let verified_email = email.clone();
            Ok(UpstreamProfile {
                subject,
                email,
                email_verified: verified_email.is_some(),
                display_name: jstr(&user, "name").or_else(|| jstr(&user, "login")),
                directory_subject: None,
                raw: user,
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
            // GitHub answers its token endpoint with HTTP 200 either way —
            // the JSON `error` field is the verdict: a probe code rejected as
            // `bad_verification_code` proves the pair got past validation,
            // `incorrect_client_credentials` names the pair as wrong. The
            // token endpoint knows both classic OAuth apps and the OAuth
            // credentials of a GitHub App; the applications API only knows
            // the former.
            let url = swap_origin(cfg, Self::TOKEN);
            let call = format!("POST {}", redact_url(&url));
            let resp = crate::outbound::client()
                .post(&url)
                .header("Accept", "application/json")
                .form(&[
                    ("client_id", cfg.client_id.as_str()),
                    ("client_secret", cfg.client_secret.as_str()),
                    ("code", "signet-credential-probe"),
                ])
                .send()
                .await
                .map_err(|e| format!("{call} — request failed: {e}"))?;
            let body = probe_body(resp)
                .await
                .map_err(|e| format!("{call} — {e}"))?;
            let parsed: Value = serde_json::from_str(&body).map_err(|_| {
                format!(
                    "{call} — github answered a non-JSON body: {}",
                    upstream_excerpt(&body)
                )
            })?;
            match parsed.get("error").and_then(Value::as_str) {
                Some("bad_verification_code") => Ok(
                    "credentials accepted — the token endpoint rejected only the probe code \
                     (bad_verification_code)"
                        .into(),
                ),
                Some("incorrect_client_credentials") => Err(format!(
                    "{call} (client id and secret from the row) — GitHub rejected the client id \
                     or secret (incorrect_client_credentials)"
                )),
                Some(other) => Err(format!(
                    "{call} — github answered {}: {}",
                    other,
                    parsed
                        .get("error_description")
                        .and_then(Value::as_str)
                        .unwrap_or("no description")
                )),
                None => match parsed.get("access_token") {
                    Some(_) => Err(format!(
                        "{call} — unexpected response: the token endpoint issued a token for a \
                         probe code"
                    )),
                    None => Err(format!(
                        "{call} — github answered without an error field: {}",
                        upstream_excerpt(&body)
                    )),
                },
            }
        })
    }
}
