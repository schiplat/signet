//! Upstream provider connectors.
//!
//! [`UpstreamProvider`] is the single integration surface: the flow in
//! [`super::routes`] drives `authorize_url` → `exchange` → `profile` for any
//! provider. Adding a provider means implementing this trait; nothing else in
//! Signet changes.
//!
//! Configuration lives in the `upstream_providers` table (client id/secret,
//! issuer for OIDC), so onboarding a provider needs no redeploy.

use anyhow::{anyhow, Result};
use serde::Deserialize;

/// Normalized who-just-signed-in payload from an upstream provider.
///
/// `subject` must be stable for the same upstream account (GitHub user id,
/// OIDC `sub`, WeChat unionid, ...). `email_verified == true` is required for
/// the auto-link path; without it the visitor must confirm the link.
#[derive(Debug, Clone)]
pub struct UpstreamProfile {
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    /// The org-platform contact id for the same person, when the sign-in
    /// adapter can resolve it (Feishu open_id → user_id, DingTalk unionid →
    /// userid, WeCom userid as-is). The callback tries the directory link on
    /// this BEFORE any email ceremony: the directory link is the
    /// platform-verified account mapping. None for providers with no org
    /// coupling (GitHub, Google, generic OIDC, personal WeChat).
    pub directory_subject: Option<String>,
    /// Full upstream profile payload, stored on `user_identities.raw`.
    pub raw: serde_json::Value,
}

/// Decrypted row of `upstream_providers`, ready for adapter use.
#[derive(Debug, Clone)]
pub struct ProviderConfig {
    pub code: String,
    pub provider_type: String,
    pub display_name: String,
    pub client_id: String,
    pub client_secret: String,
    pub issuer_url: Option<String>,
    /// WeCom only: the agent the scan login runs under. The login URL is
    /// agent-scoped while the contact API is corp-scoped, so the two ids both
    /// ride on the row.
    pub agent_id: Option<String>,
    pub scopes: Option<String>,
    /// `inherit` | `on` | `off` — this provider's override of the global JIT
    /// toggle. Resolved with [`effective_jit`].
    pub jit_mode: String,
    /// `inherit` | `any` | `verified` — how this provider's email assertion is
    /// read for auto-link/JIT. Resolved with [`effective_email_verified`].
    pub email_trust: String,
    /// The deployment's `SIGNET_OUTBOUND_ALLOW_PRIVATE` opt-in, threaded to the
    /// adapters: an intranet upstream IdP is exactly the deployment that opts
    /// in, and a hardcoded `false` at the fetch site makes the flag a no-op
    /// for generic OIDC discovery.
    pub outbound_allow_private: bool,
}

impl ProviderConfig {
    /// Admin forms store blank scopes as `""`; treat that as "use defaults".
    pub fn effective_scopes(&self, default: &str) -> String {
        self.scopes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default)
            .to_string()
    }
}

/// Resolves the provider's `jit_mode` against the global JIT toggle.
///
/// `on`/`off` are the administrator's per-provider word over the global
/// setting — the shape of "the corporate tenant may auto-create, the open
/// IdP may not". Unknown values fall through to `inherit`: a CHECK constraint
/// already guards the column, so this branch is belt-and-suspenders.
pub fn effective_jit(jit_mode: &str, global: bool) -> bool {
    match jit_mode {
        "on" => true,
        "off" => false,
        _ => global,
    }
}

/// Resolves how much a provider's email assertion is trusted, given what the
/// adapter reported and whether it returned an address at all.
///
/// - `any`: an address is proof enough (the Feishu stance — no verified flag
///   exists there; the row is pinned to this by migration for old providers).
/// - `verified` / `inherit`: the adapter's own flag stands.
pub fn effective_email_verified(
    email_trust: &str,
    adapter_verified: bool,
    has_email: bool,
) -> bool {
    match email_trust {
        "any" => has_email,
        _ => adapter_verified,
    }
}

type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Provider-specific OAuth2/OIDC behavior.
pub trait UpstreamProvider {
    /// Scope string sent to the provider (empty config → provider default).
    fn scopes(&self, cfg: &ProviderConfig) -> String;

    /// Build the URL the browser is redirected to. `code_challenge` is the
    /// S256 PKCE challenge for this attempt — upstreams that mandate PKCE
    /// (increasingly all of them) refuse the request without it.
    fn authorize_url<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        redirect_uri: &'a str,
        state: &'a str,
        nonce: &'a str,
        code_challenge: &'a str,
    ) -> BoxFuture<'a, Result<String>>;

    /// Exchange the callback `code` for tokens. `code_verifier` is this
    /// attempt's PKCE verifier, matched to the challenge sent on authorize.
    fn exchange<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        redirect_uri: &'a str,
        code: &'a str,
        code_verifier: &'a str,
    ) -> BoxFuture<'a, Result<TokenSet>>;

    /// Resolve the signed-in identity from the token set.
    fn profile<'a>(
        &'a self,
        cfg: &'a ProviderConfig,
        tokens: &'a TokenSet,
    ) -> BoxFuture<'a, Result<UpstreamProfile>>;

    /// The first, server-side leg of the real sign-in chain: prove the row's
    /// configured credentials against the provider's own credential/token
    /// endpoint — the same call the live flow makes. `Ok` carries a human
    /// detail for the admin UI, `Err` the upstream's rejection. Generic OIDC
    /// keeps the discovery fetch instead (its endpoints live on the issuer,
    /// not on this row's secrets).
    fn verify_credentials<'a>(
        &'a self,
        _cfg: &'a ProviderConfig,
    ) -> BoxFuture<'a, std::result::Result<String, String>> {
        Box::pin(async move { Err("no credential check for this provider type".to_string()) })
    }
}

/// Test seam shared by the fixed-type adapters: a row that carries an
/// `issuer_url` (normally only generic OIDC rows do) re-points its fixed
/// endpoints at that origin, which is how the test suite aims the real
/// request code at a local stub. The vendor's endpoint path is part of the
/// adapter's contract and is kept; the issuer's path is ignored.
pub(crate) fn swap_origin(cfg: &ProviderConfig, fixed: &str) -> String {
    let base = cfg
        .issuer_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(base) = base else {
        return fixed.to_string();
    };
    let (Ok(mut swapped), Ok(endpoint)) = (url::Url::parse(base), url::Url::parse(fixed)) else {
        return fixed.to_string();
    };
    swapped.set_path(endpoint.path());
    swapped.set_query(None);
    swapped.to_string()
}

/// Normalized token response subset the adapters rely on.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenSet {
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl TokenSet {
    pub fn require_access(&self) -> Result<&str> {
        self.access_token
            .as_deref()
            .ok_or_else(|| anyhow!("provider response missing access_token"))
    }
}

/// The URL as an error message may quote it: scheme, host and path only.
///
/// The query string is where credentials live on some upstreams — the WeChat
/// token endpoint takes `secret=` as a query parameter — and these errors end
/// up in the log stream via the callback's warn line, so the logged form must
/// not be able to carry them.
pub(crate) fn redact_url(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) => format!(
            "{}://{}{}",
            u.scheme(),
            u.host_str().unwrap_or_default(),
            u.path()
        ),
        Err(_) => "<unparseable url>".to_string(),
    }
}

/// First line of an upstream body, capped — it carries an errcode or
/// error_description into a stored error without turning the stored string
/// into a blob.
pub(crate) fn upstream_excerpt(body: &str) -> String {
    let line = body.lines().next().unwrap_or("").trim();
    if line.chars().count() <= 200 {
        return line.to_string();
    }
    let mut out: String = line.chars().take(200).collect();
    out.push('…');
    out
}

/// Reads a probe response as capped text; the caller owns the verdict.
pub(crate) async fn probe_body(resp: reqwest::Response) -> std::result::Result<String, String> {
    let bytes = crate::outbound::read_body_capped(resp)
        .await
        .map_err(|e| format!("response body could not be read: {e}"))?;
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// POSTs a token request over a client pinned to validated addresses.
///
/// Used by the generic OIDC adapter, whose endpoints come from a discovery
/// document and whose body carries the client secret: the destination must be
/// the address the outbound policy checked, not whatever DNS answers at connect
/// time.
pub async fn post_token_form_pinned(
    token_url: &str,
    form: &[(&str, &str)],
    allow_private: bool,
) -> Result<TokenSet> {
    let (client, url) = crate::outbound::pinned_client(token_url, allow_private)
        .await
        .map_err(|e| anyhow!(e.to_string()))?;
    let resp = client
        .post(url)
        .form(form)
        .header("Accept", "application/json")
        .send()
        .await?;
    let status = resp.status();
    let body = crate::outbound::read_body_capped(resp).await?;
    if !status.is_success() {
        return Err(anyhow!(
            "token endpoint returned {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

/// GETs a userinfo endpoint over a pinned client (bearer token attached).
pub async fn get_json_pinned(
    url: &str,
    access_token: &str,
    allow_private: bool,
) -> Result<serde_json::Value> {
    let (client, url) = crate::outbound::pinned_client(url, allow_private)
        .await
        .map_err(|e| anyhow!(e.to_string()))?;
    let resp = client
        .get(url.clone())
        .bearer_auth(access_token)
        .header("Accept", "application/json")
        .header("User-Agent", "signet-sso")
        .send()
        .await?;
    let status = resp.status();
    let body = crate::outbound::read_body_capped(resp).await?;
    if !status.is_success() {
        return Err(anyhow!(
            "GET {} returned {status}: {}",
            redact_url(url.as_str()),
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

/// POSTs a form-encoded token request and parses the JSON response.
pub async fn post_token_form(token_url: &str, form: &[(&str, &str)]) -> Result<TokenSet> {
    let resp = crate::outbound::client()
        .post(token_url)
        .form(form)
        .header("Accept", "application/json")
        .send()
        .await?;
    let status = resp.status();
    let body = crate::outbound::read_body_capped(resp).await?;
    if !status.is_success() {
        return Err(anyhow!(
            "token endpoint returned {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

/// GETs a JSON API endpoint with a bearer token.
pub async fn get_json(url: &str, access_token: &str) -> Result<serde_json::Value> {
    let resp = crate::outbound::client()
        .get(url)
        .bearer_auth(access_token)
        .header("Accept", "application/json")
        .header("User-Agent", "signet-sso")
        .send()
        .await?;
    let status = resp.status();
    let body = crate::outbound::read_body_capped(resp).await?;
    if !status.is_success() {
        return Err(anyhow!(
            "GET {} returned {status}: {}",
            redact_url(url),
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

/// GETs a JSON API endpoint with no Authorization header (e.g. WeChat token).
pub async fn get_json_plain(url: &str) -> Result<serde_json::Value> {
    let resp = crate::outbound::client()
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await?;
    let status = resp.status();
    let body = crate::outbound::read_body_capped(resp).await?;
    if !status.is_success() {
        return Err(anyhow!(
            "GET {} returned {status}: {}",
            redact_url(url),
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}
