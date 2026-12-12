//! Concrete provider adapters.
//!
//! One file per upstream vendor. Each adapter maps onto [`UpstreamProvider`].
//! Endpoint URLs are fixed (GitHub/Google/Feishu/WeChat) or discovered
//! (generic OIDC via `{issuer}/.well-known/openid-configuration`).

mod dingtalk;
mod feishu;
mod github;
mod google;
mod oidc;
mod wechat;
mod wecom;

pub use dingtalk::DingTalk;
pub use feishu::Feishu;
pub use github::GitHub;
pub use google::Google;
pub use oidc::{fetch_discovery_doc, GenericOidc};
pub use wechat::WeChat;
pub use wecom::WeCom;

/// The fixed authorize endpoint of a built-in provider type, for the row-level
/// reachability check behind the admin list's Test button.
///
/// Generic OIDC has none here on purpose: its endpoints come from discovery,
/// so its check runs the discovery fetch against the saved issuer — which also
/// proves the issuer is configured — instead of pinging a URL that is not part
/// of the row's own configuration.
pub fn authorize_endpoint(provider_type: &str) -> Option<&'static str> {
    match provider_type {
        "github" => Some(GitHub::AUTHORIZE),
        "google" => Some(Google::AUTHORIZE),
        "feishu" => Some(Feishu::AUTHORIZE),
        "wechat" => Some(WeChat::AUTHORIZE),
        "dingtalk" => Some(DingTalk::AUTHORIZE),
        "wecom" => Some(WeCom::AUTHORIZE),
        _ => None,
    }
}

use super::provider::{get_json, ProviderConfig, TokenSet};
use anyhow::Result;
use serde_json::{Map, Value};

fn jstr(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn jstr_map(v: &Map<String, Value>, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn jbool(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn ready_url(
    url: String,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String>> + Send>> {
    Box::pin(async move { Ok(url) })
}

async fn oauth2_profile(cfg: &ProviderConfig, tokens: &TokenSet, user_url: &str) -> Result<Value> {
    let _ = cfg;
    let access = tokens.require_access()?;
    get_json(user_url, access).await
}
