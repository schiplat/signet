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

/// The adapter for a built-in provider type, shared by the sign-in flow and
/// the admin credential check so both drive the exact same code.
pub fn adapter_for(
    provider_type: &str,
) -> Option<std::sync::Arc<dyn UpstreamProvider + Send + Sync>> {
    match provider_type {
        "github" => Some(std::sync::Arc::new(GitHub)),
        "google" => Some(std::sync::Arc::new(Google)),
        "feishu" => Some(std::sync::Arc::new(Feishu)),
        "wechat" => Some(std::sync::Arc::new(WeChat)),
        "dingtalk" => Some(std::sync::Arc::new(DingTalk)),
        "wecom" => Some(std::sync::Arc::new(WeCom)),
        "oidc" => Some(std::sync::Arc::new(GenericOidc)),
        _ => None,
    }
}

use super::provider::{get_json, ProviderConfig, TokenSet, UpstreamProvider};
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
