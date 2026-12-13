//! Admin APIs for federated identity management.
//!
//! Every route here requires an admin, and the module is the only place
//! federation's admin surface lives — the visitor-facing and self-service
//! `/api/v1/auth/sso/*` paths are in [`super::routes`], so "what can be
//! reached without a token?" is answered by reading one file rather than by
//! scanning this one for the exceptions.
//!
//! `/api/v1/admin/sso/providers*` is CRUD for upstream providers, with the
//! client secret write-only (rotate-only, never serialized back), plus
//! enable/disable and the computed callback URL each provider must be
//! registered with.
//!
//! `/auth/sso/callback-url` sits under the `/auth/` prefix but is read with
//! admin rights: it is the value an admin pastes into the provider's console.

use crate::audit::{record, AuditEvent};
use crate::auth::current_user;
use crate::error::{AppError, AppResult};
use crate::http::extract::AuditIp;
use crate::models::User;
use crate::roles::require_admin_role;
use crate::state::AppState;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/sso/providers", get(admin_list).post(admin_create))
        .route(
            "/admin/sso/providers/{code}",
            axum::routing::put(admin_update).delete(admin_delete),
        )
        .route(
            "/admin/sso/providers/{code}/enabled",
            post(admin_set_enabled),
        )
        .route(
            "/admin/sso/providers/{code}/test",
            post(admin_test_provider),
        )
        .route(
            "/admin/settings/sso",
            get(get_sso_settings).patch(patch_sso_settings),
        )
        .route("/admin/sso/discovery-check", post(discovery_check))
        // Admin-only despite the `/auth/` prefix: it is the value an admin
        // pastes into the provider's console, so it is read with admin rights.
        .route("/auth/sso/callback-url", get(callback_url))
}

/// Whether first-time SSO with a verified email may create a local member.
///
/// Reads `app_settings.sso.jit_provision`; if the row is missing, falls back
/// to `SIGNET_SSO_JIT_PROVISION` (default true).
pub async fn sso_jit_provision_enabled(pool: &PgPool, env_default: bool) -> AppResult<bool> {
    let value: Option<Value> =
        sqlx::query_scalar("SELECT value FROM app_settings WHERE key = 'sso.jit_provision'")
            .fetch_optional(pool)
            .await?;
    Ok(value.and_then(|v| v.as_bool()).unwrap_or(env_default))
}

async fn set_sso_jit_provision(pool: &PgPool, enabled: bool) -> AppResult<()> {
    sqlx::query(
        r#"
        INSERT INTO app_settings (key, value, updated_at)
        VALUES ('sso.jit_provision', $1, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        "#,
    )
    .bind(json!(enabled))
    .execute(pool)
    .await?;
    Ok(())
}

async fn get_sso_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let actor = current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let jit_provision =
        sso_jit_provision_enabled(&state.pool, state.config.sso_jit_provision).await?;
    Ok(Json(json!({ "jit_provision": jit_provision })))
}

#[derive(Debug, Deserialize)]
struct PatchSsoSettings {
    jit_provision: bool,
}

async fn patch_sso_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<PatchSsoSettings>,
) -> AppResult<Json<Value>> {
    let actor = current_user(&state, &headers).await?;
    require_admin_role(&actor)?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    set_sso_jit_provision(&state.pool, body.jit_provision).await?;
    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "settings.sso_update",
            resource_type: "settings",
            resource_id: Some("sso.jit_provision".into()),
            detail: json!({ "jit_provision": body.jit_provision }),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "settings_sso",
        None,
        Some(actor.id),
        crate::notify::events::admin_action(
            "Federation settings changed",
            &actor.email,
            &[("JIT provisioning", body.jit_provision.to_string())],
        ),
    )
    .await;
    Ok(Json(json!({ "jit_provision": body.jit_provision })))
}

// ---------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------

/// Serialized provider row — client_secret never leaves the server.
#[derive(Debug, sqlx::FromRow, serde::Serialize)]
struct AdminProvider {
    code: String,
    provider_type: String,
    display_name: String,
    client_id: String,
    issuer_url: Option<String>,
    scopes: Option<String>,
    /// Per-provider admission list; `[]` means the provider adds no restriction
    /// of its own (the global list still applies).
    allowed_email_domains: Vec<String>,
    /// `inherit` | `on` | `off`: this provider's override of the global JIT
    /// toggle (`inherit` follows Settings → SSO).
    jit_mode: String,
    /// `inherit` | `any` | `verified`: how this provider's email assertion is
    /// read for auto-link/JIT.
    email_trust: String,
    enabled: bool,
    /// Count of user bindings, for the admin list view.
    bindings: i64,
    /// Last row-level reachability check (the list's Test button). Null until
    /// the first check runs; `check_ok = false` carries the upstream's error.
    #[sqlx(default)]
    checked_at: Option<chrono::DateTime<chrono::Utc>>,
    #[sqlx(default)]
    check_ok: Option<bool>,
    #[sqlx(default)]
    check_error: Option<String>,
    /// Concrete redirect URI to register with this provider, computed from
    /// the public base URL. Filled in after the query (see admin_list).
    #[sqlx(skip)]
    callback_url: String,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

async fn require_admin(state: &AppState, headers: &HeaderMap) -> AppResult<User> {
    let user = current_user(state, headers).await?;
    require_admin_role(&user)?;
    Ok(user)
}

async fn admin_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    require_admin(&state, &headers).await?;
    let mut providers: Vec<AdminProvider> = sqlx::query_as(
        r#"
        SELECT p.code, p.provider_type, p.display_name, p.client_id, p.issuer_url,
               p.scopes, p.allowed_email_domains, p.jit_mode, p.email_trust, p.enabled,
               (SELECT COUNT(*) FROM user_identities ui WHERE ui.provider_code = p.code) AS bindings,
               p.checked_at, p.check_ok, p.check_error,
               p.created_at, p.updated_at
        FROM upstream_providers p
        ORDER BY p.code
        "#,
    )
    .fetch_all(&state.pool)
    .await?;
    for p in &mut providers {
        p.callback_url = super::callback_url(&state, &p.code);
    }
    Ok(Json(json!({ "providers": providers })))
}

#[derive(Debug, Deserialize)]
struct ProviderBody {
    code: String,
    provider_type: String,
    display_name: String,
    client_id: String,
    /// Write-only: empty/absent on update means "keep the stored secret".
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    issuer_url: Option<String>,
    /// WeCom only: the agent the scan login runs under. Required for wecom.
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    scopes: Option<String>,
    /// Domains this provider may admit, on top of the global allowlist. Absent
    /// or empty clears the provider-level restriction, which is what every
    /// provider had before this existed.
    #[serde(default)]
    allowed_email_domains: Option<Vec<String>>,
    /// Per-provider JIT override; defaults to following the global toggle.
    #[serde(default)]
    jit_mode: Option<String>,
    /// Per-provider email trust; defaults to the adapter's own flag.
    #[serde(default)]
    email_trust: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

const VALID_TYPES: &[&str] = &[
    "github", "google", "feishu", "wechat", "dingtalk", "wecom", "oidc",
];
const VALID_JIT_MODES: &[&str] = &["inherit", "on", "off"];
const VALID_EMAIL_TRUST: &[&str] = &["inherit", "any", "verified"];

/// Normalizes the two per-provider policy fields, rejecting unknown values
/// under a name that says which field is wrong.
fn provider_policy(body: &ProviderBody) -> AppResult<(String, String)> {
    let jit_mode = body.jit_mode.as_deref().unwrap_or("inherit").trim();
    if !VALID_JIT_MODES.contains(&jit_mode) {
        return Err(AppError::bad_request(
            "jit_mode must be one of: inherit, on, off",
        ));
    }
    let email_trust = body.email_trust.as_deref().unwrap_or("inherit").trim();
    if !VALID_EMAIL_TRUST.contains(&email_trust) {
        return Err(AppError::bad_request(
            "email_trust must be one of: inherit, any, verified",
        ));
    }
    Ok((jit_mode.to_string(), email_trust.to_string()))
}

/// The risky half of the email-trust policy, said out loud at save time.
///
/// `any` makes auto-link — and, with `jit_mode=on`, account creation — follow
/// whoever asserts an email at that provider. That is safe only while the
/// tenant actually controls its users' contact emails (the assumption the
/// Feishu pin in migration `033` makes for corporate tenants). A provider
/// whose users can edit their own contact email lets a registrant claim
/// `victim@corp.com` before the victim ever signs up, which is a
/// pre-account hijack. Nothing is refused: a deployment may have exactly that
/// tenant — this is the warning that makes the choice visible in the logs.
fn warn_if_any_email_trust(code: &str, email_trust: &str) {
    if email_trust == "any" {
        tracing::warn!(
            provider = %code,
            "email_trust=any: auto-link (and JIT, if enabled) will trust any email this \
             provider asserts — safe only for a tenant whose contact emails the admin \
             controls"
        );
    }
}

/// The provider's domain list, checked and normalized.
///
/// The same checks the global list applies, under a name that says which field
/// is wrong — an administrator who mistypes `@corp.example` here has to be told
/// this is about a domain, not that "email_domains" is malformed.
fn provider_domains(body: &ProviderBody) -> AppResult<Vec<String>> {
    let domains = body.allowed_email_domains.clone().unwrap_or_default();
    crate::admission::validate_domains(&domains, "allowed_email_domains")
        .map_err(AppError::bad_request)
}

/// The agent id as stored: trimmed, empty means absent (the column is NULL,
/// matching how issuer_url and the other optional fields are persisted).
fn trim_agent_id(body: &ProviderBody) -> Option<String> {
    body.agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn validate_body(body: &ProviderBody, allow_private: bool) -> AppResult<()> {
    let code_ok = !body.code.is_empty()
        && body
            .code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !code_ok {
        return Err(AppError::bad_request(
            "code must be non-empty [a-zA-Z0-9_-]",
        ));
    }
    if !VALID_TYPES.contains(&body.provider_type.as_str()) {
        return Err(AppError::bad_request("unknown provider_type"));
    }
    if body.provider_type == "oidc" && body.issuer_url.as_deref().unwrap_or("").is_empty() {
        return Err(AppError::bad_request("oidc providers require issuer_url"));
    }
    if body.provider_type == "wecom"
        && body
            .agent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    {
        return Err(AppError::bad_request(
            "wecom providers require agent_id (the scan login is agent-scoped)",
        ));
    }
    // Reject non-http(s) or literal private/loopback hosts up front. Only the
    // URL shape is checked here (no DNS): internal IdPs are commonly reached by
    // name, which must keep working.
    if let Some(issuer) = body
        .issuer_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        crate::outbound::validate_shape(issuer, allow_private)?;
    }
    if body.client_id.trim().is_empty() {
        return Err(AppError::bad_request("client_id is required"));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct DiscoveryCheckBody {
    issuer: String,
}

/// Live OIDC discovery probe behind the Providers dialog's **Check** button.
///
/// A typo'd issuer otherwise surfaces at first third-party sign-in — on the
/// login page, far from the field that caused it. This runs the same fetch a
/// real sign-in will (`{issuer}/.well-known/openid-configuration`, through the
/// same pinned-client outbound policy), uncached, and reports the endpoints
/// the document names. Every failure — shape, policy, DNS, status, parse — is
/// a structured `{"ok": false, "error": …}` rather than a 4xx, so the dialog
/// can show the reason next to the field it came from.
///
/// Read-only: nothing is stored, nothing is audited, the fetch never touches
/// the sign-in path's discovery cache.
async fn discovery_check(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<DiscoveryCheckBody>,
) -> AppResult<Json<Value>> {
    require_admin(&state, &headers).await?;
    let allow_private = state.config.outbound_allow_private;
    let issuer = body.issuer.trim().trim_end_matches('/');
    if issuer.is_empty() {
        return Ok(Json(json!({ "ok": false, "error": "issuer URL is empty" })));
    }
    if let Err(e) = crate::outbound::validate_shape(issuer, allow_private) {
        return Ok(Json(json!({ "ok": false, "error": e.to_string() })));
    }
    let doc = match crate::federation::providers::fetch_discovery_doc(issuer, allow_private).await {
        Ok(doc) => doc,
        Err(e) => {
            return Ok(Json(
                json!({ "ok": false, "error": e.to_string().lines().next().unwrap_or("fetch failed") }),
            ))
        }
    };

    // The endpoints are upstream data: an endpoint that would be refused by
    // the outbound policy (e.g. a private token endpoint while the deployment
    // disallows private targets) would kill the exchange at first sign-in,
    // which is exactly what this check exists to surface early.
    let mut warnings: Vec<Value> = Vec::new();
    let mut endpoint = |field: &str, doc: &Value| -> Option<String> {
        let url = doc.get(field).and_then(|v| v.as_str()).map(str::to_string);
        if let Some(url) = &url {
            if let Err(e) = crate::outbound::validate_shape(url, allow_private) {
                warnings.push(json!({ "field": field, "error": e.to_string() }));
            }
        } else if field == "authorization_endpoint" || field == "token_endpoint" {
            warnings
                .push(json!({ "field": field, "error": "missing from the discovery document" }));
        }
        url
    };
    let authorization = endpoint("authorization_endpoint", &doc);
    let token = endpoint("token_endpoint", &doc);
    let userinfo = endpoint("userinfo_endpoint", &doc);
    let scopes_supported: Vec<String> = doc
        .get("scopes_supported")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    Ok(Json(json!({
        "ok": true,
        "issuer_reported": doc.get("issuer").and_then(|v| v.as_str()),
        "authorization_endpoint": authorization,
        "token_endpoint": token,
        "userinfo_endpoint": userinfo,
        "scopes_supported": scopes_supported,
        "warnings": warnings,
    })))
}

/// The row-level reachability check behind the Providers list's **Test**
/// button.
///
/// A provider row records configuration, not health: `enabled` says the admin
/// wants it used and the binding count says people did — neither says the
/// upstream answers today. This runs a real request the way a sign-in will:
/// fixed-endpoint providers (GitHub/Google/Feishu/WeChat) get their authorize
/// URL fetched through the adapter's own credential leg, and generic
/// OIDC runs a live discovery fetch against the saved issuer — which also
/// proves the issuer is configured.
///
/// Fixed types prove the row's secrets, not the vendor's uptime: each adapter
/// runs the exact call a live sign-in makes first (the org/app/corp token
/// fetch, GitHub's applications-API basic-auth probe, Google's refresh-grant
/// probe, WeChat's probe code), so a wrong id or secret fails here instead of
/// at the first real sign-in.
///
/// The result is stored on the row (`checked_at` / `check_ok` / `check_error`)
/// so the list shows the last real answer and its age across reloads.
/// Failures come back as `{"ok": false, "error": …}` with a 200 — the same
/// contract as the dialog's discovery check — and, like that check, the
/// action is read-only diagnostics: nothing audited, nothing logged beyond
/// the stored columns.
/// Columns the credential check loads. The same shape the sign-in flow's
/// `load_provider` selects, minus `enabled` — a row can be checked before it
/// is switched on.
type TestProviderRow = (
    String,         // code
    String,         // provider_type
    String,         // display_name
    String,         // client_id
    String,         // client_secret_enc
    Option<String>, // issuer_url
    Option<String>, // scopes
    String,         // jit_mode
    String,         // email_trust
    Option<String>, // agent_id (WeCom scan login)
);

async fn admin_test_provider(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code): Path<String>,
) -> AppResult<Json<Value>> {
    require_admin(&state, &headers).await?;
    let row: Option<TestProviderRow> = sqlx::query_as(
        "SELECT code, provider_type, display_name, client_id, client_secret_enc, \
                issuer_url, scopes, jit_mode, email_trust, agent_id \
         FROM upstream_providers WHERE code = $1",
    )
    .bind(&code)
    .fetch_optional(&state.pool)
    .await?;
    let Some((
        code,
        provider_type,
        display_name,
        client_id,
        secret_enc,
        issuer_url,
        scopes,
        jit_mode,
        email_trust,
        agent_id,
    )) = row
    else {
        return Err(AppError::not_found("provider not found"));
    };
    let client_secret = state
        .encryptor
        .decrypt(&secret_enc)
        .ok_or_else(|| AppError::unavailable("provider secret could not be decrypted"))?;
    let cfg = crate::federation::provider::ProviderConfig {
        code: code.clone(),
        provider_type: provider_type.clone(),
        display_name,
        client_id,
        client_secret,
        issuer_url,
        agent_id,
        scopes,
        jit_mode,
        email_trust,
        outbound_allow_private: state.config.outbound_allow_private,
    };

    // Fixed types run the adapter's own credential leg — the same call the
    // live sign-in makes first — so the check validates the row's secrets,
    // not merely that a vendor host is up. OIDC keeps the discovery fetch.
    let outcome: Result<String, String> = match provider_type.as_str() {
        "oidc" => {
            let issuer = cfg
                .issuer_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match issuer {
                None => Err("no issuer configured — set the issuer URL, then run the check".into()),
                Some(iss) => {
                    match crate::federation::providers::fetch_discovery_doc(
                        iss,
                        state.config.outbound_allow_private,
                    )
                    .await
                    {
                        Ok(doc) => {
                            let auth = doc
                                .get("authorization_endpoint")
                                .and_then(|v| v.as_str())
                                .unwrap_or("not named");
                            Ok(format!("discovery answered; authorization endpoint {auth}"))
                        }
                        Err(e) => Err(e
                            .to_string()
                            .lines()
                            .next()
                            .unwrap_or("discovery fetch failed")
                            .to_string()),
                    }
                }
            }
        }
        t => match crate::federation::providers::adapter_for(t) {
            None => Err(format!("unknown provider type `{t}`")),
            Some(adapter) => {
                // The vendor endpoints are public; the only row-controlled URL
                // is an issuer_url override (a test seam the API also
                // accepts). Admin checks honor the same private-address policy
                // as every other admin-initiated outbound: re-validate the
                // origin that is about to be hit.
                if let Some(base) = cfg
                    .issuer_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    crate::outbound::validate_shape(base, state.config.outbound_allow_private)?;
                }
                adapter.verify_credentials(&cfg).await
            }
        },
    };

    let ok = outcome.is_ok();
    sqlx::query(
        "UPDATE upstream_providers SET checked_at = NOW(), check_ok = $1, check_error = $2 \
         WHERE code = $3",
    )
    .bind(ok)
    .bind(outcome.as_ref().err())
    .bind(&code)
    .execute(&state.pool)
    .await?;

    Ok(Json(match outcome {
        Ok(detail) => json!({ "ok": true, "detail": detail }),
        Err(error) => json!({ "ok": false, "error": error }),
    }))
}

async fn admin_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Json(body): Json<ProviderBody>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    validate_body(&body, state.config.outbound_allow_private)?;
    let allowed_email_domains = provider_domains(&body)?;
    let (jit_mode, email_trust) = provider_policy(&body)?;
    warn_if_any_email_trust(&body.code, &email_trust);
    let secret = body
        .client_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::bad_request("client_secret is required"))?;
    let secret_enc = state.encryptor.encrypt(secret);

    // `scopes`/`display_name` are NOT NULL in the schema: empty form values
    // bind as "" (empty string), never SQL NULL.
    let scopes_value = body
        .scopes
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    let display_value = if body.display_name.trim().is_empty() {
        body.code.clone()
    } else {
        body.display_name.trim().to_string()
    };

    sqlx::query(
        r#"
        INSERT INTO upstream_providers
            (code, provider_type, display_name, client_id, client_secret_enc,
             issuer_url, scopes, allowed_email_domains, jit_mode, email_trust, enabled, agent_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        "#,
    )
    .bind(&body.code)
    .bind(&body.provider_type)
    .bind(&display_value)
    .bind(body.client_id.trim())
    .bind(&secret_enc)
    .bind(
        body.issuer_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    )
    .bind(&scopes_value)
    .bind(&allowed_email_domains)
    .bind(&jit_mode)
    .bind(&email_trust)
    .bind(body.enabled.unwrap_or(true))
    .bind(trim_agent_id(&body))
    .execute(&state.pool)
    .await
    .map_err(|e| db_conflict(e, &body.code))?;

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "admin.sso_provider.create",
            resource_type: "sso_provider",
            resource_id: Some(body.code.clone()),
            detail: json!({
                "provider_type": body.provider_type,
                "jit_mode": jit_mode,
                "email_trust": email_trust,
            }),
            ip,
            user_agent: None,
            client_id: None,
        },
    )
    .await;

    Ok(Json(json!({ "ok": true, "code": body.code })))
}

async fn admin_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(code): Path<String>,
    Json(body): Json<ProviderBody>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    validate_body(&body, state.config.outbound_allow_private)?;
    let allowed_email_domains = provider_domains(&body)?;
    let (jit_mode, email_trust) = provider_policy(&body)?;
    warn_if_any_email_trust(&body.code, &email_trust);

    // NOT NULL columns: empty form values become "" / code, never SQL NULL.
    let scopes_value = body
        .scopes
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    let display_value = if body.display_name.trim().is_empty() {
        code.clone()
    } else {
        body.display_name.trim().to_string()
    };

    let result = if body
        .client_secret
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        // Rotation: only when a new secret was supplied.
        let secret_enc = state
            .encryptor
            .encrypt(body.client_secret.as_deref().unwrap_or_default().trim());
        sqlx::query(
            r#"
            UPDATE upstream_providers SET
                provider_type = $2, display_name = $3, client_id = $4,
                client_secret_enc = $5, issuer_url = $6, scopes = $7,
                allowed_email_domains = $8, jit_mode = $9, email_trust = $10,
                enabled = $11, agent_id = $12, updated_at = NOW()
            WHERE code = $1
            "#,
        )
        .bind(&code)
        .bind(&body.provider_type)
        .bind(&display_value)
        .bind(body.client_id.trim())
        .bind(&secret_enc)
        .bind(
            body.issuer_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        )
        .bind(&scopes_value)
        .bind(&allowed_email_domains)
        .bind(&jit_mode)
        .bind(&email_trust)
        .bind(body.enabled.unwrap_or(true))
        .execute(&state.pool)
        .await
    } else {
        sqlx::query(
            r#"
            UPDATE upstream_providers SET
                provider_type = $2, display_name = $3, client_id = $4,
                issuer_url = $5, scopes = $6, allowed_email_domains = $7,
                jit_mode = $8, email_trust = $9, enabled = $10, updated_at = NOW()
            WHERE code = $1
            "#,
        )
        .bind(&code)
        .bind(&body.provider_type)
        .bind(&display_value)
        .bind(body.client_id.trim())
        .bind(
            body.issuer_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        )
        .bind(&scopes_value)
        .bind(&allowed_email_domains)
        .bind(&jit_mode)
        .bind(&email_trust)
        .bind(body.enabled.unwrap_or(true))
        .bind(trim_agent_id(&body))
        .execute(&state.pool)
        .await
    };
    if result?.rows_affected() == 0 {
        return Err(AppError::not_found("provider not found"));
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "admin.sso_provider.update",
            resource_type: "sso_provider",
            resource_id: Some(code.clone()),
            detail: json!({
                "secret_rotated": body.client_secret.is_some(),
                "allowed_email_domains": allowed_email_domains,
                "jit_mode": jit_mode,
                "email_trust": email_trust,
            }),
            ip,
            user_agent: None,
            client_id: None,
        },
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

async fn admin_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(code): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let result = sqlx::query("DELETE FROM upstream_providers WHERE code = $1")
        .bind(&code)
        .execute(&state.pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::not_found("provider not found"));
    }
    // user_identities rows cascade; record how many links were dropped.
    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "admin.sso_provider.delete",
            resource_type: "sso_provider",
            resource_id: Some(code.clone()),
            detail: json!({}),
            ip,
            user_agent: None,
            client_id: None,
        },
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

async fn admin_set_enabled(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
    Path(code): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| AppError::bad_request("enabled (bool) is required"))?;
    let result = sqlx::query(
        "UPDATE upstream_providers SET enabled = $2, updated_at = NOW() WHERE code = $1",
    )
    .bind(&code)
    .bind(enabled)
    .execute(&state.pool)
    .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::not_found("provider not found"));
    }
    record(
        &state,
        AuditEvent {
            actor: Some(actor),
            action: "admin.sso_provider.update",
            resource_type: "sso_provider",
            resource_id: Some(code.clone()),
            detail: json!({ "enabled": enabled }),
            ip,
            user_agent: None,
            client_id: None,
        },
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

fn db_conflict(e: sqlx::Error, code: &str) -> AppError {
    if let sqlx::Error::Database(db) = &e {
        if db
            .constraint()
            .is_some_and(|c| c.contains("upstream_providers_pkey"))
        {
            return AppError::bad_request(format!("provider '{code}' already exists"));
        }
    }
    AppError::from(e)
}

/// The callback URL pattern admins must register with each provider.
async fn callback_url(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    require_admin(&state, &headers).await?;
    Ok(Json(json!({
        // Same shape for every provider; {provider} is the configured code.
        "callback_url": super::callback_url(&state, "{provider}"),
    })))
}
