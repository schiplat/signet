use super::require_admin_user;
use crate::audit::{record, AuditEvent};
use crate::crypto::util::{random_token, sha256_hex};
use crate::error::AppResult;
use crate::http::extract::AuditIp;
use crate::state::AppState;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/integrations", get(integrations))
        .route(
            "/admin/scim/token",
            post(scim_generate_token).delete(scim_revoke_token),
        )
}

async fn integrations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let _ = require_admin_user(&state, &headers).await?;
    let scim_configured: bool = scim_token_configured(&state.pool).await?;
    let base = state.public_base();
    // Derived from the effective issuer, same as Settings -> Server identity:
    // there is no separately configurable relying party.
    let (rp_id, rp_origin) = crate::settings::effective_webauthn(&state.issuer());
    Ok(Json(json!({
        "scim": {
            "enabled": scim_configured,
            "base_url": format!("{base}/scim/v2"),
            "token_configured": scim_configured,
        },
        "webauthn": { "rp_id": rp_id, "rp_origin": rp_origin },
    })))
}

async fn scim_token_configured(pool: &sqlx::PgPool) -> AppResult<bool> {
    let stored: Option<String> =
        sqlx::query_scalar("SELECT token_hash FROM scim_config WHERE id = TRUE")
            .fetch_optional(pool)
            .await?
            .flatten();
    Ok(stored.is_some())
}

/// Generate (or rotate) the SCIM bearer token. Plaintext is returned exactly once.
async fn scim_generate_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);
    let plaintext = random_token(32);
    let hash = sha256_hex(&plaintext);

    sqlx::query(
        r#"
        INSERT INTO scim_config (id, token_hash, updated_at) VALUES (TRUE, $1, NOW())
        ON CONFLICT (id) DO UPDATE SET token_hash = EXCLUDED.token_hash, updated_at = NOW()
        "#,
    )
    .bind(&hash)
    .execute(&state.pool)
    .await?;

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "scim.token_rotate",
            resource_type: "scim",
            resource_id: None,
            detail: json!({}),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "scim_token_rotate",
        None,
        Some(actor.id),
        crate::notify::events::admin_action("SCIM token rotated", &actor.email, &[]),
    )
    .await;

    Ok(Json(json!({ "token": plaintext })))
}

/// Revoke the SCIM bearer token (disables the SCIM API until a new one is issued).
async fn scim_revoke_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    audit_ip: Option<Extension<AuditIp>>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = require_admin_user(&state, &headers).await?;
    let ip = crate::http::extract::audit_ip(audit_ip);

    sqlx::query("UPDATE scim_config SET token_hash = NULL, updated_at = NOW() WHERE id = TRUE")
        .execute(&state.pool)
        .await?;

    // Revoking retires the IdP's authority, so the disable claims it was holding
    // go with it. Left in place they would outlive their author: an admin enable
    // cannot override an upstream claim, so those accounts would have no way
    // back. Rotating the token (`POST` on the same route) keeps a token and
    // deliberately does *not* come through here — the IdP is still pushing.
    let released = crate::authority::release_dead_authority_claims(&state.pool).await?;
    if released > 0 {
        tracing::info!(released, "released disable claims of a revoked authority");
    }

    record(
        &state,
        AuditEvent {
            actor: Some(actor.clone()),
            action: "scim.token_revoke",
            resource_type: "scim",
            resource_id: None,
            detail: json!({}),
            ip,
            user_agent: crate::http::extract::user_agent(&headers),
            client_id: None,
        },
    )
    .await;
    crate::notify::dispatch(
        &state,
        "scim_token_revoke",
        None,
        Some(actor.id),
        crate::notify::events::admin_action(
            "SCIM token revoked",
            &actor.email,
            &[("Disable claims released", released.to_string())],
        ),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}
