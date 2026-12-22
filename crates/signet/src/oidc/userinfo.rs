use crate::error::{AppError, AppResult};
use crate::models::{User, USER_COLS};
use crate::state::AppState;
use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::Json;
use jsonwebtoken::{Algorithm, Validation};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
struct AccessClaims {
    sub: String,
    aud: String,
    iat: i64,
    token_use: Option<String>,
    scope: Option<String>,
    /// The Signet session the token was minted under; a revoked session
    /// invalidates the token before its TTL lapses (mirrors introspection).
    #[serde(default)]
    sid: Option<String>,
}

pub async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::unauthorized("missing Authorization"))?;
    let token = auth
        .strip_prefix("Bearer ")
        .ok_or_else(|| AppError::unauthorized("invalid Authorization"))?;

    // The decoding key is parsed once at startup and lives in `AppState`. Doing
    // it here would put a blocking PEM read and an RSA parse inside an async
    // handler on the endpoint clients call per API request.
    let mut validation = Validation::new(Algorithm::RS256);
    let issuer = state.issuer();
    validation.set_issuer(std::slice::from_ref(&issuer));
    validation.validate_aud = false;

    let data = state
        .keys
        .load()
        .verify::<AccessClaims>(token, &validation)
        .map_err(|_| AppError::unauthorized("invalid access_token"))?;
    if data.claims.token_use.as_deref() != Some("access") {
        return Err(AppError::unauthorized("not an access token"));
    }

    // The token's audience must still be an enabled client, and a password
    // written after the token was issued revokes it — the same semantics
    // introspection reports, so an RP that verifies locally sees what an RP
    // that introspects sees.
    let client_enabled: bool =
        sqlx::query_scalar("SELECT enabled FROM client_apps WHERE client_id = $1")
            .bind(&data.claims.aud)
            .fetch_optional(&state.pool)
            .await?
            .unwrap_or(false);
    if !client_enabled {
        return Err(AppError::unauthorized("invalid access_token"));
    }
    let password_changed_at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT password_changed_at FROM users WHERE sub = $1")
            .bind(&data.claims.sub)
            .fetch_optional(&state.pool)
            .await?;
    if let Some(changed_at) = password_changed_at {
        if data.claims.iat < changed_at.timestamp() {
            return Err(AppError::unauthorized("invalid access_token"));
        }
    }
    if let Some(sid) = data.claims.sid.as_deref() {
        // Same rule as introspection: a per-device revocation deletes the
        // `sessions` row, and the token minted under that session is dead
        // immediately even though its JWT signature still verifies.
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1::uuid AND user_id = (SELECT id FROM users WHERE sub = $2) AND expires_at > NOW())",
        )
        .bind(sid)
        .bind(&data.claims.sub)
        .fetch_one(&state.pool)
        .await?;
        if !live {
            return Err(AppError::unauthorized("invalid access_token"));
        }
    }

    let user = sqlx::query_as::<_, User>(&format!(
        r#"
        SELECT {USER_COLS}
        FROM users WHERE sub = $1 AND status = 'active'
        "#
    ))
    .bind(&data.claims.sub)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::unauthorized("user not found"))?;

    let scope = data.claims.scope.as_deref().unwrap_or("openid");
    let mut out = serde_json::Map::new();
    out.insert("sub".into(), json!(user.sub));
    if crate::oidc::scope_contains(scope, "email") {
        out.insert("email".into(), json!(user.email));
    }
    if crate::oidc::scope_contains(scope, "profile") {
        out.insert("name".into(), json!(user.display_name));
        // The username only — no email fallback (the email needs its own scope).
        if let Some(username) = &user.username {
            out.insert("preferred_username".into(), json!(username));
        }
    }
    if crate::oidc::scope_contains(scope, "groups") {
        out.insert(
            "groups".into(),
            json!(crate::models::effective_groups(
                &user.groups,
                &user.directory_groups
            )),
        );
    }
    if crate::oidc::scope_contains(scope, "phone") {
        if let Some(p) = &user.phone {
            out.insert("phone_number".into(), json!(p));
            out.insert("phone_number_verified".into(), json!(false));
        }
    }

    // Per-client extra claims ride along here too — the access token carries
    // them, and an RP that reads userinfo instead of decoding locally must see
    // the same claims. `$field` extras resolve against the user; literals pass
    // through. M2M tokens never reach this handler (no user row).
    let client: Option<(Option<serde_json::Value>,)> =
        sqlx::query_as("SELECT extra_claims FROM client_apps WHERE client_id = $1")
            .bind(&data.claims.aud)
            .fetch_optional(&state.pool)
            .await?;
    crate::models::merge_extra_claims(&mut out, client.and_then(|(c,)| c).as_ref(), Some(&user))?;

    Ok(Json(Value::Object(out)))
}
