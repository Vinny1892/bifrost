//! ICE server configuration for WebRTC peers: `GET /api/ice-config?session=<id>`.
//!
//! Returns `{"iceServers": [...]}` to a signed-in user (`401` otherwise) for a
//! live P2P session (`404` otherwise).
//!
//! Sources, in order:
//! 1. Cloudflare Realtime TURN (`turn.cloudflare_key_id` + `turn.cloudflare_api_token`):
//!    short-lived credentials generated per request.
//! 2. A static server from `turn.urls` / `username` / `credential` (e.g. coturn).
//! 3. Public STUN only.

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use uuid::Uuid;

use super::config::TurnConfig;

/// How long generated TURN credentials stay valid.
const CREDENTIAL_TTL_SECS: u64 = 4 * 60 * 60;

#[derive(Clone)]
pub struct IceState {
    pub db: SqlitePool,
    /// Current TURN settings; replaced at runtime from Settings → Integrations.
    pub turn: std::sync::Arc<std::sync::RwLock<TurnConfig>>,
    pub http: reqwest::Client,
}

#[derive(serde::Deserialize)]
pub struct IceQuery {
    session: Uuid,
}

fn public_stun() -> Value {
    json!({ "urls": ["stun:stun.cloudflare.com:3478", "stun:stun.l.google.com:19302"] })
}

pub async fn ice_config_handler(
    State(state): State<IceState>,
    headers: HeaderMap,
    Query(q): Query<IceQuery>,
) -> Response {
    if super::auth::user_from_headers(&state.db, &headers).await.is_err() {
        return (StatusCode::UNAUTHORIZED, "not authenticated").into_response();
    }
    match super::sessions::get_active_session(&state.db, q.session).await {
        Ok(Some(_)) => {}
        Ok(None) => return (StatusCode::NOT_FOUND, "session not found or expired").into_response(),
        Err(e) => {
            tracing::error!("ice-config session lookup failed: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    let mut servers = vec![public_stun()];
    servers.extend(turn_servers(&state).await);

    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "iceServers": servers })),
    )
        .into_response()
}

async fn turn_servers(state: &IceState) -> Vec<Value> {
    let turn = state.turn.read().unwrap_or_else(|e| e.into_inner()).clone();

    if let (Some(key_id), Some(token)) = (&turn.cloudflare_key_id, &turn.cloudflare_api_token) {
        match cloudflare_credentials(&state.http, key_id, token).await {
            Ok(list) => return list,
            Err(e) => tracing::error!("Cloudflare TURN credentials failed, falling back: {e}"),
        }
    }

    if turn.urls.is_empty() {
        return Vec::new();
    }
    let mut server = json!({ "urls": turn.urls });
    if let (Some(user), Some(cred)) = (&turn.username, &turn.credential) {
        server["username"] = json!(user);
        server["credential"] = json!(cred);
    }
    vec![server]
}

/// Calls `POST https://rtc.live.cloudflare.com/v1/turn/keys/{key_id}/credentials/generate-ice-servers`.
pub async fn cloudflare_credentials(
    http: &reqwest::Client,
    key_id: &str,
    token: &str,
) -> anyhow::Result<Vec<Value>> {
    let url = format!(
        "https://rtc.live.cloudflare.com/v1/turn/keys/{key_id}/credentials/generate-ice-servers"
    );
    let resp: Value = http
        .post(url)
        .bearer_auth(token)
        .json(&json!({ "ttl": CREDENTIAL_TTL_SECS }))
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    // Cloudflare returns either `{"iceServers": {...}}` or `{"iceServers": [...]}`.
    match resp.get("iceServers") {
        Some(Value::Array(list)) => Ok(list.clone()),
        Some(obj @ Value::Object(_)) => Ok(vec![obj.clone()]),
        _ => anyhow::bail!("unexpected response shape"),
    }
}
