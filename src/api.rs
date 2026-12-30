//! Dioxus server functions.
//!
//! This module is compiled on **both** the WASM client and the server target.
//! On the client, the `#[server]` macro replaces the function body with an
//! HTTP request. On the server, the function body runs directly.
//!
//! # Authentication
//!
//! Login sets an HttpOnly `bifrost_session` cookie; the browser sends it with
//! every server-function call, upload and WebSocket. Functions that need a
//! user call [`guard::current_user`] / [`guard::require_admin`]; the token is
//! never readable from page scripts.
//!
//! Internal errors are logged and replaced by a generic message so database
//! or storage details never reach the client.

use dioxus::prelude::*;

use crate::models::{
    ApiTokenInfo, AppConfigEntry, CreateSessionResponse, CreatedApiToken, FileInfo,
    IntegrationStatus, LoginResponse, MyFile, ShareLinkResponse, UserInfo, UserSummary,
};

/// Message returned when the request carries no valid session.
pub const NOT_AUTHENTICATED: &str = "not authenticated";

/// Message returned when a signed-in non-admin calls an admin function.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub const ADMIN_ONLY: &str = "admin only";

#[cfg(feature = "server")]
mod guard {
    use dioxus::fullstack::{FullstackContext, HeaderMap, HeaderValue};
    use dioxus::prelude::ServerFnError;

    use crate::models::{Role, UserInfo};
    use crate::server::{auth, db::global_pool};

    /// Logs `e` and returns a generic error for the client.
    pub fn internal(e: impl std::fmt::Display) -> ServerFnError {
        tracing::error!("server function failed: {e}");
        ServerFnError::new("internal error, please try again")
    }

    pub async fn headers() -> Result<HeaderMap, ServerFnError> {
        FullstackContext::extract::<HeaderMap, _>().await
    }

    /// `429 Too Many Requests` with a message for the user.
    pub fn too_many(message: &str) -> ServerFnError {
        ServerFnError::ServerError {
            message: message.to_owned(),
            code: 429,
            details: None,
        }
    }

    /// `401 Unauthorized`: no valid session (or wrong credentials on login).
    pub fn unauthorized(message: &str) -> ServerFnError {
        ServerFnError::ServerError {
            message: message.to_owned(),
            code: 401,
            details: None,
        }
    }

    /// `403 Forbidden`: signed in, but the role may not do this.
    pub fn forbidden(message: &str) -> ServerFnError {
        ServerFnError::ServerError {
            message: message.to_owned(),
            code: 403,
            details: None,
        }
    }

    /// The signed-in user and their session token, or `401`.
    pub async fn current_user() -> Result<(UserInfo, String), ServerFnError> {
        let headers = headers().await?;
        let token = auth::token_from_headers(&headers)
            .ok_or_else(|| unauthorized(super::NOT_AUTHENTICATED))?;
        let user = auth::validate_session(global_pool(), &token)
            .await
            .map_err(|_| unauthorized(super::NOT_AUTHENTICATED))?;
        Ok((user, token))
    }

    /// The signed-in admin: `401` without a session, `403` for other roles.
    pub async fn require_admin() -> Result<UserInfo, ServerFnError> {
        let (user, _) = current_user().await?;
        if user.role != Role::Admin {
            return Err(forbidden(super::ADMIN_ONLY));
        }
        Ok(user)
    }

    pub fn set_cookie(value: String) {
        if let (Some(ctx), Ok(v)) = (FullstackContext::current(), HeaderValue::from_str(&value)) {
            ctx.add_response_header(dioxus::fullstack::http::header::SET_COOKIE, v);
        }
    }

    pub fn cookie_secure() -> bool {
        crate::server::config::global().server.cookie_secure()
    }
}

// ── Authentication ────────────────────────────────────────────────────────────

/// Validates `email` + `password`, starts a session and sets the session cookie.
///
/// The returned [`LoginResponse::token`] is always empty: the token lives only
/// in the HttpOnly cookie.
#[server]
pub async fn login_user(email: String, password: String) -> Result<LoginResponse, ServerFnError> {
    let headers = guard::headers().await?;
    if !crate::server::auth::login_allowed(&headers) {
        return Err(guard::too_many("too many login attempts, try again in a minute"));
    }

    let client_ip = crate::server::auth::client_ip(&headers);
    let resp = crate::server::auth::login_from(
        crate::server::db::global_pool(),
        &email,
        &password,
        client_ip.as_deref(),
    )
    .await
    .map_err(|e| match e.to_string().as_str() {
        "invalid credentials" => guard::unauthorized("invalid email or password"),
        "too many attempts" => guard::too_many("too many failed attempts, try again in 15 minutes"),
        _ => guard::internal(e),
    })?;

    guard::set_cookie(crate::server::auth::session_cookie(
        &resp.token,
        guard::cookie_secure(),
    ));

    Ok(LoginResponse {
        token: String::new(),
        ..resp
    })
}

/// Ends the current session and clears the cookie. Succeeds even when not
/// signed in.
#[server]
pub async fn logout_user() -> Result<(), ServerFnError> {
    let headers = guard::headers().await?;
    if let Some(token) = crate::server::auth::token_from_headers(&headers) {
        crate::server::auth::logout(crate::server::db::global_pool(), &token)
            .await
            .map_err(guard::internal)?;
    }
    guard::set_cookie(crate::server::auth::clear_session_cookie(guard::cookie_secure()));
    Ok(())
}

/// Returns the signed-in user, or `Err("not authenticated")`.
#[server]
pub async fn get_session_user() -> Result<UserInfo, ServerFnError> {
    guard::current_user().await.map(|(user, _)| user)
}

/// Changes the signed-in user's password. Other sessions of the user are
/// signed out; this one stays valid.
#[server]
pub async fn change_password(current: String, new: String) -> Result<(), ServerFnError> {
    let (user, token) = guard::current_user().await?;
    crate::server::auth::change_password(
        crate::server::db::global_pool(),
        &user.id,
        &current,
        &new,
        &token,
    )
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))
}

// ── User management (admin) ───────────────────────────────────────────────────

#[server]
pub async fn list_users() -> Result<Vec<UserSummary>, ServerFnError> {
    guard::require_admin().await?;
    crate::server::auth::list_users(crate::server::db::global_pool())
        .await
        .map_err(guard::internal)
}

#[server]
pub async fn create_user(email: String, password: String, admin: bool) -> Result<UserInfo, ServerFnError> {
    guard::require_admin().await?;
    use crate::models::Role;
    let role = if admin { Role::Admin } else { Role::User };
    crate::server::auth::create_user(crate::server::db::global_pool(), &email, &password, role)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn delete_user(user_id: String) -> Result<(), ServerFnError> {
    let admin = guard::require_admin().await?;
    crate::server::auth::delete_user(crate::server::db::global_pool(), &admin.id, &user_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn reset_user_password(user_id: String, new: String) -> Result<(), ServerFnError> {
    guard::require_admin().await?;
    crate::server::auth::reset_password(crate::server::db::global_pool(), &user_id, &new)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

/// Sets a per-user quota: `""` = global default, `"unlimited"`, or a size
/// such as `"5GB"`.
#[server]
pub async fn set_user_quota(user_id: String, quota: String) -> Result<(), ServerFnError> {
    use crate::server::config::{parse_quota_str, QuotaBytes};

    guard::require_admin().await?;
    let bytes = if quota.trim().is_empty() {
        None
    } else {
        match parse_quota_str(&quota).map_err(ServerFnError::new)? {
            QuotaBytes::Unlimited => Some(0),
            QuotaBytes::Bytes(b) => Some(i64::try_from(b).map_err(|_| ServerFnError::new("quota too large"))?),
        }
    };
    crate::server::auth::set_user_quota(crate::server::db::global_pool(), &user_id, bytes)
        .await
        .map_err(guard::internal)
}

// ── File info ─────────────────────────────────────────────────────────────────

/// Returns lightweight metadata for a file by ID: the uploader or an admin
/// only (anyone else gets the same "not found" as for a missing file).
#[server]
pub async fn get_file_info(file_id: String) -> Result<FileInfo, ServerFnError> {
    use chrono::Utc;

    let (user, _) = guard::current_user().await?;

    let pool = crate::server::db::global_pool();
    let now = Utc::now().to_rfc3339();

    let row = sqlx::query_as::<_, (String, i64, String, String, Option<String>)>(
        "SELECT filename, size, mime_type, expires_at, user_id
         FROM files WHERE id = ? AND expires_at > ?",
    )
    .bind(&file_id)
    .bind(&now)
    .fetch_optional(pool)
    .await
    .map_err(guard::internal)?
    .filter(|row| crate::server::download::may_access(&user, row.4.as_deref()))
    .ok_or_else(|| ServerFnError::new("file not found or expired"))?;

    let expires_at = row
        .3
        .parse::<chrono::DateTime<Utc>>()
        .unwrap_or_else(|_| Utc::now());

    Ok(FileInfo {
        filename: row.0,
        size: row.1,
        mime_type: row.2,
        expires_at,
    })
}

// ── Share links ───────────────────────────────────────────────────────────────

/// Generates a 10-minute public link that downloads `file_id` directly,
/// without revealing the file ID. Only the uploader or an admin may do this.
#[server]
pub async fn generate_share_link(file_id: String) -> Result<ShareLinkResponse, ServerFnError> {
    use chrono::Utc;

    let (user, _) = guard::current_user().await?;
    let pool = crate::server::db::global_pool();
    let now = Utc::now();

    let owner: Option<Option<String>> = sqlx::query_scalar(
        "SELECT user_id FROM files WHERE id = ? AND expires_at > ?",
    )
    .bind(&file_id)
    .bind(now.to_rfc3339())
    .fetch_optional(pool)
    .await
    .map_err(guard::internal)?;

    match owner {
        None => return Err(ServerFnError::new("file not found or expired")),
        Some(owner) if user.role != crate::models::Role::Admin && owner.as_deref() != Some(user.id.as_str()) => {
            return Err(ServerFnError::new("file not found or expired"));
        }
        Some(_) => {}
    }

    let token = uuid::Uuid::new_v4().simple().to_string();
    let expires_at = now + chrono::Duration::minutes(10);

    sqlx::query(
        "INSERT INTO share_links (token, file_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&token)
    .bind(&file_id)
    .bind(now.to_rfc3339())
    .bind(expires_at.to_rfc3339())
    .execute(pool)
    .await
    .map_err(guard::internal)?;

    Ok(ShareLinkResponse {
        share_url: format!("/share/{token}"),
        token,
        expires_at,
    })
}

// ── App config (admin) ────────────────────────────────────────────────────────

/// Returns the general `server_config` rows (integrations excluded).
#[server]
pub async fn get_app_config() -> Result<Vec<AppConfigEntry>, ServerFnError> {
    use crate::server::config::keys;

    guard::require_admin().await?;
    let pool = crate::server::db::global_pool();
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT key, value FROM server_config ORDER BY key",
    )
    .fetch_all(pool)
    .await
    .map_err(guard::internal)?;

    // Integration settings (with secrets) are only exposed, masked, by
    // `get_integrations`.
    Ok(rows
        .into_iter()
        .filter(|(key, _)| !keys::INTEGRATION.contains(&key.as_str()))
        .map(|(key, value)| AppConfigEntry { key, value })
        .collect())
}

/// Updates one runtime-editable config key (default quota or local ratio).
#[server]
pub async fn set_app_config(key: String, value: String) -> Result<(), ServerFnError> {
    use crate::server::config::{self, keys};

    guard::require_admin().await?;
    if !keys::EDITABLE.contains(&key.as_str()) {
        return Err(ServerFnError::new(format!("config key is read-only: {key}")));
    }

    let value = value.trim().to_owned();
    match key.as_str() {
        keys::STORAGE_DEFAULT_QUOTA => {
            config::parse_quota_str(&value).map_err(ServerFnError::new)?;
        }
        keys::STORAGE_DEFAULT_LOCAL_RATIO => {
            value
                .parse::<u8>()
                .ok()
                .filter(|r| *r <= 100)
                .ok_or_else(|| ServerFnError::new("ratio must be a number between 0 and 100"))?;
        }
        _ => {}
    }

    config::db_set(crate::server::db::global_pool(), &key, &value)
        .await
        .map_err(guard::internal)
}

// ── Integrations (admin) ─────────────────────────────────────────────────────

/// Cloudflare R2 and TURN status. Never returns secrets.
#[server]
pub async fn get_integrations() -> Result<IntegrationStatus, ServerFnError> {
    guard::require_admin().await?;
    let i = crate::server::integrations::global().map_err(guard::internal)?;
    i.status(crate::server::db::global_pool()).await.map_err(guard::internal)
}

/// Tests and saves R2 credentials; applied immediately. An empty
/// `secret_access_key` keeps the stored one.
#[server]
pub async fn save_r2(
    account_or_endpoint: String,
    bucket: String,
    access_key_id: String,
    secret_access_key: String,
) -> Result<(), ServerFnError> {
    guard::require_admin().await?;
    let i = crate::server::integrations::global().map_err(guard::internal)?;
    i.save_r2(
        crate::server::db::global_pool(),
        &account_or_endpoint,
        &bucket,
        &access_key_id,
        &secret_access_key,
    )
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn clear_r2() -> Result<(), ServerFnError> {
    guard::require_admin().await?;
    let i = crate::server::integrations::global().map_err(guard::internal)?;
    i.clear_r2(crate::server::db::global_pool())
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

/// Tests and saves Cloudflare TURN credentials; applied immediately. An
/// empty `api_token` keeps the stored one.
#[server]
pub async fn save_turn(key_id: String, api_token: String) -> Result<(), ServerFnError> {
    guard::require_admin().await?;
    let i = crate::server::integrations::global().map_err(guard::internal)?;
    i.save_turn(crate::server::db::global_pool(), &key_id, &api_token)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn clear_turn() -> Result<(), ServerFnError> {
    guard::require_admin().await?;
    let i = crate::server::integrations::global().map_err(guard::internal)?;
    i.clear_turn(crate::server::db::global_pool())
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

// ── P2P sessions ──────────────────────────────────────────────────────────────

/// Creates a new P2P signaling session (signed-in users only).
#[server]
pub async fn create_p2p_session() -> Result<CreateSessionResponse, ServerFnError> {
    guard::current_user().await?;
    let base_url = &crate::server::config::global().server.base_url;
    crate::server::sessions::create_session(crate::server::db::global_pool(), base_url)
        .await
        .map_err(guard::internal)
}

// ── My files ──────────────────────────────────────────────────────────────────

/// The signed-in user's own files that have not expired, newest first (at
/// most 50): what they sent from another device shows up here.
#[server]
pub async fn list_my_files() -> Result<Vec<MyFile>, ServerFnError> {
    use sqlx::Row;
    let (user, _) = guard::current_user().await?;
    let rows = sqlx::query(
        "SELECT id, filename, size, created_at, expires_at FROM files
         WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC LIMIT 50",
    )
    .bind(&user.id)
    .bind(chrono::Utc::now().to_rfc3339())
    .fetch_all(crate::server::db::global_pool())
    .await
    .map_err(guard::internal)?;
    Ok(rows
        .into_iter()
        .map(|r| MyFile {
            id: r.get("id"),
            filename: r.get("filename"),
            size: r.get("size"),
            created_at: r.get("created_at"),
            expires_at: r.get("expires_at"),
        })
        .collect())
}

// ── Personal upload tokens ────────────────────────────────────────────────────

/// Creates an upload token (iPhone Shortcut). The token is returned only here.
#[server]
pub async fn create_api_token(name: String) -> Result<CreatedApiToken, ServerFnError> {
    let (user, _) = guard::current_user().await?;
    if user.role == crate::models::Role::Guest {
        return Err(guard::forbidden("guests cannot upload"));
    }
    crate::server::tokens::create(crate::server::db::global_pool(), &user.id, &name)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn list_api_tokens() -> Result<Vec<ApiTokenInfo>, ServerFnError> {
    let (user, _) = guard::current_user().await?;
    crate::server::tokens::list(crate::server::db::global_pool(), &user.id)
        .await
        .map_err(guard::internal)
}

#[server]
pub async fn revoke_api_token(id: String) -> Result<(), ServerFnError> {
    let (user, _) = guard::current_user().await?;
    crate::server::tokens::revoke(crate::server::db::global_pool(), &user.id, &id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}
