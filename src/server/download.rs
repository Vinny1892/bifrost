//! File download and share-link handlers.
//!
//! # Endpoints
//!
//! * `GET /f/{file_id}` — streams the file as an attachment.
//! * `GET /share/{token}` — streams the file behind a 10-minute share token,
//!   without revealing the file ID.
//!
//! **Both require a signed-in user**: a link alone never grants access.
//! Without a session, browsers (`Accept: text/html`) are redirected to
//! `/login?next=<path>` and come back after signing in; other clients get
//! `401`. Both return `404 Not Found` when the resource has expired.

use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use uuid::Uuid;

use super::storage::{BackendKind, StorageError};
use super::upload::AppState;

type HandlerError = (StatusCode, String);

fn not_found() -> HandlerError {
    (StatusCode::NOT_FOUND, "file not found or expired".to_owned())
}

fn internal(e: impl std::fmt::Display) -> HandlerError {
    tracing::error!("download failed: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "download failed, please try again".to_owned())
}

/// Rejects requests without a valid session: browsers go to the login page
/// (and back to `path` afterwards), API clients get `401`.
/// Returns the rejection response, or `None` when the session is valid.
async fn reject_without_session(state: &AppState, headers: &HeaderMap, path: &str) -> Option<Response> {
    if super::auth::user_from_headers(&state.db, headers).await.is_ok() {
        return None;
    }
    let wants_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));
    Some(if wants_html {
        Redirect::to(&format!("/login?next={path}")).into_response()
    } else {
        (StatusCode::UNAUTHORIZED, "not authenticated").into_response()
    })
}

/// Handles `GET /f/{file_id}` (signed-in users only).
pub async fn download_handler(
    State(state): State<AppState>,
    Path(file_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    if let Some(rejection) = reject_without_session(&state, &headers, &format!("/f/{file_id}")).await {
        return rejection;
    }
    stream_file(&state, &file_id.to_string()).await.into_response()
}

/// Handles `GET /share/{token}` (signed-in users only): downloads the file
/// while the token is valid.
pub async fn share_link_handler(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    // Tokens are hex; anything else can't exist and must not reach the redirect URL.
    if token.is_empty() || token.len() > 64 || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return (StatusCode::NOT_FOUND, "link not found or expired").into_response();
    }
    if let Some(rejection) = reject_without_session(&state, &headers, &format!("/share/{token}")).await {
        return rejection;
    }
    share_download(&state, &token).await.into_response()
}

async fn share_download(state: &AppState, token: &str) -> Result<Response<Body>, HandlerError> {
    let now = chrono::Utc::now().to_rfc3339();

    let file_id = sqlx::query_scalar::<_, String>(
        "SELECT file_id FROM share_links WHERE token = ? AND expires_at > ?",
    )
    .bind(token)
    .bind(&now)
    .fetch_optional(&state.db)
    .await
    .map_err(internal)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "link not found or expired".to_owned()))?;

    stream_file(state, &file_id).await
}

/// Handles `GET /healthz`: 200 when the database answers.
pub async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(&state.db).await {
        Ok(_) => (StatusCode::OK, "ok"),
        Err(e) => {
            tracing::error!("health check failed: {e}");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
        }
    }
}

async fn stream_file(state: &AppState, file_id: &str) -> Result<Response<Body>, HandlerError> {
    let now = chrono::Utc::now().to_rfc3339();

    let (filename, storage_key, backend_str) = sqlx::query_as::<_, (String, String, String)>(
        "SELECT filename, storage_key, backend
         FROM files WHERE id = ? AND expires_at > ?",
    )
    .bind(file_id)
    .bind(&now)
    .fetch_optional(&state.db)
    .await
    .map_err(internal)?
    .ok_or_else(not_found)?;

    let backend = BackendKind::from_db(&backend_str)
        .and_then(|kind| state.storage.backend_for(kind))
        .ok_or_else(|| internal(format!("backend '{backend_str}' is not configured")))?;

    let (stream, size) = backend.get_stream(&storage_key).await.map_err(|e| match e {
        StorageError::NotFound(_) => not_found(),
        other => internal(other),
    })?;

    let mut headers = HeaderMap::new();
    // Always a download: never let the browser render uploaded content inline
    // on our origin (no stored XSS via HTML/SVG uploads).
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_DISPOSITION, content_disposition(&filename));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );

    Ok((headers, Body::from_stream(stream)).into_response())
}

/// `attachment; filename="ascii-fallback"; filename*=UTF-8''percent-encoded`
/// (RFC 6266 / 5987), safe for any stored name.
pub fn content_disposition(filename: &str) -> HeaderValue {
    let ascii: String = filename
        .chars()
        .map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' { c } else { '_' })
        .collect();
    let encoded: String = filename
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    HeaderValue::from_str(&format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}"))
        .unwrap_or_else(|_| HeaderValue::from_static("attachment"))
}

#[cfg(test)]
mod tests {
    use super::content_disposition;

    #[test]
    fn disposition_escapes_quotes_and_unicode() {
        let v = content_disposition("rel\"at ório.pdf");
        let s = v.to_str().unwrap();
        assert!(s.starts_with("attachment; filename=\"rel_at _rio.pdf\""), "{s}");
        assert!(s.contains("filename*=UTF-8''rel%22at%20%C3%B3rio.pdf"), "{s}");
    }
}
