//! File upload handler.
//!
//! # HTTP endpoint
//!
//! `POST /api/upload` (signed-in users only) accepts a `multipart/form-data`
//! body with a `file` field. The file is streamed straight to the storage
//! backend chosen by the [`StorageRouter`] — it is never held in memory —
//! metadata is persisted to SQLite, and a JSON [`UploadResponse`] is returned.
//!
//! Files expire **7 days** after upload and are removed by the cleanup task.

use std::sync::Arc;

use axum::{
    extract::{Multipart, State},
    http::{header, HeaderMap, StatusCode},
    Json,
};
use bytes::Bytes;
use chrono::Utc;
use futures_util::TryStreamExt;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::{
    models::UploadResponse,
    server::{
        auth,
        chunked::UploadSessions,
        storage::{BackendKind, ByteStream, StorageBackend, StorageError, StorageRouter},
    },
};

/// Shared application state injected into Axum handlers.
#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub storage: Arc<StorageRouter>,
    /// Largest accepted file in bytes; `None` = no cap.
    pub max_upload_bytes: Option<u64>,
    /// Chunked uploads in progress (`/api/upload/chunked`).
    pub uploads: UploadSessions,
}

pub(crate) type HandlerError = (StatusCode, String);

pub(crate) fn internal(e: impl std::fmt::Display) -> HandlerError {
    tracing::error!("upload failed: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "upload failed, please try again".to_owned())
}

// ── Axum handler ─────────────────────────────────────────────────────────────

/// Handles `POST /api/upload`.
///
/// # Errors
///
/// * `401` — no valid session.
/// * `411` — no `Content-Length` (needed to check size and quota up front).
/// * `413` — larger than `max_upload_size` or the user's remaining quota.
/// * `400` — malformed multipart body or missing `file` field.
/// * `500` — storage or database failure (details are only logged).
pub async fn upload_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<UploadResponse>, HandlerError> {
    let user = auth::user_from_headers(&state.db, &headers)
        .await
        .map_err(|_| (StatusCode::UNAUTHORIZED, "not authenticated".to_owned()))?;

    let declared: u64 = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| (StatusCode::LENGTH_REQUIRED, "Content-Length required".to_owned()))?;

    if let Some(max) = state.max_upload_bytes {
        // The body also carries multipart boundaries; allow a little slack.
        if declared > max.saturating_add(64 * 1024) {
            return Err(too_large(max));
        }
    }

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.body_text()))?
    {
        if field.name() != Some("file") {
            continue;
        }

        let filename = sanitize_filename(field.file_name().unwrap_or("file"));
        let content_type = field
            .content_type()
            .filter(|ct| ct.parse::<mime_guard::Mime>().is_ok())
            .unwrap_or("application/octet-stream")
            .to_owned();

        let stream: ByteStream<'_> =
            Box::pin(field.map_err(|e| std::io::Error::other(e.body_text())));

        return persist_upload(&state, filename, content_type, stream, declared, Some(&user.id))
            .await
            .map(Json);
    }

    Err((StatusCode::BAD_REQUEST, "missing `file` field".to_owned()))
}

pub(crate) fn too_large(max: u64) -> HandlerError {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        format!("file is larger than the {} MB limit", max / (1024 * 1024)),
    )
}

/// Minimal MIME syntax check (`type/subtype`), so junk never reaches headers.
pub(crate) mod mime_guard {
    pub struct Mime;
    impl std::str::FromStr for Mime {
        type Err = ();
        fn from_str(s: &str) -> Result<Self, ()> {
            let ok = s.len() <= 127
                && s.split_once('/').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty())
                && s.bytes().all(|c| c.is_ascii_graphic() || c == b' ');
            if ok { Ok(Mime) } else { Err(()) }
        }
    }
}

/// Keeps only the last path component and drops control characters, so the
/// stored name is safe to show and to put in a `Content-Disposition` header.
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let clean: String = base.chars().filter(|c| !c.is_control()).take(255).collect();
    let clean = clean.trim();
    if clean.is_empty() || clean == "." || clean == ".." {
        "file".to_owned()
    } else {
        clean.to_owned()
    }
}

// ── Shared helper ────────────────────────────────────────────────────────────

/// Streams `stream` to the routed backend and inserts the file record.
///
/// `estimated_size` (usually the request's `Content-Length`) is used for the
/// quota decision before any byte is written; the real size is enforced while
/// streaming. If the database insert fails the stored object is deleted.
pub(crate) async fn persist_upload(
    state: &AppState,
    filename: String,
    mime_type: String,
    stream: ByteStream<'_>,
    estimated_size: u64,
    user_id: Option<&str>,
) -> Result<UploadResponse, HandlerError> {
    let file_id = Uuid::new_v4();
    let key = file_id.to_string();

    // Open chunked uploads of this user reserve their declared size.
    let reserved = user_id.map_or(0, |u| state.uploads.reserved_by(u));
    let (backend_kind, backend) =
        route_upload(state, user_id, estimated_size.saturating_add(reserved)).await?;

    let size = backend
        .put_stream(&key, stream, state.max_upload_bytes)
        .await
        .map_err(|e| match e {
            StorageError::TooLarge(max) => too_large(max),
            other => internal(other),
        })?;

    record_upload(
        state,
        NewFile { file_id, filename, mime_type, size, backend_kind, user_id },
        backend.as_ref(),
    )
    .await
}

/// Maps a routing/quota failure: `413` for quota, `500` otherwise.
pub(crate) fn quota_error(e: StorageError) -> HandlerError {
    match e {
        StorageError::Other(msg) if msg.contains("quota") => (StatusCode::PAYLOAD_TOO_LARGE, msg),
        other => internal(other),
    }
}

/// Picks the backend for a new upload of `size` bytes by `user_id`.
///
/// `413` when the user's quota has no room for it, `500` on other failures.
pub(crate) async fn route_upload(
    state: &AppState,
    user_id: Option<&str>,
    size: u64,
) -> Result<(BackendKind, Arc<dyn StorageBackend>), HandlerError> {
    state
        .storage
        .route_upload(&state.db, user_id, size)
        .await
        .map_err(quota_error)
}

/// A stored object that still needs its `files` row.
pub(crate) struct NewFile<'a> {
    pub file_id: Uuid,
    pub filename: String,
    pub mime_type: String,
    pub size: u64,
    pub backend_kind: BackendKind,
    pub user_id: Option<&'a str>,
}

/// Inserts the `files` row (7-day expiry) for an object already stored
/// under `file_id` in `backend`. If the insert fails the object is deleted.
pub(crate) async fn record_upload(
    state: &AppState,
    file: NewFile<'_>,
    backend: &dyn StorageBackend,
) -> Result<UploadResponse, HandlerError> {
    let NewFile { file_id, filename, mime_type, size, backend_kind, user_id } = file;
    let key = file_id.to_string();
    let now = Utc::now();
    let insert = sqlx::query(
        "INSERT INTO files (id, filename, size, mime_type, backend, storage_key, created_at, expires_at, user_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&key)
    .bind(&filename)
    .bind(size as i64)
    .bind(&mime_type)
    .bind(backend_kind.as_str())
    .bind(&key)
    .bind(now.to_rfc3339())
    .bind((now + chrono::Duration::days(7)).to_rfc3339())
    .bind(user_id)
    .execute(&state.db)
    .await;

    if let Err(e) = insert {
        if let Err(del) = backend.delete(&key).await {
            tracing::warn!("orphaned object {key} after failed insert: {del}");
        }
        return Err(internal(e));
    }

    tracing::info!(file_id = %file_id, size, backend = backend_kind.as_str(), "file uploaded");

    Ok(UploadResponse {
        file_id,
        download_url: format!("/d/{file_id}"),
    })
}

/// Convenience for tests: stores `data` as an upload by `user_id`.
#[allow(dead_code)]
pub async fn persist_bytes(
    state: &AppState,
    filename: &str,
    data: Bytes,
    user_id: Option<&str>,
) -> Result<UploadResponse, HandlerError> {
    let len = data.len() as u64;
    let stream: ByteStream<'static> = Box::pin(futures_util::stream::once(async move { Ok(data) }));
    persist_upload(
        state,
        filename.to_owned(),
        "application/octet-stream".to_owned(),
        stream,
        len,
        user_id,
    )
    .await
}

// ── Internal helper exposed for tests ────────────────────────────────────────

/// Inserts a file record directly into `pool`.
///
/// Used by unit tests and integration tests that need a pre-existing file in
/// the database without going through the full upload handler.
#[allow(dead_code)]
pub async fn insert_test_file(
    pool: &SqlitePool,
    id: &str,
    filename: &str,
    expires_days: i64,
) {
    let now = Utc::now().to_rfc3339();
    let exp = (Utc::now() + chrono::Duration::days(expires_days)).to_rfc3339();
    sqlx::query(
        "INSERT INTO files (id, filename, size, mime_type, backend, storage_key, created_at, expires_at)
         VALUES (?, ?, 0, 'application/octet-stream', 'local', ?, ?, ?)",
    )
    .bind(id)
    .bind(filename)
    .bind(id)
    .bind(&now)
    .bind(&exp)
    .execute(pool)
    .await
    .unwrap();
}

#[cfg(test)]
mod tests {
    use super::sanitize_filename;

    #[test]
    fn filenames_are_sanitized() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("C:\\Users\\a\\report.pdf"), "report.pdf");
        assert_eq!(sanitize_filename("bad\r\nname.txt"), "badname.txt");
        assert_eq!(sanitize_filename(".."), "file");
        assert_eq!(sanitize_filename(""), "file");
    }
}
