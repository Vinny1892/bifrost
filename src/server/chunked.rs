//! Chunked uploads, for files too big for one request.
//!
//! Cloudflare's free plan refuses any request over 100 MB with `413` before
//! it reaches Bifrost, so the browser sends files over 32 MiB in pieces:
//!
//! | Endpoint | What it does |
//! |---|---|
//! | `POST /api/upload/chunked` | JSON `{filename, size, content_type?}` → `{upload_id, chunk_size}`. Checks size and quota with the declared `size`. |
//! | `PUT /api/upload/chunked/{upload_id}/{index}` | One chunk (`application/octet-stream`, ≤ `chunk_size`), in order from 0 → `{received}`. |
//! | `POST /api/upload/chunked/{upload_id}/complete` | Exactly `size` bytes arrived → finishes the object, records the file → `{file_id, download_url}`. |
//! | `DELETE /api/upload/chunked/{upload_id}` | Aborts. |
//!
//! Sessions live in memory ([`UploadSessions`], in the `AppState`): Bifrost
//! runs a single replica, and a restart simply fails the uploads in flight.
//! A session belongs to its creator; anyone else gets `404`. Each user may
//! have [`MAX_SESSIONS_PER_USER`] open at once, and a session idle for
//! [`IDLE_TIMEOUT`] is aborted (on every new session, and every few minutes
//! by [`crate::server::cleanup::run_upload_reaper`]).
//!
//! Errors match the single-request upload: `401` not signed in, `413` too
//! large / over quota, `400` bad request, plus `404` unknown or foreign
//! session, `409` chunk out of order and `429` too many open sessions.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    Json,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    models::UploadResponse,
    server::{
        auth,
        storage::{BackendKind, ByteStream, StorageBackend, UploadWriter},
        upload::{
            internal, mime_guard, quota_error, record_upload, route_upload, sanitize_filename, too_large, AppState,
            HandlerError, NewFile,
        },
    },
};

/// Largest chunk, in bytes: well under Cloudflare's 100 MB request cap, and
/// a multiple of the 8 MiB S3 part size.
pub const CHUNK_SIZE: usize = 32 * 1024 * 1024;

/// Open chunked uploads allowed per user.
pub const MAX_SESSIONS_PER_USER: usize = 3;

/// A session without chunks for this long is aborted.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(3600);

/// Chunks written at the same time, server-wide. The S3 writer holds a whole
/// chunk in memory, so this bounds that memory (6 × 32 MiB); extra chunks wait.
const MAX_CHUNKS_IN_FLIGHT: usize = 6;

/// A chunk whose body sends nothing for this long is dropped (`408`).
pub const CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest time one chunk may take to arrive.
pub const CHUNK_TOTAL_TIMEOUT: Duration = Duration::from_secs(600);

// ── Session registry ─────────────────────────────────────────────────────────

/// One chunked upload in progress.
struct Session {
    file_id: Uuid,
    filename: String,
    mime_type: String,
    /// Declared total size.
    size: u64,
    received: u64,
    next_index: u64,
    /// Length of chunk `next_index - 1`, to acknowledge a resend of it.
    last_chunk_len: Option<u64>,
    backend_kind: BackendKind,
    backend: Arc<dyn StorageBackend>,
    /// `None` once finished or aborted.
    writer: Option<Box<dyn UploadWriter>>,
    last_activity: Instant,
}

impl Session {
    /// Aborts the storage upload (temp file or S3 multipart), if still open.
    async fn abort_writer(&mut self) {
        if let Some(writer) = self.writer.take() {
            if let Err(e) = writer.abort().await {
                tracing::warn!(file_id = %self.file_id, "chunked upload: abort failed: {e}");
            }
        }
    }
}

type Entry = Arc<tokio::sync::Mutex<Session>>;

/// What the registry knows about a session without locking it.
struct Slot {
    owner: String,
    size: u64,
    session: Entry,
}

/// The chunked uploads in progress. Cheap to clone (shared state).
#[derive(Clone)]
pub struct UploadSessions {
    inner: Arc<Inner>,
}

struct Inner {
    chunk_size: usize,
    idle_timeout: Duration,
    total_timeout: Duration,
    slots: std::sync::Mutex<HashMap<Uuid, Slot>>,
    /// Bounds the chunks the S3 writer buffers in memory at once.
    writing: tokio::sync::Semaphore,
    /// Users with a chunk PUT in progress (one at a time per user).
    busy: std::sync::Mutex<HashSet<String>>,
}

/// Marks a user's chunk PUT in progress; cleared on drop.
struct BusyGuard {
    uploads: UploadSessions,
    owner: String,
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.uploads.inner.busy.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.owner);
    }
}

impl Default for UploadSessions {
    fn default() -> Self {
        Self::with_chunk_size(CHUNK_SIZE)
    }
}

impl UploadSessions {
    /// A registry handing out `chunk_size` (tests use tiny chunks).
    pub fn with_chunk_size(chunk_size: usize) -> Self {
        Self::with_timeouts(chunk_size, CHUNK_IDLE_TIMEOUT, CHUNK_TOTAL_TIMEOUT)
    }

    /// Like [`with_chunk_size`](Self::with_chunk_size), with custom body
    /// timeouts per chunk (tests use short ones).
    pub fn with_timeouts(chunk_size: usize, idle_timeout: Duration, total_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(Inner {
                chunk_size,
                idle_timeout,
                total_timeout,
                slots: std::sync::Mutex::new(HashMap::new()),
                writing: tokio::sync::Semaphore::new(MAX_CHUNKS_IN_FLIGHT),
                busy: std::sync::Mutex::new(HashSet::new()),
            }),
        }
    }

    /// Claims `owner`'s single chunk-PUT slot; `None` if one is in progress.
    fn try_busy(&self, owner: &str) -> Option<BusyGuard> {
        let mut busy = self.inner.busy.lock().unwrap_or_else(|e| e.into_inner());
        busy.insert(owner.to_owned()).then(|| BusyGuard {
            uploads: self.clone(),
            owner: owner.to_owned(),
        })
    }

    pub fn chunk_size(&self) -> usize {
        self.inner.chunk_size
    }

    fn slots(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Slot>> {
        self.inner.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Number of open sessions.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.slots().len()
    }

    /// Open sessions of `owner` and the bytes they declared.
    fn open_by(&self, owner: &str) -> (usize, u64) {
        self.slots()
            .values()
            .filter(|s| s.owner == owner)
            .fold((0, 0), |(n, bytes), s| (n + 1, bytes + s.size))
    }

    /// Bytes declared by `owner`'s open sessions, which count against the
    /// quota of any new upload.
    pub(crate) fn reserved_by(&self, owner: &str) -> u64 {
        self.open_by(owner).1
    }

    /// Registers `session`, unless `owner` already has the maximum open
    /// (checked again here, so two concurrent starts cannot both slip in).
    fn insert(&self, owner: &str, session: Session) -> Result<Uuid, Box<Session>> {
        let mut slots = self.slots();
        if slots.values().filter(|s| s.owner == owner).count() >= MAX_SESSIONS_PER_USER {
            return Err(Box::new(session));
        }
        let id = Uuid::new_v4();
        let size = session.size;
        slots.insert(
            id,
            Slot {
                owner: owner.to_owned(),
                size,
                session: Arc::new(tokio::sync::Mutex::new(session)),
            },
        );
        Ok(id)
    }

    /// The session `id` if it belongs to `owner`.
    fn get(&self, id: Uuid, owner: &str) -> Option<Entry> {
        self.slots()
            .get(&id)
            .filter(|s| s.owner == owner)
            .map(|s| s.session.clone())
    }

    fn remove(&self, id: Uuid) {
        self.slots().remove(&id);
    }

    /// Aborts every session idle for at least `max_idle` and returns how many.
    /// Sessions busy with a chunk right now are left alone.
    pub async fn abort_idle(&self, max_idle: Duration) -> usize {
        let stale: Vec<Entry> = {
            let mut slots = self.slots();
            let ids: Vec<Uuid> = slots
                .iter()
                .filter(|(_, s)| {
                    s.session
                        .try_lock()
                        .is_ok_and(|g| g.last_activity.elapsed() >= max_idle)
                })
                .map(|(id, _)| *id)
                .collect();
            ids.iter().filter_map(|id| slots.remove(id)).map(|s| s.session).collect()
        };
        for entry in &stale {
            entry.lock().await.abort_writer().await;
        }
        stale.len()
    }
}

// ── Handlers ─────────────────────────────────────────────────────────────────

/// Body of `POST /api/upload/chunked`.
#[derive(Debug, Deserialize)]
pub struct InitRequest {
    pub filename: String,
    pub size: u64,
    #[serde(default)]
    pub content_type: Option<String>,
}

/// Answer to `POST /api/upload/chunked`.
#[derive(Debug, Serialize)]
pub struct InitResponse {
    pub upload_id: Uuid,
    pub chunk_size: u64,
}

/// Answer to a stored chunk.
#[derive(Debug, Serialize)]
pub struct ChunkResponse {
    /// Bytes stored so far.
    pub received: u64,
}

async fn signed_in(state: &AppState, headers: &HeaderMap) -> Result<String, HandlerError> {
    auth::user_from_headers(&state.db, headers)
        .await
        .map(|u| u.id)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "not authenticated".to_owned()))
}

fn not_found() -> HandlerError {
    (StatusCode::NOT_FOUND, "upload not found".to_owned())
}

/// Resolves `raw_id` to the caller's session; unknown, malformed and foreign
/// IDs all answer `404`.
fn lookup(state: &AppState, raw_id: &str, owner: &str) -> Result<(Uuid, Entry), HandlerError> {
    let id = Uuid::parse_str(raw_id).map_err(|_| not_found())?;
    let entry = state.uploads.get(id, owner).ok_or_else(not_found)?;
    Ok((id, entry))
}

/// Handles `POST /api/upload/chunked`: starts a session.
///
/// # Errors
///
/// `401`, `400` (body is not `{filename, size}`), `413` (over
/// `max_upload_size`, or over the remaining quota counting the user's other
/// open sessions), `429` (too many open sessions), `500`.
pub async fn init_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<InitResponse>, HandlerError> {
    let owner = signed_in(&state, &headers).await?;
    let req: InitRequest = serde_json::from_slice(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid request: {e}")))?;

    // Stale sessions must not hold the per-user limit or the quota.
    let reaped = state.uploads.abort_idle(IDLE_TIMEOUT).await;
    if reaped > 0 {
        tracing::info!("chunked upload: aborted {reaped} idle sessions");
    }

    if let Some(max) = state.max_upload_bytes {
        if req.size > max {
            return Err(too_large(max));
        }
    }

    let too_many = || {
        (
            StatusCode::TOO_MANY_REQUESTS,
            format!("at most {MAX_SESSIONS_PER_USER} uploads at a time"),
        )
    };
    let (open, reserved) = state.uploads.open_by(&owner);
    if open >= MAX_SESSIONS_PER_USER {
        return Err(too_many());
    }

    // Open sessions reserve their declared size against the quota.
    let (backend_kind, backend) =
        route_upload(&state, Some(&owner), req.size.saturating_add(reserved)).await?;

    let file_id = Uuid::new_v4();
    let writer = backend.begin_upload(&file_id.to_string()).await.map_err(internal)?;

    let mime_type = req
        .content_type
        .filter(|ct| ct.parse::<mime_guard::Mime>().is_ok())
        .unwrap_or_else(|| "application/octet-stream".to_owned());

    let session = Session {
        file_id,
        filename: sanitize_filename(&req.filename),
        mime_type,
        size: req.size,
        received: 0,
        next_index: 0,
        last_chunk_len: None,
        backend_kind,
        backend,
        writer: Some(writer),
        last_activity: Instant::now(),
    };

    match state.uploads.insert(&owner, session) {
        Ok(upload_id) => Ok(Json(InitResponse {
            upload_id,
            chunk_size: state.uploads.chunk_size() as u64,
        })),
        Err(mut session) => {
            session.abort_writer().await;
            Err(too_many())
        }
    }
}

/// Handles `PUT /api/upload/chunked/{upload_id}/{index}`: stores one chunk.
///
/// Sending again the chunk that just failed is fine (a failed chunk leaves
/// nothing behind), and so is resending the last stored one with the same
/// length (its answer was lost): it is acknowledged without storing it twice.
///
/// # Errors
///
/// `401`; `404` unknown/foreign session; `409` out of order; `413` chunk
/// over `chunk_size`, or total over the declared size or `max_upload_size`
/// (the session is aborted); `400` the body broke off (send it again);
/// `500` storage failure (the session is aborted).
pub async fn chunk_handler(
    State(state): State<AppState>,
    Path((raw_id, index)): Path<(String, u64)>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<ChunkResponse>, HandlerError> {
    let mut body = Some(body);
    let result = store_chunk(&state, &raw_id, index, &headers, &mut body).await;
    if let Some(unread) = body {
        // Answering while a large body is still unread makes the server drop
        // the connection, and the browser then sees a network error instead
        // of the answer. Read (and throw away) up to one chunk first.
        drain(unread, state.uploads.chunk_size() as u64).await;
    }
    result
}

/// Reads and discards up to `max` bytes of `body`.
async fn drain(body: Body, max: u64) {
    let mut stream = body.into_data_stream();
    let mut seen = 0u64;
    while let Some(Ok(part)) = stream.next().await {
        seen += part.len() as u64;
        if seen > max {
            break;
        }
    }
}

/// [`chunk_handler`] proper; takes `body` out of its slot only when it reads it.
async fn store_chunk(
    state: &AppState,
    raw_id: &str,
    index: u64,
    headers: &HeaderMap,
    body: &mut Option<Body>,
) -> Result<Json<ChunkResponse>, HandlerError> {
    let owner = signed_in(state, headers).await?;
    let (id, entry) = lookup(state, raw_id, &owner)?;
    // One chunk at a time per user, so no user can hold more than one of the
    // server-wide write slots (the browser sends chunks one after another).
    let _busy = state.uploads.try_busy(&owner).ok_or_else(|| {
        (StatusCode::TOO_MANY_REQUESTS, "another chunk of yours is still being sent".to_owned())
    })?;
    let mut session = entry.lock().await;
    if session.writer.is_none() {
        return Err(not_found());
    }

    let declared_len: Option<u64> = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());

    if index + 1 == session.next_index && declared_len.is_some() && declared_len == session.last_chunk_len {
        // Its bytes are read and dropped by `chunk_handler`.
        session.last_activity = Instant::now();
        return Ok(Json(ChunkResponse { received: session.received }));
    }
    if index != session.next_index {
        return Err((
            StatusCode::CONFLICT,
            format!("expected chunk {}, got {index}", session.next_index),
        ));
    }

    // The most this chunk may carry, and why.
    let chunk_size = state.uploads.chunk_size() as u64;
    let to_declared = session.size - session.received;
    let to_max = state.max_upload_bytes.map(|max| max.saturating_sub(session.received));
    let limit = chunk_size.min(to_declared).min(to_max.unwrap_or(u64::MAX));
    let over_limit = |session: &Session| -> HandlerError {
        if to_max == Some(limit) && limit < to_declared {
            too_large(state.max_upload_bytes.unwrap_or_default())
        } else if limit == chunk_size && limit < to_declared {
            (StatusCode::PAYLOAD_TOO_LARGE, format!("chunk is larger than {chunk_size} bytes"))
        } else {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("upload is larger than the declared {} bytes", session.size),
            )
        }
    };

    if declared_len.is_some_and(|len| len > limit) {
        let err = over_limit(&session);
        discard(state, id, &mut session).await;
        return Err(err);
    }

    let Some(body) = body.take() else {
        return Err(internal("chunk body already read"));
    };
    // Borrowed, not moved, so the rest can still be read after an overflow.
    let mut data = body.into_data_stream();
    // Taken before the body timers start, so waiting for a slot does not
    // count against the chunk's 10 minutes. Only the S3 writer buffers the
    // chunk in memory; local streams to disk.
    let permit = match session.backend_kind {
        BackendKind::S3 => Some(state.uploads.inner.writing.acquire().await.map_err(internal)?),
        BackendKind::Local => None,
    };
    let flags = ChunkFlags::default();
    let stream: ByteStream<'_> = {
        let flags = flags.clone();
        let idle = state.uploads.inner.idle_timeout;
        let deadline = tokio::time::Instant::now() + state.uploads.inner.total_timeout;
        Box::pin(futures_util::stream::unfold(
            (&mut data, 0u64, flags),
            move |(data, mut seen, flags)| async move {
                let wait = idle.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                let item = match tokio::time::timeout(wait, data.next()).await {
                    Err(_) => {
                        flags.timed_out.store(true, Ordering::Relaxed);
                        Err(std::io::Error::other("chunk body stalled"))
                    }
                    Ok(None) => return None,
                    Ok(Some(Ok(bytes))) => {
                        seen += bytes.len() as u64;
                        if seen > limit {
                            flags.over.store(true, Ordering::Relaxed);
                            Err(std::io::Error::other("chunk over its limit"))
                        } else {
                            Ok(bytes)
                        }
                    }
                    Ok(Some(Err(e))) => {
                        flags.broken.store(true, Ordering::Relaxed);
                        Err(std::io::Error::other(e))
                    }
                };
                Some((item, (data, seen, flags)))
            },
        ))
    };

    let Some(writer) = session.writer.as_mut() else {
        return Err(not_found());
    };
    let written = writer.write_chunk(stream).await;
    drop(permit);
    match written {
        Ok(n) => {
            session.received += n;
            session.next_index += 1;
            session.last_chunk_len = Some(n);
            session.last_activity = Instant::now();
            Ok(Json(ChunkResponse { received: session.received }))
        }
        Err(_) if flags.over.load(Ordering::Relaxed) => {
            let err = over_limit(&session);
            discard(state, id, &mut session).await;
            drop(session);
            // Read the rest (up to one more chunk) so the client gets this
            // answer rather than a dropped connection.
            let mut left = chunk_size;
            while let Some(Ok(part)) = data.next().await {
                match left.checked_sub(part.len() as u64) {
                    Some(rest) => left = rest,
                    None => break,
                }
            }
            Err(err)
        }
        Err(_) if flags.timed_out.load(Ordering::Relaxed) => {
            // Nothing of this chunk was kept; the client may send it again.
            session.last_activity = Instant::now();
            tracing::info!(file_id = %session.file_id, index, "chunked upload: chunk body stalled");
            Err((StatusCode::REQUEST_TIMEOUT, "chunk took too long, send it again".to_owned()))
        }
        Err(e) if flags.broken.load(Ordering::Relaxed) => {
            // Nothing of this chunk was kept; the client sends it again.
            session.last_activity = Instant::now();
            tracing::info!(file_id = %session.file_id, index, "chunked upload: chunk broke off: {e}");
            Err((StatusCode::BAD_REQUEST, "chunk upload interrupted, send it again".to_owned()))
        }
        Err(e) => {
            discard(state, id, &mut session).await;
            Err(internal(e))
        }
    }
}

/// Why reading a chunk body stopped early.
#[derive(Clone, Default)]
struct ChunkFlags {
    over: Arc<AtomicBool>,
    broken: Arc<AtomicBool>,
    timed_out: Arc<AtomicBool>,
}

/// Removes session `id` and aborts its storage upload.
async fn discard(state: &AppState, id: Uuid, session: &mut Session) {
    state.uploads.remove(id);
    session.abort_writer().await;
}

/// Handles `POST /api/upload/chunked/{upload_id}/complete`.
///
/// # Errors
///
/// `401`; `404` unknown/foreign session; `400` not all declared bytes
/// arrived (the session stays open); `500` storage or database failure.
pub async fn complete_handler(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<UploadResponse>, HandlerError> {
    let owner = signed_in(&state, &headers).await?;
    let (id, entry) = lookup(&state, &raw_id, &owner)?;
    let mut session = entry.lock().await;
    if session.received != session.size {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("upload incomplete: {} of {} bytes", session.received, session.size),
        ));
    }
    if session.writer.is_none() {
        return Err(not_found());
    }
    // Files stored since the start (or a lowered quota) may have used the
    // room: check again, counting the user's other open sessions.
    let others = state.uploads.reserved_by(&owner).saturating_sub(session.size);
    if let Err(e) = state
        .storage
        .check_quota(&state.db, &owner, session.size.saturating_add(others))
        .await
    {
        discard(&state, id, &mut session).await;
        return Err(quota_error(e));
    }
    let writer = session.writer.take().ok_or_else(not_found)?;

    // The session keeps reserving its size until the file row exists, so a
    // concurrent upload cannot take that room meanwhile.
    let size = match writer.finish().await {
        Ok(size) => size,
        Err(e) => {
            state.uploads.remove(id);
            return Err(internal(e));
        }
    };
    let recorded = record_upload(
        &state,
        NewFile {
            file_id: session.file_id,
            filename: session.filename.clone(),
            mime_type: session.mime_type.clone(),
            size,
            backend_kind: session.backend_kind,
            user_id: Some(&owner),
        },
        session.backend.as_ref(),
    )
    .await;
    state.uploads.remove(id);
    recorded.map(Json)
}

/// Handles `DELETE /api/upload/chunked/{upload_id}`: aborts the upload.
///
/// # Errors
///
/// `401`; `404` unknown/foreign session.
pub async fn abort_handler(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, HandlerError> {
    let owner = signed_in(&state, &headers).await?;
    let (id, entry) = lookup(&state, &raw_id, &owner)?;
    let mut session = entry.lock().await;
    discard(&state, id, &mut session).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::storage::LocalStorage;
    use tempfile::tempdir;

    async fn session(backend: Arc<LocalStorage>) -> Session {
        let file_id = Uuid::new_v4();
        let writer = backend.begin_upload(&file_id.to_string()).await.unwrap();
        Session {
            file_id,
            filename: "a.bin".to_owned(),
            mime_type: "application/octet-stream".to_owned(),
            size: 10,
            received: 0,
            next_index: 0,
            last_chunk_len: None,
            backend_kind: BackendKind::Local,
            backend,
            writer: Some(writer),
            last_activity: Instant::now(),
        }
    }

    #[tokio::test]
    async fn idle_sessions_are_aborted_and_fresh_ones_kept() {
        let dir = tempdir().unwrap();
        let backend = Arc::new(LocalStorage::new(dir.path()).await.unwrap());
        let uploads = UploadSessions::default();
        uploads.insert("u1", session(backend.clone()).await).ok().unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "temp file exists");

        assert_eq!(uploads.abort_idle(IDLE_TIMEOUT).await, 0);
        assert_eq!(uploads.len(), 1);

        assert_eq!(uploads.abort_idle(Duration::ZERO).await, 1);
        assert_eq!(uploads.len(), 0);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "temp file removed");
    }

    #[tokio::test]
    async fn busy_sessions_are_not_reaped() {
        let dir = tempdir().unwrap();
        let backend = Arc::new(LocalStorage::new(dir.path()).await.unwrap());
        let uploads = UploadSessions::default();
        let id = uploads.insert("u1", session(backend).await).ok().unwrap();

        let entry = uploads.get(id, "u1").unwrap();
        let _busy = entry.lock().await;
        assert_eq!(uploads.abort_idle(Duration::ZERO).await, 0);
        assert!(uploads.get(id, "u2").is_none(), "foreign owner sees nothing");
    }

    #[tokio::test]
    async fn per_user_session_limit_is_enforced_on_insert() {
        let dir = tempdir().unwrap();
        let backend = Arc::new(LocalStorage::new(dir.path()).await.unwrap());
        let uploads = UploadSessions::default();
        for _ in 0..MAX_SESSIONS_PER_USER {
            uploads.insert("u1", session(backend.clone()).await).ok().unwrap();
        }
        assert!(uploads.insert("u1", session(backend.clone()).await).is_err());
        assert!(uploads.insert("u2", session(backend).await).is_ok());
        assert_eq!(uploads.open_by("u1"), (MAX_SESSIONS_PER_USER, 10 * MAX_SESSIONS_PER_USER as u64));
    }
}
