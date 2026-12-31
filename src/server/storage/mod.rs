//! Pluggable storage backend abstraction.
//!
//! All file I/O goes through the [`StorageBackend`] trait. The application
//! ships [`LocalStorage`] and (when the `server` feature is enabled) an
//! S3-compatible [`S3Storage`].  The [`StorageRouter`] dispatches to one or
//! both backends based on user quota and configuration.

pub mod local;
pub mod router;
pub mod s3;

pub use local::LocalStorage;
pub use router::{BackendKind, StorageRouter};
pub use s3::S3Storage;

use std::pin::Pin;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::Stream;
use thiserror::Error;

/// A stream of file chunks, used for uploads and downloads so whole files are
/// never held in memory.
pub type ByteStream<'a> = Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send + 'a>>;

/// Errors that can occur during storage operations.
#[derive(Debug, Error)]
pub enum StorageError {
    /// The requested object does not exist in the backend.
    #[error("object not found: {0}")]
    NotFound(String),

    /// An I/O error occurred (e.g. permission denied, disk full).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The upload exceeded the allowed size; nothing was stored.
    #[error("file is larger than the allowed {0} bytes")]
    TooLarge(u64),

    /// A backend-specific error not covered by the variants above.
    #[error("storage error: {0}")]
    Other(String),
}

/// Trait for pluggable file storage backends.
///
/// All methods take `&self` so a shared `Arc<dyn StorageBackend>` can be used
/// across Tokio tasks without a mutex.
#[async_trait]
pub trait StorageBackend: Send + Sync {
    /// Store `data` under `key`, overwriting any existing object.
    #[allow(dead_code)]
    async fn put(&self, key: &str, data: Bytes) -> Result<(), StorageError>;

    /// Retrieve the object stored under `key`.
    #[allow(dead_code)]
    ///
    /// Returns [`StorageError::NotFound`] when the key does not exist.
    async fn get(&self, key: &str) -> Result<Bytes, StorageError>;

    /// Store the chunks of `stream` under `key` and return the byte count.
    ///
    /// Fails with [`StorageError::TooLarge`] (storing nothing) once more than
    /// `max_bytes` arrive. A failed or aborted upload leaves no object behind.
    async fn put_stream(
        &self,
        key: &str,
        stream: ByteStream<'_>,
        max_bytes: Option<u64>,
    ) -> Result<u64, StorageError>;

    /// Open the object stored under `key` as a stream, with its size.
    async fn get_stream(&self, key: &str) -> Result<(ByteStream<'static>, u64), StorageError>;

    /// Delete the object stored under `key`.
    ///
    /// This is a no-op (returns `Ok`) if the key does not exist.
    async fn delete(&self, key: &str) -> Result<(), StorageError>;

    /// Starts an object under `key` that is written one chunk at a time
    /// (chunked uploads). Nothing is visible under `key` until
    /// [`UploadWriter::finish`] succeeds.
    async fn begin_upload(&self, key: &str) -> Result<Box<dyn UploadWriter>, StorageError>;
}

/// An object being written chunk by chunk, from [`StorageBackend::begin_upload`].
///
/// Exactly one of [`finish`](UploadWriter::finish) or
/// [`abort`](UploadWriter::abort) must end it; dropping it without either
/// can leave a temporary file or an open multipart upload behind.
#[async_trait]
pub trait UploadWriter: Send {
    /// Appends every byte of `chunk` and returns how many there were.
    ///
    /// All or nothing: when the stream fails midway (a broken connection),
    /// the object is left exactly as before the call, so the same chunk can
    /// be sent again.
    async fn write_chunk(&mut self, chunk: ByteStream<'_>) -> Result<u64, StorageError>;

    /// Makes the object visible under its key and returns its total size.
    async fn finish(self: Box<Self>) -> Result<u64, StorageError>;

    /// Throws away everything written so far.
    async fn abort(self: Box<Self>) -> Result<(), StorageError>;
}
