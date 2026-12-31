//! S3-compatible storage backend backed by the `object_store` crate.
//!
//! Any S3-compatible service (AWS S3, MinIO, Cloudflare R2, …) is supported
//! by setting the optional `endpoint` field in [`S3StorageConfig`].
//!
//! Cloudflare R2: `endpoint = "https://<account_id>.r2.cloudflarestorage.com"`,
//! `region = "auto"`. Uploads use multipart with equal 8 MiB parts, which is
//! what R2 requires (every part but the last must have the same size).

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt};
use object_store::{aws::AmazonS3Builder, path::Path as OsPath, ObjectStore, WriteMultipart};

use crate::server::config::S3StorageConfig;

use super::{ByteStream, StorageBackend, StorageError, UploadWriter};

/// Size of every multipart part but the last (R2 wants them all equal).
const PART_SIZE: usize = 8 * 1024 * 1024;
/// Parts uploaded concurrently per object.
const MAX_IN_FLIGHT: usize = 4;

/// Storage backend that reads and writes objects to an S3-compatible bucket.
pub struct S3Storage {
    store: Arc<dyn ObjectStore>,
}

impl S3Storage {
    /// Construct an [`S3Storage`] from the given configuration.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Other`] when the client cannot be initialised
    /// (e.g. invalid credentials or unknown region).
    pub fn new(cfg: &S3StorageConfig) -> Result<Self, StorageError> {
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(&cfg.bucket)
            .with_region(&cfg.region)
            .with_access_key_id(&cfg.access_key_id)
            .with_secret_access_key(&cfg.secret_access_key);

        if let Some(endpoint) = &cfg.endpoint {
            // Path-style requests (https://endpoint/bucket/key) work on R2,
            // MinIO and AWS alike.
            builder = builder
                .with_endpoint(endpoint)
                .with_virtual_hosted_style_request(false);
        }

        let store = builder
            .build()
            .map_err(|e| StorageError::Other(e.to_string()))?;

        Ok(Self {
            store: Arc::new(store),
        })
    }
}

impl S3Storage {
    /// Proves the credentials work: writes, reads back and deletes a tiny
    /// object. Used before saving credentials from the admin UI.
    pub async fn check(&self) -> Result<(), StorageError> {
        let key = format!(".bifrost-connection-test-{}", uuid::Uuid::new_v4().simple());
        self.put(&key, Bytes::from_static(b"ok")).await?;
        let back = self.get(&key).await;
        let _ = self.delete(&key).await;
        match back {
            Ok(b) if &b[..] == b"ok" => Ok(()),
            Ok(_) => Err(StorageError::Other("read back different bytes".to_owned())),
            Err(e) => Err(e),
        }
    }
}

#[async_trait]
impl StorageBackend for S3Storage {
    async fn put(&self, key: &str, data: Bytes) -> Result<(), StorageError> {
        let path = OsPath::from(key);
        self.store
            .put(&path, data.into())
            .await
            .map(|_| ())
            .map_err(|e| StorageError::Other(e.to_string()))
    }

    async fn get(&self, key: &str) -> Result<Bytes, StorageError> {
        let path = OsPath::from(key);
        match self.store.get(&path).await {
            Ok(result) => result
                .bytes()
                .await
                .map_err(|e| StorageError::Other(e.to_string())),
            Err(object_store::Error::NotFound { .. }) => {
                Err(StorageError::NotFound(key.to_owned()))
            }
            Err(e) => Err(StorageError::Other(e.to_string())),
        }
    }

    async fn put_stream(
        &self,
        key: &str,
        mut stream: ByteStream<'_>,
        max_bytes: Option<u64>,
    ) -> Result<u64, StorageError> {
        let path = OsPath::from(key);
        let upload = self
            .store
            .put_multipart(&path)
            .await
            .map_err(|e| StorageError::Other(e.to_string()))?;
        let mut writer = WriteMultipart::new_with_chunk_size(upload, PART_SIZE);

        let result: Result<u64, StorageError> = async {
            let mut written: u64 = 0;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                written += chunk.len() as u64;
                if let Some(max) = max_bytes {
                    if written > max {
                        return Err(StorageError::TooLarge(max));
                    }
                }
                writer
                    .wait_for_capacity(MAX_IN_FLIGHT)
                    .await
                    .map_err(|e| StorageError::Other(e.to_string()))?;
                writer.put(chunk);
            }
            Ok(written)
        }
        .await;

        match result {
            Ok(n) => {
                writer
                    .finish()
                    .await
                    .map_err(|e| StorageError::Other(e.to_string()))?;
                Ok(n)
            }
            Err(e) => {
                if let Err(abort_err) = writer.abort().await {
                    tracing::warn!("failed to abort multipart upload of {key}: {abort_err}");
                }
                Err(e)
            }
        }
    }

    async fn get_stream(&self, key: &str) -> Result<(ByteStream<'static>, u64), StorageError> {
        let path = OsPath::from(key);
        match self.store.get(&path).await {
            Ok(result) => {
                let size = result.meta.size as u64;
                let stream = result
                    .into_stream()
                    .map_err(|e| std::io::Error::other(e.to_string()));
                Ok((Box::pin(stream), size))
            }
            Err(object_store::Error::NotFound { .. }) => Err(StorageError::NotFound(key.to_owned())),
            Err(e) => Err(StorageError::Other(e.to_string())),
        }
    }

    async fn delete(&self, key: &str) -> Result<(), StorageError> {
        let path = OsPath::from(key);
        match self.store.delete(&path).await {
            Ok(()) => Ok(()),
            Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(StorageError::Other(e.to_string())),
        }
    }

    async fn begin_upload(&self, key: &str) -> Result<Box<dyn UploadWriter>, StorageError> {
        let path = OsPath::from(key);
        let upload = self
            .store
            .put_multipart(&path)
            .await
            .map_err(|e| StorageError::Other(e.to_string()))?;
        Ok(Box::new(S3UploadWriter {
            writer: WriteMultipart::new_with_chunk_size(upload, PART_SIZE),
            len: 0,
        }))
    }
}

/// Chunked upload as one S3 multipart upload. `WriteMultipart` re-cuts the
/// chunks into equal 8 MiB parts, so chunk sizes do not need to match parts.
struct S3UploadWriter {
    writer: WriteMultipart,
    len: u64,
}

#[async_trait]
impl UploadWriter for S3UploadWriter {
    async fn write_chunk(&mut self, mut chunk: ByteStream<'_>) -> Result<u64, StorageError> {
        // Bytes handed to the multipart writer cannot be taken back, so the
        // chunk is read whole first: a broken connection then changes
        // nothing, and the chunk can be sent again. Chunks are capped by the
        // caller (32 MiB), which bounds this buffer.
        let mut parts = Vec::new();
        while let Some(part) = chunk.next().await {
            parts.push(part?);
        }
        let mut written = 0u64;
        for part in parts {
            self.writer
                .wait_for_capacity(MAX_IN_FLIGHT)
                .await
                .map_err(|e| StorageError::Other(e.to_string()))?;
            written += part.len() as u64;
            self.writer.put(part);
        }
        self.len += written;
        Ok(written)
    }

    async fn finish(self: Box<Self>) -> Result<u64, StorageError> {
        let Self { mut writer, len } = *self;
        // `finish` only aborts the multipart when the final "complete" call
        // fails; a part that failed in the background would leave an orphan.
        // Wait for every part here, and abort ourselves if one failed. (The
        // last, partial part is still sent inside `finish`.)
        if let Err(e) = writer.wait_for_capacity(0).await {
            if let Err(abort_err) = writer.abort().await {
                tracing::warn!("failed to abort multipart upload: {abort_err}");
            }
            return Err(StorageError::Other(e.to_string()));
        }
        writer
            .finish()
            .await
            .map_err(|e| StorageError::Other(e.to_string()))?;
        Ok(len)
    }

    async fn abort(self: Box<Self>) -> Result<(), StorageError> {
        self.writer
            .abort()
            .await
            .map_err(|e| StorageError::Other(e.to_string()))
    }
}
