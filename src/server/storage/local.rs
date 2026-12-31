//! Local filesystem storage backend.
//!
//! Files are written to `<base_path>/<key>`. The key is sanitised to prevent
//! path-traversal attacks before any filesystem operation is performed.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::StreamExt;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

use super::{ByteStream, StorageBackend, StorageError, UploadWriter};

/// Stores files on the local filesystem under a configurable base directory.
///
/// The base directory is created (including all parents) on construction.
///
/// # Example
///
/// ```rust,no_run
/// # #[tokio::main] async fn main() {
/// use bifrost::server::storage::LocalStorage;
/// let storage = LocalStorage::new("storage/uploads").await.unwrap();
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct LocalStorage {
    base_path: PathBuf,
}

impl LocalStorage {
    /// Creates a new [`LocalStorage`] rooted at `base_path`.
    ///
    /// The directory and all parents are created if they do not already exist.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if the directory cannot be created.
    pub async fn new(base_path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let base_path = base_path.as_ref().to_path_buf();
        tokio::fs::create_dir_all(&base_path).await?;
        Ok(Self { base_path })
    }

    /// Deletes the `*.part` temp files of uploads that never finished.
    ///
    /// Call it at startup only: no upload survives a restart (chunked
    /// sessions live in memory), so every `.part` then is an orphan.
    pub async fn remove_stale_parts(&self) -> Result<usize, StorageError> {
        let mut removed = 0;
        let mut entries = tokio::fs::read_dir(&self.base_path).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "part") && entry.file_type().await?.is_file() {
                tokio::fs::remove_file(&path).await?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Resolves `key` to an absolute path inside [`base_path`].
    ///
    /// Keys are flattened to a single file name made of `[A-Za-z0-9._-]`
    /// (anything else becomes `_`, and `..` becomes `__`), so a key can never
    /// name a path outside the base directory.
    fn resolve(&self, key: &str) -> PathBuf {
        let safe: String = key
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
            .collect::<String>()
            .replace("..", "__");
        let safe = if safe.is_empty() { "_".to_owned() } else { safe };
        self.base_path.join(safe)
    }
}

#[async_trait]
impl StorageBackend for LocalStorage {
    async fn put(&self, key: &str, data: Bytes) -> Result<(), StorageError> {
        let path = self.resolve(key);
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut file = tokio::fs::File::create(&path).await?;
        file.write_all(&data).await?;
        file.flush().await?;
        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Bytes, StorageError> {
        let path = self.resolve(key);
        tokio::fs::read(&path).await.map(Bytes::from).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StorageError::NotFound(key.to_owned())
            } else {
                StorageError::Io(e)
            }
        })
    }

    async fn put_stream(
        &self,
        key: &str,
        mut stream: ByteStream<'_>,
        max_bytes: Option<u64>,
    ) -> Result<u64, StorageError> {
        let path = self.resolve(key);
        // Write to a temp name and rename at the end, so a half-written file
        // is never visible under the real key.
        let tmp = path.with_extension("part");
        let mut file = tokio::fs::File::create(&tmp).await?;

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
                file.write_all(&chunk).await?;
            }
            file.flush().await?;
            file.sync_all().await?;
            Ok(written)
        }
        .await;

        drop(file);
        match result {
            Ok(n) => {
                tokio::fs::rename(&tmp, &path).await?;
                Ok(n)
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                Err(e)
            }
        }
    }

    async fn get_stream(&self, key: &str) -> Result<(ByteStream<'static>, u64), StorageError> {
        let path = self.resolve(key);
        let file = tokio::fs::File::open(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StorageError::NotFound(key.to_owned())
            } else {
                StorageError::Io(e)
            }
        })?;
        let size = file.metadata().await?.len();
        let stream = tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024);
        Ok((Box::pin(stream), size))
    }

    async fn delete(&self, key: &str) -> Result<(), StorageError> {
        let path = self.resolve(key);
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StorageError::Io(e)),
        }
    }

    async fn begin_upload(&self, key: &str) -> Result<Box<dyn UploadWriter>, StorageError> {
        let path = self.resolve(key);
        let tmp = path.with_extension("part");
        let file = tokio::fs::File::create(&tmp).await?;
        Ok(Box::new(LocalUploadWriter { path, tmp, file, len: 0 }))
    }
}

/// Chunked upload into `<key>.part`, renamed to `<key>` by `finish`.
struct LocalUploadWriter {
    path: PathBuf,
    tmp: PathBuf,
    file: tokio::fs::File,
    /// Bytes stored by the chunks that succeeded.
    len: u64,
}

#[async_trait]
impl UploadWriter for LocalUploadWriter {
    async fn write_chunk(&mut self, mut chunk: ByteStream<'_>) -> Result<u64, StorageError> {
        let result: Result<u64, StorageError> = async {
            let mut written = 0u64;
            while let Some(part) = chunk.next().await {
                let part = part?;
                self.file.write_all(&part).await?;
                written += part.len() as u64;
            }
            self.file.flush().await?;
            Ok(written)
        }
        .await;

        match result {
            Ok(n) => {
                self.len += n;
                Ok(n)
            }
            Err(e) => {
                // Back to the size before this chunk, so it can be sent again.
                self.file.set_len(self.len).await?;
                self.file.seek(std::io::SeekFrom::Start(self.len)).await?;
                Err(e)
            }
        }
    }

    async fn finish(self: Box<Self>) -> Result<u64, StorageError> {
        let Self { path, tmp, mut file, len } = *self;
        let result: Result<(), std::io::Error> = async {
            file.flush().await?;
            file.sync_all().await?;
            drop(file);
            tokio::fs::rename(&tmp, &path).await
        }
        .await;
        if let Err(e) = result {
            // Nobody can finish or abort this upload any more: clean up now.
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e.into());
        }
        Ok(len)
    }

    async fn abort(self: Box<Self>) -> Result<(), StorageError> {
        let Self { tmp, file, .. } = *self;
        drop(file);
        match tokio::fs::remove_file(&tmp).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StorageError::Io(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn put_and_get_roundtrip() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();

        let data = Bytes::from("hello, bifrost!");
        s.put("hello.txt", data.clone()).await.unwrap();

        let retrieved = s.get("hello.txt").await.unwrap();
        assert_eq!(data, retrieved);
    }

    #[tokio::test]
    async fn get_missing_returns_not_found() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();

        let err = s.get("nope.bin").await.unwrap_err();
        assert!(matches!(err, StorageError::NotFound(_)));
    }

    #[tokio::test]
    async fn delete_existing_file() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();

        s.put("bye.txt", Bytes::from("data")).await.unwrap();
        s.delete("bye.txt").await.unwrap();

        assert!(matches!(
            s.get("bye.txt").await.unwrap_err(),
            StorageError::NotFound(_)
        ));
    }

    #[tokio::test]
    async fn delete_nonexistent_is_ok() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();
        s.delete("ghost.txt").await.unwrap(); // must not error
    }

    #[tokio::test]
    async fn path_traversal_stays_inside_base() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();

        s.put("../../etc/shadow", Bytes::from("evil")).await.unwrap();
        let resolved = s.resolve("../../etc/shadow");
        assert!(
            resolved.starts_with(dir.path()),
            "resolved path escaped base dir: {resolved:?}"
        );
    }

    #[tokio::test]
    async fn keys_cannot_escape_base_dir() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();
        for key in ["../../etc/passwd", "/etc/passwd", "a/../../b", "..\\..\\win.ini", ""] {
            let resolved = s.resolve(key);
            assert_eq!(resolved.parent(), Some(dir.path()), "{key:?} -> {resolved:?}");
        }
    }

    #[tokio::test]
    async fn put_stream_roundtrip_and_limit() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();

        let chunks = vec![Ok(Bytes::from("hello ")), Ok(Bytes::from("world"))];
        let n = s
            .put_stream("k", Box::pin(futures_util::stream::iter(chunks)), Some(100))
            .await
            .unwrap();
        assert_eq!(n, 11);
        assert_eq!(s.get("k").await.unwrap(), Bytes::from("hello world"));

        let (stream, size) = s.get_stream("k").await.unwrap();
        assert_eq!(size, 11);
        let body: Vec<Bytes> = stream.map(|c| c.unwrap()).collect().await;
        assert_eq!(body.concat(), b"hello world");

        let big = vec![Ok(Bytes::from(vec![0u8; 60])), Ok(Bytes::from(vec![0u8; 60]))];
        let err = s
            .put_stream("big", Box::pin(futures_util::stream::iter(big)), Some(100))
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::TooLarge(100)));
        assert!(matches!(s.get("big").await.unwrap_err(), StorageError::NotFound(_)));
        assert!(!dir.path().join("big.part").exists());
    }

    fn chunk(parts: Vec<Result<Bytes, std::io::Error>>) -> ByteStream<'static> {
        Box::pin(futures_util::stream::iter(parts))
    }

    #[tokio::test]
    async fn upload_writer_finish_makes_object_visible() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();

        let mut w = s.begin_upload("obj").await.unwrap();
        assert_eq!(w.write_chunk(chunk(vec![Ok(Bytes::from("hello "))])).await.unwrap(), 6);
        assert!(matches!(s.get("obj").await.unwrap_err(), StorageError::NotFound(_)), "not visible yet");
        assert_eq!(
            w.write_chunk(chunk(vec![Ok(Bytes::from("wor")), Ok(Bytes::from("ld"))])).await.unwrap(),
            5
        );
        assert_eq!(w.finish().await.unwrap(), 11);

        assert_eq!(s.get("obj").await.unwrap(), Bytes::from("hello world"));
        assert!(!dir.path().join("obj.part").exists());
    }

    #[tokio::test]
    async fn upload_writer_abort_leaves_nothing() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();

        let mut w = s.begin_upload("obj").await.unwrap();
        w.write_chunk(chunk(vec![Ok(Bytes::from("data"))])).await.unwrap();
        w.abort().await.unwrap();

        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn upload_writer_failed_chunk_rolls_back_to_previous_size() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();

        let mut w = s.begin_upload("obj").await.unwrap();
        w.write_chunk(chunk(vec![Ok(Bytes::from("first-"))])).await.unwrap();

        let err = w
            .write_chunk(chunk(vec![Ok(Bytes::from("half of the sec")), Err(std::io::Error::other("reset"))]))
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::Io(_)), "{err:?}");
        assert_eq!(std::fs::metadata(dir.path().join("obj.part")).unwrap().len(), 6);

        // The same chunk again, whole this time.
        w.write_chunk(chunk(vec![Ok(Bytes::from("second"))])).await.unwrap();
        assert_eq!(w.finish().await.unwrap(), 12);
        assert_eq!(s.get("obj").await.unwrap(), Bytes::from("first-second"));
    }

    #[tokio::test]
    async fn upload_writer_failed_finish_removes_temp_file() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();
        let mut w = s.begin_upload("obj").await.unwrap();
        w.write_chunk(chunk(vec![Ok(Bytes::from("data"))])).await.unwrap();
        // A directory in the way makes the final rename fail.
        std::fs::create_dir(dir.path().join("obj")).unwrap();
        std::fs::write(dir.path().join("obj").join("x"), b"x").unwrap();

        assert!(w.finish().await.is_err());
        assert!(!dir.path().join("obj.part").exists(), "temp file removed");
    }

    #[tokio::test]
    async fn stale_part_files_are_removed() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();
        s.put("kept", Bytes::from("x")).await.unwrap();
        let mut w = s.begin_upload("orphan").await.unwrap();
        w.write_chunk(chunk(vec![Ok(Bytes::from("half"))])).await.unwrap();
        drop(w); // the server died mid-upload

        assert_eq!(s.remove_stale_parts().await.unwrap(), 1);
        let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, vec![std::ffi::OsString::from("kept")]);
    }

    #[tokio::test]
    async fn put_overwrites_existing() {
        let dir = tempdir().unwrap();
        let s = LocalStorage::new(dir.path()).await.unwrap();

        s.put("file.txt", Bytes::from("v1")).await.unwrap();
        s.put("file.txt", Bytes::from("v2")).await.unwrap();

        assert_eq!(s.get("file.txt").await.unwrap(), Bytes::from("v2"));
    }
}
