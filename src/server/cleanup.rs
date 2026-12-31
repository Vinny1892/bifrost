//! Background cleanup task.
//!
//! Runs at startup and then once per hour, removing:
//! * Expired files from the storage backend **and** the database.
//! * Expired share links.
//! * Expired P2P sessions, login sessions and authentication challenges.
//!
//! Chunked uploads idle for an hour are aborted by [`run_upload_reaper`],
//! every five minutes (and on every new chunked upload).
//!
//! Start this task once at server startup:
//!
//! ```rust,no_run
//! # #[tokio::main] async fn main() {
//! # use std::sync::Arc;
//! # use bifrost::server::{cleanup, config::StorageAppConfig, db, storage::{LocalStorage, StorageRouter}};
//! let pool = db::init_db("sqlite:bifrost.db", "a-database-key-of-at-least-32-chars").await.unwrap();
//! let local = Arc::new(LocalStorage::new("storage/uploads").await.unwrap());
//! let router = Arc::new(StorageRouter::new(StorageAppConfig::default(), Some(local), None));
//! tokio::spawn(cleanup::run(pool.clone(), router.clone()));
//! # }
//! ```

use std::sync::Arc;

use sqlx::SqlitePool;

use super::{
    auth::purge_expired_user_sessions,
    challenges,
    chunked::{UploadSessions, IDLE_TIMEOUT},
    sessions::purge_expired_sessions,
    storage::{BackendKind, StorageRouter},
};

/// Deletes files whose `expires_at` is in the past.
///
/// For each expired record the object is removed from its storage backend
/// first; the database row is deleted **only** when that succeeded, so a
/// backend outage never leaves untracked objects behind (the next run
/// retries). Expired share links are cleaned up in the same pass.
///
/// Returns the number of file records deleted.
pub async fn purge_expired_files(
    db: &SqlitePool,
    router: &StorageRouter,
) -> anyhow::Result<u64> {
    let now = chrono::Utc::now().to_rfc3339();

    let expired = sqlx::query_as::<_, (String, String, String)>(
        "SELECT id, storage_key, backend FROM files WHERE expires_at < ?",
    )
    .bind(&now)
    .fetch_all(db)
    .await?;

    let mut removed = 0u64;
    for (id, key, backend_str) in &expired {
        let Some(backend) = BackendKind::from_db(backend_str).and_then(|k| router.backend_for(k))
        else {
            tracing::warn!("cleanup: keeping {id}: backend '{backend_str}' not configured");
            continue;
        };

        if let Err(e) = backend.delete(key).await {
            tracing::warn!("cleanup: failed to delete {key} ({backend_str}), will retry: {e}");
            continue;
        }

        sqlx::query("DELETE FROM files WHERE id = ?")
            .bind(id)
            .execute(db)
            .await?;
        removed += 1;
    }

    sqlx::query("DELETE FROM share_links WHERE expires_at < ?")
        .bind(&now)
        .execute(db)
        .await?;

    Ok(removed)
}

/// Runs one cleanup pass right away, then every hour. Never returns — run it
/// inside `tokio::spawn`.
pub async fn run(db: SqlitePool, router: Arc<StorageRouter>) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
    loop {
        interval.tick().await;

        match purge_expired_files(&db, router.as_ref()).await {
            Ok(n) => tracing::info!("cleanup: removed {n} expired files"),
            Err(e) => tracing::error!("cleanup: file purge failed: {e}"),
        }

        match purge_expired_sessions(&db).await {
            Ok(n) => tracing::info!("cleanup: removed {n} expired P2P sessions"),
            Err(e) => tracing::error!("cleanup: session purge failed: {e}"),
        }

        match purge_expired_user_sessions(&db).await {
            Ok(n) => tracing::info!("cleanup: removed {n} expired login sessions"),
            Err(e) => tracing::error!("cleanup: login session purge failed: {e}"),
        }

        match challenges::purge_expired(&db).await {
            Ok(n) => tracing::info!("cleanup: removed {n} expired auth challenges"),
            Err(e) => tracing::error!("cleanup: auth challenge purge failed: {e}"),
        }
    }
}

/// Every five minutes, aborts chunked uploads idle for [`IDLE_TIMEOUT`]
/// (deleting their temp file or S3 multipart upload). Never returns.
pub async fn run_upload_reaper(uploads: UploadSessions) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
    loop {
        interval.tick().await;
        let n = uploads.abort_idle(IDLE_TIMEOUT).await;
        if n > 0 {
            tracing::info!("cleanup: aborted {n} idle chunked uploads");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{
        config::StorageAppConfig,
        db::test_pool,
        storage::LocalStorage,
        upload::insert_test_file,
    };
    use bytes::Bytes;
    use tempfile::tempdir;

    async fn local_router(path: &std::path::Path) -> StorageRouter {
        let local = Arc::new(LocalStorage::new(path).await.unwrap());
        StorageRouter::new(StorageAppConfig::default(), Some(local), None)
    }

    #[tokio::test]
    async fn purge_removes_expired_files_and_storage() {
        let dir = tempdir().unwrap();
        let router = local_router(dir.path()).await;
        let db = test_pool().await;

        let id = "aaaaaaaa-0000-0000-0000-000000000001";
        insert_test_file(&db, id, "old.txt", -1).await; // expires yesterday

        // Put the file directly into the local backend
        router
            .backend_for(BackendKind::Local)
            .unwrap()
            .put(id, Bytes::from("stale data"))
            .await
            .unwrap();

        let count = purge_expired_files(&db, &router).await.unwrap();
        assert_eq!(count, 1);

        // File should be gone from storage.
        let result = router.backend_for(BackendKind::Local).unwrap().get(id).await;
        assert!(result.is_err());

        // Row should be gone from DB.
        let row: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM files WHERE id = ?")
                .bind(id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(row.0, 0);
    }

    #[tokio::test]
    async fn purge_does_not_remove_valid_files() {
        let dir = tempdir().unwrap();
        let router = local_router(dir.path()).await;
        let db = test_pool().await;

        let id = "aaaaaaaa-0000-0000-0000-000000000002";
        insert_test_file(&db, id, "fresh.txt", 7).await; // expires in 7 days

        let count = purge_expired_files(&db, &router).await.unwrap();
        assert_eq!(count, 0);
    }
}
