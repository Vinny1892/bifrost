//! Database encryption (SQLCipher): the file on disk is unreadable without
//! the key, legacy plaintext databases are encrypted in place, and backups
//! stay encrypted.
//!
//!   cargo test --features server --test db

use bifrost::server::db::{backup_to, init_db, validate_key};
use sqlx::{sqlite::SqliteConnectOptions, ConnectOptions, Connection};
use tempfile::tempdir;

const KEY: &str = "0123456789abcdef0123456789abcdef-test-key";

fn url(path: &std::path::Path) -> String {
    format!("sqlite:{}", path.display())
}

async fn count_users(pool: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(pool).await.unwrap()
}

#[tokio::test]
async fn new_database_is_encrypted_on_disk() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bifrost.db");
    let pool = init_db(&url(&path), KEY).await.unwrap();
    sqlx::query("INSERT INTO users (id, email, password_hash, role, created_at, updated_at) VALUES ('u1', 'needle-e-mail', 'h', 'USER', 'x', 'x')")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3"), "file has a plaintext SQLite header");
    assert!(
        !bytes.windows(b"needle-e-mail".len()).any(|w| w == b"needle-e-mail"),
        "plaintext data found in the database file"
    );
}

#[tokio::test]
async fn wrong_key_is_rejected_and_right_key_reopens() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bifrost.db");
    init_db(&url(&path), KEY).await.unwrap().close().await;

    let err = init_db(&url(&path), "a-completely-different-key-of-32+chars").await.unwrap_err();
    assert!(err.to_string().contains("BIFROST_DB_KEY"), "{err}");

    let pool = init_db(&url(&path), KEY).await.unwrap();
    assert_eq!(count_users(&pool).await, 0);
}

#[tokio::test]
async fn short_key_is_refused() {
    assert!(validate_key("short").is_err());
    assert!(validate_key(KEY).is_ok());
}

#[tokio::test]
async fn legacy_plaintext_database_is_encrypted_in_place() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("legacy.db");

    // An old, unencrypted database with data in it.
    let mut plain = SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(true)
        .connect()
        .await
        .unwrap();
    sqlx::query("CREATE TABLE notes (body TEXT)").execute(&mut plain).await.unwrap();
    sqlx::query("INSERT INTO notes VALUES ('legacy-secret')").execute(&mut plain).await.unwrap();
    plain.close().await.unwrap();
    assert!(std::fs::read(&path).unwrap().starts_with(b"SQLite format 3"));

    let pool = init_db(&url(&path), KEY).await.unwrap();
    let body: String = sqlx::query_scalar("SELECT body FROM notes").fetch_one(&pool).await.unwrap();
    assert_eq!(body, "legacy-secret", "data survived the migration");
    pool.close().await;

    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3"), "still plaintext after migration");
    assert!(!dir.path().join("legacy.db.encrypting").exists());
}

#[tokio::test]
async fn backup_is_encrypted_with_the_same_key() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bifrost.db");
    let pool = init_db(&url(&path), KEY).await.unwrap();
    sqlx::query("INSERT INTO users (id, email, password_hash, role, created_at, updated_at) VALUES ('u1', 'a', 'h', 'USER', 'x', 'x')")
        .execute(&pool)
        .await
        .unwrap();

    let dest = dir.path().join("backup.db");
    backup_to(&pool, &dest, KEY).await.unwrap();
    assert!(backup_to(&pool, &dest, KEY).await.is_err(), "must not overwrite");
    assert!(!std::fs::read(&dest).unwrap().starts_with(b"SQLite format 3"));

    let restored = init_db(&url(&dest), KEY).await.unwrap();
    assert_eq!(count_users(&restored).await, 1);
}
