//! Database initialisation and shared pool type.
//!
//! Uses SQLite via `sqlx`. Migrations in `migrations/` are applied
//! automatically on startup.

use std::sync::OnceLock;

use anyhow::Result;
use std::str::FromStr;

use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
    SqlitePool,
};

/// Global connection pool set once at server startup.
static POOL: OnceLock<SqlitePool> = OnceLock::new();

/// Stores `pool` as the global pool. Panics if called more than once.
pub fn set_global_pool(pool: SqlitePool) {
    POOL.set(pool).expect("global pool already set");
}

/// Returns a reference to the global pool.
///
/// # Panics
///
/// Panics if [`set_global_pool`] has not been called yet.
pub fn global_pool() -> &'static SqlitePool {
    POOL.get().expect("DB pool not initialised — call set_global_pool first")
}

/// Shortest accepted database key.
pub const MIN_KEY_LEN: usize = 32;

/// First 16 bytes of every unencrypted SQLite file. SQLCipher files are
/// random from byte 0, so this tells a legacy plaintext database apart.
const PLAINTEXT_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// `'value'` with single quotes doubled, for use inside a SQL string literal.
fn sql_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Checks that `key` is usable as the database key.
pub fn validate_key(key: &str) -> Result<()> {
    if key.chars().count() < MIN_KEY_LEN {
        anyhow::bail!(
            "BIFROST_DB_KEY must have at least {MIN_KEY_LEN} characters (generate one with `openssl rand -hex 32`)"
        );
    }
    Ok(())
}

fn connect_options(url: &str, key: Option<&str>) -> Result<SqliteConnectOptions> {
    let mut options = SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5));
    if let Some(key) = key {
        // sqlx always sends `key` first, as SQLCipher requires.
        options = options.pragma("key", sql_quote(key));
    }
    Ok(options)
}

/// Opens the **encrypted** (SQLCipher, AES-256) database at `url` with `key`
/// and runs all pending migrations.
///
/// * A missing file is created, already encrypted.
/// * A legacy **plaintext** file is encrypted in place first (see
///   [`encrypt_plaintext_file`]).
/// * A wrong key fails with a clear error instead of corrupting anything.
///
/// # Errors
///
/// Returns an error if the key is too short or wrong, the database cannot be
/// opened, or a migration fails.
pub async fn init_db(url: &str, key: &str) -> Result<SqlitePool> {
    validate_key(key)?;

    let probe = connect_options(url, None)?;
    let path = probe.get_filename().to_path_buf();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    if is_plaintext_sqlite(&path)? {
        tracing::warn!("database {} is not encrypted; encrypting it now", path.display());
        encrypt_plaintext_file(&path, key).await?;
        tracing::info!("database encrypted");
    }

    // With a wrong key SQLCipher fails on the first read: here while sqlx
    // applies the connection pragmas, or else on the probe query below.
    let wrong_key = |e: sqlx::Error| {
        anyhow::anyhow!("cannot open the database with BIFROST_DB_KEY (wrong key or corrupt file): {e}")
    };
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(connect_options(url, Some(key))?)
        .await
        .map_err(wrong_key)?;
    sqlx::query("SELECT count(*) FROM sqlite_master")
        .execute(&pool)
        .await
        .map_err(wrong_key)?;

    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// Whether `path` is an existing, unencrypted SQLite file.
fn is_plaintext_sqlite(path: &std::path::Path) -> Result<bool> {
    use std::io::Read;
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let mut header = [0u8; 16];
    match file.read_exact(&mut header) {
        Ok(()) => Ok(&header == PLAINTEXT_HEADER),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Encrypts a plaintext SQLite file in place with `key`.
///
/// Exports into a new encrypted file next to it (`sqlcipher_export`), checks
/// the copy opens with the key, then swaps it in and deletes the plaintext
/// file and its WAL/SHM. The original is only removed after the copy is
/// verified, so a crash midway leaves the old database intact.
pub async fn encrypt_plaintext_file(path: &std::path::Path, key: &str) -> Result<()> {
    use sqlx::{ConnectOptions, Connection};

    let tmp = path.with_extension("db.encrypting");
    let _ = std::fs::remove_file(&tmp);

    // ATTACH inherits the connection's open flags: without CREATE the new
    // file can't be made.
    let mut plain = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Delete)
        .connect()
        .await?;
    sqlx::query(&format!(
        "ATTACH DATABASE {} AS encrypted KEY {}",
        sql_quote(&tmp.to_string_lossy()),
        sql_quote(key)
    ))
    .execute(&mut plain)
    .await?;
    sqlx::query("SELECT sqlcipher_export('encrypted')").execute(&mut plain).await?;
    sqlx::query("DETACH DATABASE encrypted").execute(&mut plain).await?;
    plain.close().await?;

    // Verify the copy before touching the original.
    let mut check = SqliteConnectOptions::new()
        .filename(&tmp)
        .pragma("key", sql_quote(key))
        .connect()
        .await?;
    sqlx::query("SELECT count(*) FROM sqlite_master").execute(&mut check).await?;
    check.close().await?;

    for suffix in ["-wal", "-shm"] {
        let side = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
        let _ = std::fs::remove_file(side);
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Writes an encrypted copy of the live database to `dest` (same key), safe
/// while the server runs. `dest` must not exist yet.
pub async fn backup_to(pool: &SqlitePool, dest: &std::path::Path, key: &str) -> Result<()> {
    if dest.exists() {
        anyhow::bail!("{} already exists", dest.display());
    }
    let mut conn = pool.acquire().await?;
    sqlx::query(&format!(
        "ATTACH DATABASE {} AS backup KEY {}",
        sql_quote(&dest.to_string_lossy()),
        sql_quote(key)
    ))
    .execute(&mut *conn)
    .await?;
    let export = sqlx::query("SELECT sqlcipher_export('backup')").execute(&mut *conn).await;
    sqlx::query("DETACH DATABASE backup").execute(&mut *conn).await?;
    export?;
    Ok(())
}

/// Creates an in-memory SQLite pool with migrations applied.
///
/// Used by unit tests (via `#[tokio::test]`) and integration tests in `tests/`.
#[allow(dead_code)]
pub async fn test_pool() -> SqlitePool {
    // A single connection: every new in-memory connection is a fresh empty DB.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("failed to open in-memory SQLite");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("migrations failed");

    pool
}
