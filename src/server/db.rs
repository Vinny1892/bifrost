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

/// Initialises the SQLite connection pool and runs all pending migrations.
///
/// The database path is read from `DATABASE_URL` (e.g. `sqlite:hermes.db`).
/// Defaults to `sqlite:hermes.db` when the variable is not set.
///
/// # Errors
///
/// Returns an error if the database cannot be opened or a migration fails.
pub async fn init_db() -> Result<SqlitePool> {
    // CARGO_MANIFEST_DIR is embedded at compile time so the DB file lands in the
    // project root even when `dx serve` runs the binary from a different CWD.
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| format!("sqlite:{}/hermes.db", env!("CARGO_MANIFEST_DIR")));

    // Create the file on first boot (sqlx does not by default), use WAL so
    // readers don't block the writer, and enforce foreign keys.
    let options = SqliteConnectOptions::from_str(&url)?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5));

    if let Some(parent) = options.get_filename().parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;

    Ok(pool)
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
