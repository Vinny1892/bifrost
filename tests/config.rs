use bifrost::server::{
    config::{
        self, keys, AdminConfig, DatabaseConfig, BifrostConfig, LocalStorageConfig,
        S3StorageConfig, ServerConfig, StorageAppConfig,
    },
    db::test_pool,
};

fn make_config() -> BifrostConfig {
    BifrostConfig {
        server: ServerConfig::default(),
        database: DatabaseConfig::default(),
        admin: AdminConfig::default(),
        storage: StorageAppConfig::default(),
        turn: Default::default(),
        storage_defaults_from_env: false,
    }
}

// ── db_get / db_set ───────────────────────────────────────────────────────────

#[tokio::test]
async fn db_get_returns_none_for_missing_key() {
    let pool = test_pool().await;
    assert!(config::db_get(&pool, "no.such.key").await.is_none());
}

#[tokio::test]
async fn db_set_then_get_round_trips() {
    let pool = test_pool().await;
    config::db_set(&pool, "x.key", "hello").await.unwrap();
    assert_eq!(config::db_get(&pool, "x.key").await.as_deref(), Some("hello"));
}

#[tokio::test]
async fn db_set_overwrites_existing_value() {
    let pool = test_pool().await;
    config::db_set(&pool, "dup", "first").await.unwrap();
    config::db_set(&pool, "dup", "second").await.unwrap();
    assert_eq!(config::db_get(&pool, "dup").await.as_deref(), Some("second"));
}

// ── sync_to_db ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn sync_writes_quota_as_human_string() {
    let pool = test_pool().await;
    make_config().sync_to_db(&pool).await.unwrap();
    assert_eq!(
        config::db_get(&pool, keys::STORAGE_DEFAULT_QUOTA).await.as_deref(),
        Some("1GB"),
    );
}

#[tokio::test]
async fn sync_writes_default_local_ratio() {
    let pool = test_pool().await;
    make_config().sync_to_db(&pool).await.unwrap();
    assert_eq!(
        config::db_get(&pool, keys::STORAGE_DEFAULT_LOCAL_RATIO).await.as_deref(),
        Some("100"),
    );
}

#[tokio::test]
async fn sync_writes_local_path_when_configured() {
    let pool = test_pool().await;
    let mut cfg = make_config();
    cfg.storage.local = Some(LocalStorageConfig { path: "/data/uploads".to_owned() });
    cfg.sync_to_db(&pool).await.unwrap();
    assert_eq!(
        config::db_get(&pool, keys::STORAGE_LOCAL_PATH).await.as_deref(),
        Some("/data/uploads"),
    );
}

#[tokio::test]
async fn sync_skips_s3_keys_when_not_configured() {
    let pool = test_pool().await;
    let mut cfg = make_config();
    cfg.storage.s3 = None;
    cfg.sync_to_db(&pool).await.unwrap();
    assert!(config::db_get(&pool, keys::STORAGE_S3_BUCKET).await.is_none());
    assert!(config::db_get(&pool, keys::STORAGE_S3_REGION).await.is_none());
}

#[tokio::test]
async fn sync_never_writes_env_s3_settings() {
    let pool = test_pool().await;
    let mut cfg = make_config();
    cfg.storage.s3 = Some(S3StorageConfig {
        bucket: "env-bucket".to_owned(),
        region: "auto".to_owned(),
        endpoint: Some("https://acc.r2.cloudflarestorage.com".to_owned()),
        access_key_id: "AKID".to_owned(),
        secret_access_key: "secret".to_owned(),
    });
    cfg.sync_to_db(&pool).await.unwrap();

    for key in keys::INTEGRATION {
        assert!(config::db_get(&pool, key).await.is_none(), "{key} was written from env");
    }
}

#[tokio::test]
async fn sync_keeps_integration_settings_saved_in_the_ui() {
    let pool = test_pool().await;
    config::db_set(&pool, keys::STORAGE_S3_SECRET_ACCESS_KEY, "ui-secret").await.unwrap();
    config::db_set(&pool, keys::TURN_CF_API_TOKEN, "ui-token").await.unwrap();

    make_config().sync_to_db(&pool).await.unwrap();

    assert_eq!(config::db_get(&pool, keys::STORAGE_S3_SECRET_ACCESS_KEY).await.as_deref(), Some("ui-secret"));
    assert_eq!(config::db_get(&pool, keys::TURN_CF_API_TOKEN).await.as_deref(), Some("ui-token"));
}

#[tokio::test]
async fn sync_keeps_storage_defaults_edited_in_the_ui() {
    let pool = test_pool().await;
    make_config().sync_to_db(&pool).await.unwrap();

    // Admin sends everything to R2 and raises the quota in Settings.
    config::db_set(&pool, keys::STORAGE_DEFAULT_LOCAL_RATIO, "0").await.unwrap();
    config::db_set(&pool, keys::STORAGE_DEFAULT_QUOTA, "5GB").await.unwrap();

    // A restart (bifrost.toml values only) must not undo that.
    make_config().sync_to_db(&pool).await.unwrap();
    assert_eq!(config::db_get(&pool, keys::STORAGE_DEFAULT_LOCAL_RATIO).await.as_deref(), Some("0"));
    assert_eq!(config::db_get(&pool, keys::STORAGE_DEFAULT_QUOTA).await.as_deref(), Some("5GB"));
}

#[tokio::test]
async fn sync_env_storage_defaults_override_the_ui() {
    let pool = test_pool().await;
    make_config().sync_to_db(&pool).await.unwrap();
    config::db_set(&pool, keys::STORAGE_DEFAULT_QUOTA, "5GB").await.unwrap();

    let mut cfg = make_config();
    cfg.storage_defaults_from_env = true; // STORAGE_DEFAULT_QUOTA set in env
    cfg.sync_to_db(&pool).await.unwrap();
    assert_eq!(config::db_get(&pool, keys::STORAGE_DEFAULT_QUOTA).await.as_deref(), Some("1GB"));
}
