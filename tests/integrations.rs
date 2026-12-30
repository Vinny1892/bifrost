//! Cloudflare integrations saved from Settings: loading, status (no secrets),
//! and the guards around saving/removing. Calls that need Cloudflare itself
//! (connection tests) are not exercised here.
//!
//!   cargo test --features server --test integrations

use std::sync::{Arc, RwLock};

use bifrost::models::IntegrationSource;
use bifrost::server::{
    config::{self, keys, S3StorageConfig, StorageAppConfig, TurnConfig},
    db::test_pool,
    integrations::Integrations,
    storage::{LocalStorage, StorageRouter},
};
use tempfile::tempdir;

async fn setup(env_s3: Option<S3StorageConfig>, env_turn: TurnConfig) -> (Integrations, Arc<StorageRouter>, Arc<RwLock<TurnConfig>>, sqlx::SqlitePool, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let local = Arc::new(LocalStorage::new(dir.path()).await.unwrap());
    let router = Arc::new(StorageRouter::new(StorageAppConfig::default(), Some(local), None));
    let turn = Arc::new(RwLock::new(env_turn.clone()));
    let i = Integrations::new(env_s3, &env_turn, router.clone(), turn.clone(), reqwest::Client::new());
    (i, router, turn, test_pool().await, dir)
}

async fn save_ui_r2(pool: &sqlx::SqlitePool) {
    for (k, v) in [
        (keys::STORAGE_S3_BUCKET, "ui-bucket"),
        (keys::STORAGE_S3_REGION, "auto"),
        (keys::STORAGE_S3_ENDPOINT, "https://acc123.r2.cloudflarestorage.com"),
        (keys::STORAGE_S3_ACCESS_KEY_ID, "AKIDUIEXAMPLE"),
        (keys::STORAGE_S3_SECRET_ACCESS_KEY, "super-secret-value"),
    ] {
        config::db_set(pool, k, v).await.unwrap();
    }
}

#[tokio::test]
async fn saved_settings_are_loaded_at_boot() {
    let (i, router, turn, pool, _dir) = setup(None, TurnConfig::default()).await;
    save_ui_r2(&pool).await;
    config::db_set(&pool, keys::TURN_CF_KEY_ID, "turn-key").await.unwrap();
    config::db_set(&pool, keys::TURN_CF_API_TOKEN, "turn-token").await.unwrap();

    assert!(router.s3().is_none());
    i.load_saved(&pool).await;
    assert!(router.s3().is_some(), "R2 backend not installed from saved settings");
    assert_eq!(turn.read().unwrap().cloudflare_key_id.as_deref(), Some("turn-key"));
}

#[tokio::test]
async fn status_never_contains_secrets() {
    let (i, _router, _turn, pool, _dir) = setup(None, TurnConfig::default()).await;
    save_ui_r2(&pool).await;
    config::db_set(&pool, keys::TURN_CF_KEY_ID, "turn-key").await.unwrap();
    config::db_set(&pool, keys::TURN_CF_API_TOKEN, "turn-token").await.unwrap();

    let st = i.status(&pool).await.unwrap();
    assert_eq!(st.r2.source, IntegrationSource::Settings);
    assert_eq!(st.r2.bucket, "ui-bucket");
    assert_eq!(st.r2.access_key_hint, "AKID…");
    assert_eq!(st.turn.source, IntegrationSource::Settings);

    let json = serde_json::to_string(&st).unwrap();
    for secret in ["super-secret-value", "turn-token", "AKIDUIEXAMPLE"] {
        assert!(!json.contains(secret), "status leaked {secret}: {json}");
    }
}

#[tokio::test]
async fn env_managed_integrations_are_read_only() {
    let env_s3 = S3StorageConfig {
        bucket: "env-bucket".into(),
        region: "auto".into(),
        endpoint: Some("https://acc.r2.cloudflarestorage.com".into()),
        access_key_id: "ENVKEY".into(),
        secret_access_key: "env-secret".into(),
    };
    let env_turn = TurnConfig { cloudflare_key_id: Some("env-turn".into()), cloudflare_api_token: Some("t".into()), ..Default::default() };
    let (i, _router, _turn, pool, _dir) = setup(Some(env_s3), env_turn).await;

    let st = i.status(&pool).await.unwrap();
    assert_eq!(st.r2.source, IntegrationSource::Environment);
    assert_eq!(st.turn.source, IntegrationSource::Environment);

    assert!(i.save_r2(&pool, "acc123456", "b", "k", "s").await.is_err());
    assert!(i.clear_r2(&pool).await.is_err());
    assert!(i.save_turn(&pool, "k", "t").await.is_err());
    assert!(i.clear_turn(&pool).await.is_err());
}

#[tokio::test]
async fn r2_cannot_be_removed_while_files_live_there() {
    let (i, router, _turn, pool, _dir) = setup(None, TurnConfig::default()).await;
    save_ui_r2(&pool).await;
    i.load_saved(&pool).await;

    let exp = (chrono::Utc::now() + chrono::Duration::days(3)).to_rfc3339();
    sqlx::query("INSERT INTO files (id, filename, size, mime_type, backend, storage_key, created_at, expires_at) VALUES ('f1', 'a', 10, 'x', 's3', 'f1', 'now', ?)")
        .bind(&exp)
        .execute(&pool)
        .await
        .unwrap();
    let err = i.clear_r2(&pool).await.unwrap_err();
    assert!(err.to_string().contains("still stored on R2"), "{err}");
    assert!(router.s3().is_some());

    sqlx::query("DELETE FROM files").execute(&pool).await.unwrap();
    i.clear_r2(&pool).await.unwrap();
    assert!(router.s3().is_none());
    assert!(config::db_get(&pool, keys::STORAGE_S3_SECRET_ACCESS_KEY).await.is_none());
}

#[tokio::test]
async fn save_validates_input_before_contacting_cloudflare() {
    let (i, _router, _turn, pool, _dir) = setup(None, TurnConfig::default()).await;
    // Bad endpoint, missing bucket, no secret stored yet: all refused locally.
    assert!(i.save_r2(&pool, "http://insecure", "b", "k", "s").await.is_err());
    assert!(i.save_r2(&pool, "acc123456", "", "k", "s").await.is_err());
    assert!(i.save_r2(&pool, "acc123456", "b", "k", "").await.is_err());
    assert!(i.save_turn(&pool, "", "t").await.is_err());
    assert!(i.save_turn(&pool, "k", "").await.is_err());
}
