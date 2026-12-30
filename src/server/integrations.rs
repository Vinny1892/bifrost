//! Cloudflare integrations configured at runtime from Settings → Integrations:
//! R2 storage (S3 API) and Realtime TURN.
//!
//! * Values set in `bifrost.toml` / env vars win and are shown read-only.
//! * Otherwise an admin saves them in the UI. They are stored in
//!   `server_config` — inside the SQLCipher-encrypted database — and applied
//!   immediately, without a restart.
//! * Secrets (R2 secret key, TURN API token) are write-only: they are never
//!   returned to the client. Leaving the secret field empty on save keeps the
//!   stored one.
//! * Credentials are tested before they are saved (R2: write/read/delete a
//!   tiny object; TURN: generate credentials), so a typo can't break uploads.

use std::sync::{Arc, OnceLock, RwLock};

use anyhow::{anyhow, bail, Result};
use sqlx::SqlitePool;

use super::{
    config::{self, keys, S3StorageConfig, TurnConfig},
    storage::{S3Storage, StorageRouter},
};
use crate::models::{IntegrationSource, IntegrationStatus, R2Status, TurnStatus};

pub struct Integrations {
    env_s3: Option<S3StorageConfig>,
    env_turn: bool,
    router: Arc<StorageRouter>,
    turn: Arc<RwLock<TurnConfig>>,
    http: reqwest::Client,
}

static GLOBAL: OnceLock<Integrations> = OnceLock::new();

/// Stores the integrations handle for server functions.
pub fn set_global(i: Integrations) {
    let _ = GLOBAL.set(i);
}

pub fn global() -> Result<&'static Integrations> {
    GLOBAL.get().ok_or_else(|| anyhow!("integrations not initialised"))
}

/// `https://<account>.r2.cloudflarestorage.com` from an account ID, or the
/// given URL when it already is one.
pub fn r2_endpoint(account_or_url: &str) -> Result<String> {
    let v = account_or_url.trim().trim_end_matches('/');
    if v.contains("://") {
        if !v.starts_with("https://") {
            bail!("the endpoint must use https://");
        }
        return Ok(v.to_owned());
    }
    if v.len() < 8 || !v.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("enter the Cloudflare account ID (letters and digits) or the full https:// endpoint");
    }
    Ok(format!("https://{}.r2.cloudflarestorage.com", v.to_ascii_lowercase()))
}

fn hint(value: &str) -> String {
    let start: String = value.chars().take(4).collect();
    if value.chars().count() > 4 { format!("{start}…") } else { start }
}

async fn get(pool: &SqlitePool, key: &str) -> Option<String> {
    config::db_get(pool, key).await.filter(|v| !v.is_empty())
}

async fn delete(pool: &SqlitePool, keys: &[&str]) -> Result<()> {
    for k in keys {
        sqlx::query("DELETE FROM server_config WHERE key = ?").bind(k).execute(pool).await?;
    }
    Ok(())
}

const R2_KEYS: &[&str] = &[
    keys::STORAGE_S3_BUCKET,
    keys::STORAGE_S3_REGION,
    keys::STORAGE_S3_ENDPOINT,
    keys::STORAGE_S3_ACCESS_KEY_ID,
    keys::STORAGE_S3_SECRET_ACCESS_KEY,
];
const TURN_KEYS: &[&str] = &[keys::TURN_CF_KEY_ID, keys::TURN_CF_API_TOKEN];

impl Integrations {
    pub fn new(
        env_s3: Option<S3StorageConfig>,
        env_turn: &TurnConfig,
        router: Arc<StorageRouter>,
        turn: Arc<RwLock<TurnConfig>>,
        http: reqwest::Client,
    ) -> Self {
        let env_turn = env_turn.cloudflare_key_id.is_some() || !env_turn.urls.is_empty();
        Self { env_s3, env_turn, router, turn, http }
    }

    /// At boot: applies the credentials saved in the UI (when env doesn't
    /// provide them).
    pub async fn load_saved(&self, pool: &SqlitePool) {
        if self.env_s3.is_none() {
            if let Some(cfg) = saved_s3(pool).await {
                match S3Storage::new(&cfg) {
                    Ok(s3) => {
                        self.router.set_s3(Some(Arc::new(s3)));
                        tracing::info!(bucket = %cfg.bucket, "R2/S3 backend loaded from settings");
                    }
                    Err(e) => tracing::error!("saved R2/S3 settings are invalid: {e}"),
                }
            }
        }
        if !self.env_turn {
            if let (Some(id), Some(token)) =
                (get(pool, keys::TURN_CF_KEY_ID).await, get(pool, keys::TURN_CF_API_TOKEN).await)
            {
                let mut t = self.turn.write().unwrap_or_else(|e| e.into_inner());
                t.cloudflare_key_id = Some(id);
                t.cloudflare_api_token = Some(token);
                tracing::info!("Cloudflare TURN loaded from settings");
            }
        }
    }

    /// What is configured, without any secret.
    pub async fn status(&self, pool: &SqlitePool) -> Result<IntegrationStatus> {
        let now = chrono::Utc::now().to_rfc3339();
        let (files_on_r2, bytes_on_r2): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM files WHERE backend = 's3' AND expires_at > ?",
        )
        .bind(&now)
        .fetch_one(pool)
        .await?;

        let ratio: u8 = config::db_get(pool, keys::STORAGE_DEFAULT_LOCAL_RATIO)
            .await
            .and_then(|v| v.parse().ok())
            .unwrap_or(100);

        let r2 = if let Some(env) = &self.env_s3 {
            R2Status {
                source: IntegrationSource::Environment,
                bucket: env.bucket.clone(),
                endpoint: env.endpoint.clone().unwrap_or_default(),
                access_key_hint: hint(&env.access_key_id),
                files_on_r2,
                bytes_on_r2,
                local_ratio: ratio,
            }
        } else if let Some(saved) = saved_s3(pool).await {
            R2Status {
                source: IntegrationSource::Settings,
                bucket: saved.bucket,
                endpoint: saved.endpoint.unwrap_or_default(),
                access_key_hint: hint(&saved.access_key_id),
                files_on_r2,
                bytes_on_r2,
                local_ratio: ratio,
            }
        } else {
            R2Status {
                source: IntegrationSource::None,
                bucket: String::new(),
                endpoint: String::new(),
                access_key_hint: String::new(),
                files_on_r2,
                bytes_on_r2,
                local_ratio: ratio,
            }
        };

        let turn = if self.env_turn {
            let t = self.turn.read().unwrap_or_else(|e| e.into_inner()).clone();
            TurnStatus {
                source: IntegrationSource::Environment,
                key_id: t.cloudflare_key_id.unwrap_or_else(|| t.urls.join(", ")),
            }
        } else if let Some(id) = get(pool, keys::TURN_CF_KEY_ID).await {
            TurnStatus { source: IntegrationSource::Settings, key_id: id }
        } else {
            TurnStatus { source: IntegrationSource::None, key_id: String::new() }
        };

        Ok(IntegrationStatus { r2, turn })
    }

    /// Tests and saves R2 credentials, then switches the backend live.
    /// An empty `secret_access_key` keeps the stored one.
    pub async fn save_r2(
        &self,
        pool: &SqlitePool,
        account_or_endpoint: &str,
        bucket: &str,
        access_key_id: &str,
        secret_access_key: &str,
    ) -> Result<()> {
        if self.env_s3.is_some() {
            bail!("R2/S3 is configured by environment variables on the server; change it there");
        }
        let endpoint = r2_endpoint(account_or_endpoint)?;
        let bucket = bucket.trim();
        let access_key_id = access_key_id.trim();
        if bucket.is_empty() || access_key_id.is_empty() {
            bail!("bucket and access key ID are required");
        }
        let secret = match secret_access_key.trim() {
            "" => get(pool, keys::STORAGE_S3_SECRET_ACCESS_KEY)
                .await
                .ok_or_else(|| anyhow!("the secret access key is required"))?,
            s => s.to_owned(),
        };

        let cfg = S3StorageConfig {
            bucket: bucket.to_owned(),
            region: "auto".to_owned(),
            endpoint: Some(endpoint.clone()),
            access_key_id: access_key_id.to_owned(),
            secret_access_key: secret.clone(),
        };
        let s3 = S3Storage::new(&cfg).map_err(|e| anyhow!("invalid settings: {e}"))?;
        s3.check()
            .await
            .map_err(|e| anyhow!("could not write to the bucket with these credentials: {e}"))?;

        let now = chrono::Utc::now().to_rfc3339();
        let mut tx = pool.begin().await?;
        for (k, v) in [
            (keys::STORAGE_S3_BUCKET, bucket),
            (keys::STORAGE_S3_REGION, "auto"),
            (keys::STORAGE_S3_ENDPOINT, endpoint.as_str()),
            (keys::STORAGE_S3_ACCESS_KEY_ID, access_key_id),
            (keys::STORAGE_S3_SECRET_ACCESS_KEY, secret.as_str()),
        ] {
            sqlx::query(
                "INSERT INTO server_config (key, value, updated_at) VALUES (?, ?, ?)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            )
            .bind(k)
            .bind(v)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;

        self.router.set_s3(Some(Arc::new(s3)));
        tracing::info!(bucket, "R2 credentials saved from settings");
        Ok(())
    }

    /// Removes the saved R2 credentials. Refused while files are still
    /// stored there (they would become undownloadable).
    pub async fn clear_r2(&self, pool: &SqlitePool) -> Result<()> {
        if self.env_s3.is_some() {
            bail!("R2/S3 is configured by environment variables on the server; change it there");
        }
        let now = chrono::Utc::now().to_rfc3339();
        let live: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE backend = 's3' AND expires_at > ?")
                .bind(&now)
                .fetch_one(pool)
                .await?;
        if live > 0 {
            bail!("{live} file(s) are still stored on R2; remove the credentials after they expire (7 days)");
        }
        if !self.router.has_local() {
            bail!("R2 is the only storage backend; configure local storage before removing it");
        }
        delete(pool, R2_KEYS).await?;
        self.router.set_s3(None);
        Ok(())
    }

    /// Tests and saves Cloudflare TURN credentials. An empty `api_token`
    /// keeps the stored one.
    pub async fn save_turn(&self, pool: &SqlitePool, key_id: &str, api_token: &str) -> Result<()> {
        if self.env_turn {
            bail!("TURN is configured by environment variables on the server; change it there");
        }
        let key_id = key_id.trim();
        if key_id.is_empty() {
            bail!("the TURN key ID is required");
        }
        let token = match api_token.trim() {
            "" => get(pool, keys::TURN_CF_API_TOKEN)
                .await
                .ok_or_else(|| anyhow!("the TURN API token is required"))?,
            t => t.to_owned(),
        };

        super::ice::cloudflare_credentials(&self.http, key_id, &token)
            .await
            .map_err(|e| anyhow!("Cloudflare rejected these TURN credentials: {e}"))?;

        config::db_set(pool, keys::TURN_CF_KEY_ID, key_id).await?;
        config::db_set(pool, keys::TURN_CF_API_TOKEN, &token).await?;

        let mut t = self.turn.write().unwrap_or_else(|e| e.into_inner());
        t.cloudflare_key_id = Some(key_id.to_owned());
        t.cloudflare_api_token = Some(token);
        tracing::info!("Cloudflare TURN credentials saved from settings");
        Ok(())
    }

    pub async fn clear_turn(&self, pool: &SqlitePool) -> Result<()> {
        if self.env_turn {
            bail!("TURN is configured by environment variables on the server; change it there");
        }
        delete(pool, TURN_KEYS).await?;
        let mut t = self.turn.write().unwrap_or_else(|e| e.into_inner());
        t.cloudflare_key_id = None;
        t.cloudflare_api_token = None;
        Ok(())
    }
}

/// R2/S3 settings saved from the UI, when complete.
async fn saved_s3(pool: &SqlitePool) -> Option<S3StorageConfig> {
    Some(S3StorageConfig {
        bucket: get(pool, keys::STORAGE_S3_BUCKET).await?,
        region: get(pool, keys::STORAGE_S3_REGION).await.unwrap_or_else(|| "auto".to_owned()),
        endpoint: Some(get(pool, keys::STORAGE_S3_ENDPOINT).await?),
        access_key_id: get(pool, keys::STORAGE_S3_ACCESS_KEY_ID).await?,
        secret_access_key: get(pool, keys::STORAGE_S3_SECRET_ACCESS_KEY).await?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_from_account_id_or_url() {
        assert_eq!(
            r2_endpoint("0123abcdEF4567").unwrap(),
            "https://0123abcdef4567.r2.cloudflarestorage.com"
        );
        assert_eq!(
            r2_endpoint("https://acc.r2.cloudflarestorage.com/").unwrap(),
            "https://acc.r2.cloudflarestorage.com"
        );
        assert!(r2_endpoint("http://insecure.example").is_err());
        assert!(r2_endpoint("bad id!").is_err());
    }

    #[test]
    fn hints_never_reveal_the_whole_value() {
        assert_eq!(hint("AKIAEXAMPLE"), "AKIA…");
        assert_eq!(hint("abc"), "abc");
    }
}
