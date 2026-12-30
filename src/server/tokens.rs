//! Personal upload tokens, for clients that cannot hold the session cookie
//! (the iPhone Shortcut). A token can only upload files as its owner: it is
//! accepted by `POST /api/upload` and nowhere else.
//!
//! Only the SHA-256 of a token is stored; the token is shown once.

use anyhow::{anyhow, Result};
use chrono::Utc;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};

use crate::models::{ApiTokenInfo, CreatedApiToken, Role, UserInfo};

/// Every token starts with this, so it is easy to recognise (and to tell
/// apart from a session token in an `Authorization: Bearer` header).
pub const PREFIX: &str = "bft_";
/// Most tokens one user may hold at once.
pub const MAX_PER_USER: i64 = 10;
const MAX_NAME_LEN: usize = 60;

fn hash(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Creates a token for `user_id` named `name`.
pub async fn create(pool: &SqlitePool, user_id: &str, name: &str) -> Result<CreatedApiToken> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
        return Err(anyhow!("name must have 1 to {MAX_NAME_LEN} characters"));
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE user_id = ?")
        .bind(user_id)
        .fetch_one(pool)
        .await?;
    if count >= MAX_PER_USER {
        return Err(anyhow!("at most {MAX_PER_USER} tokens; revoke one first"));
    }

    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let token = format!("{PREFIX}{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let info = ApiTokenInfo {
        id: uuid::Uuid::new_v4().to_string(),
        name: name.to_owned(),
        created_at: Utc::now().to_rfc3339(),
        last_used_at: None,
    };
    sqlx::query("INSERT INTO api_tokens (id, user_id, name, token_hash, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(&info.id)
        .bind(user_id)
        .bind(&info.name)
        .bind(hash(&token))
        .bind(&info.created_at)
        .execute(pool)
        .await?;
    Ok(CreatedApiToken { info, token })
}

/// The user's tokens, newest first.
pub async fn list(pool: &SqlitePool, user_id: &str) -> Result<Vec<ApiTokenInfo>> {
    let rows = sqlx::query(
        "SELECT id, name, created_at, last_used_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ApiTokenInfo {
            id: r.get("id"),
            name: r.get("name"),
            created_at: r.get("created_at"),
            last_used_at: r.get("last_used_at"),
        })
        .collect())
}

/// Deletes one of the user's own tokens. Errors when it is not theirs.
pub async fn revoke(pool: &SqlitePool, user_id: &str, id: &str) -> Result<()> {
    let done = sqlx::query("DELETE FROM api_tokens WHERE id = ? AND user_id = ?")
        .bind(id)
        .bind(user_id)
        .execute(pool)
        .await?;
    if done.rows_affected() == 0 {
        return Err(anyhow!("token not found"));
    }
    Ok(())
}

/// Resolves a token to its owner and records the use. Guests cannot upload,
/// so their tokens are refused too.
pub async fn authenticate(pool: &SqlitePool, token: &str) -> Result<UserInfo> {
    if !token.starts_with(PREFIX) {
        return Err(anyhow!("not an upload token"));
    }
    let row = sqlx::query(
        "SELECT t.id AS token_id, u.id, u.email, u.role
         FROM api_tokens t JOIN users u ON u.id = t.user_id
         WHERE t.token_hash = ?",
    )
    .bind(hash(token))
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| anyhow!("unknown token"))?;

    let role = row.get::<String, _>("role").parse::<Role>().map_err(|e| anyhow!(e))?;
    if role == Role::Guest {
        return Err(anyhow!("guests cannot upload"));
    }
    sqlx::query("UPDATE api_tokens SET last_used_at = ? WHERE id = ?")
        .bind(Utc::now().to_rfc3339())
        .bind(row.get::<String, _>("token_id"))
        .execute(pool)
        .await?;
    Ok(UserInfo {
        id: row.get("id"),
        email: row.get("email"),
        role,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{auth, db::test_pool};

    async fn user(pool: &SqlitePool, email: &str, role: Role) -> String {
        auth::create_user(pool, email, "correct-horse-battery", role).await.unwrap().id
    }

    #[tokio::test]
    async fn only_the_hash_is_stored_and_the_token_authenticates() {
        let pool = test_pool().await;
        let uid = user(&pool, "a@example.com", Role::User).await;
        let created = create(&pool, &uid, "iPhone").await.unwrap();
        assert!(created.token.starts_with(PREFIX));
        let stored: String = sqlx::query_scalar("SELECT token_hash FROM api_tokens").fetch_one(&pool).await.unwrap();
        assert_ne!(stored, created.token);
        assert_eq!(authenticate(&pool, &created.token).await.unwrap().email, "a@example.com");
    }

    #[tokio::test]
    async fn users_cannot_revoke_someone_elses_token() {
        let pool = test_pool().await;
        let a = user(&pool, "a@example.com", Role::User).await;
        let b = user(&pool, "b@example.com", Role::User).await;
        let created = create(&pool, &a, "iPhone").await.unwrap();
        assert!(revoke(&pool, &b, &created.info.id).await.is_err());
        assert_eq!(list(&pool, &a).await.unwrap().len(), 1);
        revoke(&pool, &a, &created.info.id).await.unwrap();
        assert!(list(&pool, &a).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn guests_and_bad_names_are_refused_and_tokens_are_capped() {
        let pool = test_pool().await;
        let guest = user(&pool, "g@example.com", Role::Guest).await;
        let t = create(&pool, &guest, "x").await.unwrap();
        assert!(authenticate(&pool, &t.token).await.is_err());

        let uid = user(&pool, "u@example.com", Role::User).await;
        assert!(create(&pool, &uid, "   ").await.is_err());
        for i in 0..MAX_PER_USER {
            create(&pool, &uid, &format!("t{i}")).await.unwrap();
        }
        assert!(create(&pool, &uid, "one too many").await.is_err());
    }
}
