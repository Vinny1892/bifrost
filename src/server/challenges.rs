//! Short-lived authentication challenges (`auth_challenges`): the state between
//! the password step and the second factor, 2FA enrolment, step-up and passkey
//! ceremonies.
//!
//! A challenge is not a session: its id (cookie [`MFA_COOKIE`] or request body)
//! is never accepted by `auth::token_from_headers`.

// The binary compiles this module too and nothing there calls most of it yet;
// remove once the 2FA flows are wired in.
#![allow(dead_code)]

use anyhow::{anyhow, Result};
use axum::http::HeaderMap;
use chrono::{Duration, Utc};
use sqlx::{sqlite::SqliteRow, Row, SqlitePool};

use super::auth::{cookie_value, new_token};

/// Lifetime of a challenge and of the [`MFA_COOKIE`].
const CHALLENGE_TTL_SECS: i64 = 300;
/// Wrong answers after which a challenge is deleted.
const MAX_ATTEMPTS: i64 = 5;

/// Cookie carrying the id of a pending second-factor or enrolment challenge.
pub const MFA_COOKIE: &str = "bifrost_mfa";

/// What a challenge was created for; it is only valid for that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    Mfa,
    Enroll,
    StepUp,
    PasskeyLogin,
    PasskeyRegister,
}

impl ChallengeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Mfa => "mfa",
            Self::Enroll => "enroll",
            Self::StepUp => "step_up",
            Self::PasskeyLogin => "passkey_login",
            Self::PasskeyRegister => "passkey_register",
        }
    }
}

/// A live (unexpired) row of `auth_challenges`.
#[derive(Debug, Clone)]
pub struct Challenge {
    pub id: String,
    /// `None` for a passkey login, where the user is not known yet.
    pub user_id: Option<String>,
    pub kind: ChallengeKind,
    pub state_json: String,
    pub attempts: i64,
}

fn from_row(row: SqliteRow, kind: ChallengeKind) -> Result<Challenge> {
    Ok(Challenge {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        kind,
        state_json: row.try_get("state_json")?,
        attempts: row.try_get("attempts")?,
    })
}

fn expired() -> anyhow::Error {
    anyhow!("challenge expired")
}

fn now() -> String {
    Utc::now().to_rfc3339()
}

/// Stores a new challenge and returns its id (256 random bits, hex).
pub async fn create(
    pool: &SqlitePool,
    kind: ChallengeKind,
    user_id: Option<&str>,
    state_json: &str,
) -> Result<String> {
    let id = new_token();
    let expires_at = (Utc::now() + Duration::seconds(CHALLENGE_TTL_SECS)).to_rfc3339();
    sqlx::query(
        "INSERT INTO auth_challenges (id, user_id, kind, state_json, expires_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(user_id)
    .bind(kind.as_str())
    .bind(state_json)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(id)
}

/// Reads a challenge without using it up. Fails with `"challenge expired"`
/// when it is missing, expired, of another kind or out of attempts.
pub async fn get(pool: &SqlitePool, id: &str, kind: ChallengeKind) -> Result<Challenge> {
    let row = sqlx::query(
        "SELECT id, user_id, state_json, attempts FROM auth_challenges \
         WHERE id = ? AND kind = ? AND expires_at > ? AND attempts < ?",
    )
    .bind(id)
    .bind(kind.as_str())
    .bind(now())
    .bind(MAX_ATTEMPTS)
    .fetch_optional(pool)
    .await?
    .ok_or_else(expired)?;
    from_row(row, kind)
}

/// Like [`get`], but deletes the challenge in the same statement, so only one
/// of several concurrent callers gets it.
pub async fn take(pool: &SqlitePool, id: &str, kind: ChallengeKind) -> Result<Challenge> {
    let row = sqlx::query(
        "DELETE FROM auth_challenges WHERE id = ? AND kind = ? AND expires_at > ? \
         AND attempts < ? RETURNING id, user_id, state_json, attempts",
    )
    .bind(id)
    .bind(kind.as_str())
    .bind(now())
    .bind(MAX_ATTEMPTS)
    .fetch_optional(pool)
    .await?
    .ok_or_else(expired)?;
    from_row(row, kind)
}

/// The user's live, not yet verified step-up challenge for one login session,
/// identified by the SHA-256 hex of its token (`state_json` is
/// `{"session": "…", "verified": false}`).
pub async fn find_step_up(
    pool: &SqlitePool,
    user_id: &str,
    session_hash: &str,
) -> Result<Option<Challenge>> {
    sqlx::query(
        "SELECT id, user_id, state_json, attempts FROM auth_challenges \
         WHERE user_id = ? AND kind = ? AND expires_at > ? \
           AND json_extract(state_json, '$.session') = ? \
           AND json_extract(state_json, '$.verified') = 0 \
         ORDER BY expires_at DESC LIMIT 1",
    )
    .bind(user_id)
    .bind(ChallengeKind::StepUp.as_str())
    .bind(now())
    .bind(session_hash)
    .fetch_optional(pool)
    .await?
    .map(|row| from_row(row, ChallengeKind::StepUp))
    .transpose()
}

/// Replaces the state of a challenge; its expiry does not move.
pub async fn update_state(pool: &SqlitePool, id: &str, state_json: &str) -> Result<()> {
    sqlx::query("UPDATE auth_challenges SET state_json = ? WHERE id = ?")
        .bind(state_json)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Counts a wrong answer. Returns `true` when the challenge is gone: this was
/// its [`MAX_ATTEMPTS`]th failure, or it had already been deleted.
pub async fn fail(pool: &SqlitePool, id: &str) -> Result<bool> {
    let attempts: Option<i64> = sqlx::query_scalar(
        "UPDATE auth_challenges SET attempts = attempts + 1 WHERE id = ? RETURNING attempts",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    let gone = attempts.is_none_or(|n| n >= MAX_ATTEMPTS);
    if gone {
        consume(pool, id).await?;
    }
    Ok(gone)
}

/// Deletes a challenge. To use one up exactly once, call [`take`].
pub async fn consume(pool: &SqlitePool, id: &str) -> Result<()> {
    sqlx::query("DELETE FROM auth_challenges WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Removes expired challenges; returns how many.
pub async fn purge_expired(pool: &SqlitePool) -> Result<u64> {
    let result = sqlx::query("DELETE FROM auth_challenges WHERE expires_at <= ?")
        .bind(now())
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

/// Removes expired challenges of one kind; returns how many.
pub async fn purge_expired_kind(pool: &SqlitePool, kind: ChallengeKind) -> Result<u64> {
    let result = sqlx::query("DELETE FROM auth_challenges WHERE kind = ? AND expires_at <= ?")
        .bind(kind.as_str())
        .bind(now())
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

/// Number of unexpired challenges of one kind.
pub async fn count_live(pool: &SqlitePool, kind: ChallengeKind) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM auth_challenges WHERE kind = ? AND expires_at > ?")
        .bind(kind.as_str())
        .bind(now())
        .fetch_one(pool)
        .await?)
}

/// `Set-Cookie` value for a pending challenge. `secure` adds the `Secure`
/// attribute (HTTPS deployments).
pub fn mfa_cookie(id: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{MFA_COOKIE}={id}; Path=/; HttpOnly; SameSite=Strict; Max-Age={CHALLENGE_TTL_SECS}{secure}"
    )
}

/// `Set-Cookie` value that deletes the challenge cookie.
pub fn clear_mfa_cookie(secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{MFA_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}")
}

/// Reads the challenge id from the cookie.
pub fn mfa_from_headers(headers: &HeaderMap) -> Option<String> {
    cookie_value(headers, MFA_COOKIE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::db::test_pool;
    use axum::http::{header, HeaderValue};

    async fn add_user(db: &SqlitePool, id: &str) {
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, role, created_at, updated_at) \
             VALUES (?, ?, 'x', 'USER', 'now', 'now')",
        )
        .bind(id)
        .bind(format!("{id}@example.com"))
        .execute(db)
        .await
        .unwrap();
    }

    async fn expire(db: &SqlitePool, id: &str) {
        let past = (Utc::now() - Duration::seconds(1)).to_rfc3339();
        sqlx::query("UPDATE auth_challenges SET expires_at = ? WHERE id = ?")
            .bind(past)
            .bind(id)
            .execute(db)
            .await
            .unwrap();
    }

    fn assert_expired(result: Result<Challenge>) {
        assert_eq!(result.unwrap_err().to_string(), "challenge expired");
    }

    #[tokio::test]
    async fn create_then_get_roundtrip() {
        let db = test_pool().await;
        add_user(&db, "u1").await;
        let id = create(&db, ChallengeKind::Mfa, Some("u1"), r#"{"a":1}"#).await.unwrap();
        assert_eq!(id.len(), 64);

        let c = get(&db, &id, ChallengeKind::Mfa).await.unwrap();
        assert_eq!(c.id, id);
        assert_eq!(c.user_id.as_deref(), Some("u1"));
        assert_eq!(c.kind, ChallengeKind::Mfa);
        assert_eq!(c.state_json, r#"{"a":1}"#);
        assert_eq!(c.attempts, 0);

        update_state(&db, &id, r#"{"a":2}"#).await.unwrap();
        let c = get(&db, &id, ChallengeKind::Mfa).await.unwrap();
        assert_eq!(c.state_json, r#"{"a":2}"#);

        consume(&db, &id).await.unwrap();
        assert_expired(get(&db, &id, ChallengeKind::Mfa).await);
    }

    #[tokio::test]
    async fn get_wrong_kind_is_expired() {
        let db = test_pool().await;
        let id = create(&db, ChallengeKind::PasskeyLogin, None, "{}").await.unwrap();
        assert_expired(get(&db, &id, ChallengeKind::Mfa).await);
        assert_expired(take(&db, &id, ChallengeKind::Mfa).await);
        // A wrong-kind take must not destroy the challenge.
        assert!(get(&db, &id, ChallengeKind::PasskeyLogin).await.is_ok());
    }

    #[tokio::test]
    async fn get_after_ttl_is_expired() {
        let db = test_pool().await;
        let id = create(&db, ChallengeKind::Enroll, None, "{}").await.unwrap();
        expire(&db, &id).await;
        assert_expired(get(&db, &id, ChallengeKind::Enroll).await);
        assert_expired(take(&db, &id, ChallengeKind::Enroll).await);
    }

    #[tokio::test]
    async fn row_at_max_attempts_is_unusable() {
        let db = test_pool().await;
        let id = create(&db, ChallengeKind::Mfa, None, "{}").await.unwrap();
        sqlx::query("UPDATE auth_challenges SET attempts = 5 WHERE id = ?")
            .bind(&id)
            .execute(&db)
            .await
            .unwrap();
        assert_expired(get(&db, &id, ChallengeKind::Mfa).await);
        assert_expired(take(&db, &id, ChallengeKind::Mfa).await);
    }

    #[tokio::test]
    async fn create_sets_expiry_about_300s_ahead() {
        let db = test_pool().await;
        let id = create(&db, ChallengeKind::Mfa, None, "{}").await.unwrap();
        let expires_at: String =
            sqlx::query_scalar("SELECT expires_at FROM auth_challenges WHERE id = ?")
                .bind(&id)
                .fetch_one(&db)
                .await
                .unwrap();
        let ttl = chrono::DateTime::parse_from_rfc3339(&expires_at)
            .unwrap()
            .signed_duration_since(Utc::now())
            .num_seconds();
        assert!((295..=305).contains(&ttl), "ttl was {ttl}s");
    }

    #[tokio::test]
    async fn take_is_single_use() {
        let db = test_pool().await;
        let id = create(&db, ChallengeKind::PasskeyRegister, None, "{}").await.unwrap();
        let c = take(&db, &id, ChallengeKind::PasskeyRegister).await.unwrap();
        assert_eq!(c.id, id);
        assert_expired(take(&db, &id, ChallengeKind::PasskeyRegister).await);
    }

    #[tokio::test]
    async fn fail_five_times_deletes() {
        let db = test_pool().await;
        let id = create(&db, ChallengeKind::Mfa, None, "{}").await.unwrap();
        for n in 1..5 {
            assert!(!fail(&db, &id).await.unwrap());
            assert_eq!(get(&db, &id, ChallengeKind::Mfa).await.unwrap().attempts, n);
        }
        assert!(fail(&db, &id).await.unwrap());
        assert_expired(get(&db, &id, ChallengeKind::Mfa).await);
        // Already gone (e.g. a concurrent guess): still reported as deleted.
        assert!(fail(&db, &id).await.unwrap());
    }

    #[tokio::test]
    async fn purge_expired_removes_only_expired() {
        let db = test_pool().await;
        let old = create(&db, ChallengeKind::Mfa, None, "{}").await.unwrap();
        let fresh = create(&db, ChallengeKind::Mfa, None, "{}").await.unwrap();
        expire(&db, &old).await;
        assert_eq!(purge_expired(&db).await.unwrap(), 1);
        assert!(get(&db, &fresh, ChallengeKind::Mfa).await.is_ok());
    }

    #[tokio::test]
    async fn find_step_up_matches_user_session_and_unverified() {
        let db = test_pool().await;
        add_user(&db, "u1").await;
        add_user(&db, "u2").await;
        let state = r#"{"session":"abc","verified":false}"#;
        let id = create(&db, ChallengeKind::StepUp, Some("u1"), state).await.unwrap();

        let found = find_step_up(&db, "u1", "abc").await.unwrap().unwrap();
        assert_eq!(found.id, id);
        assert_eq!(found.kind, ChallengeKind::StepUp);
        assert!(find_step_up(&db, "u2", "abc").await.unwrap().is_none());
        assert!(find_step_up(&db, "u1", "other").await.unwrap().is_none());

        update_state(&db, &id, r#"{"session":"abc","verified":true}"#).await.unwrap();
        assert!(find_step_up(&db, "u1", "abc").await.unwrap().is_none());

        update_state(&db, &id, state).await.unwrap();
        expire(&db, &id).await;
        assert!(find_step_up(&db, "u1", "abc").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn deleting_user_deletes_their_challenges() {
        let db = test_pool().await;
        add_user(&db, "u1").await;
        let id = create(&db, ChallengeKind::Mfa, Some("u1"), "{}").await.unwrap();
        sqlx::query("DELETE FROM users WHERE id = 'u1'").execute(&db).await.unwrap();
        assert_expired(get(&db, &id, ChallengeKind::Mfa).await);
    }

    #[test]
    fn mfa_cookie_attributes() {
        let cookie = mfa_cookie("abc", false);
        assert!(cookie.starts_with("bifrost_mfa=abc;"));
        for attr in ["Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=300"] {
            assert!(cookie.contains(attr), "missing {attr}: {cookie}");
        }
        assert!(!cookie.contains("Secure"));
        assert!(mfa_cookie("abc", true).contains("; Secure"));

        let cleared = clear_mfa_cookie(true);
        assert!(cleared.starts_with("bifrost_mfa=;"));
        assert!(cleared.contains("Max-Age=0") && cleared.contains("; Secure"));
        assert!(!clear_mfa_cookie(false).contains("Secure"));
    }

    #[test]
    fn mfa_from_headers_reads_only_the_mfa_cookie() {
        let mut headers = HeaderMap::new();
        assert_eq!(mfa_from_headers(&headers), None);
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer abc"));
        headers.insert(header::COOKIE, HeaderValue::from_static("bifrost_session=s"));
        assert_eq!(mfa_from_headers(&headers), None);
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("bifrost_session=s; bifrost_mfa=m1"),
        );
        assert_eq!(mfa_from_headers(&headers).as_deref(), Some("m1"));
    }
}
