//! Who must have a second factor, and how factors are taken away again: the
//! per-role requirement flags and the reset used by admins and the CLI.

use anyhow::{anyhow, Result};
use chrono::Utc;
use sqlx::SqlitePool;

use super::totp;
use crate::models::auth::{Role, UserInfo};

/// Error of an admin action by an admin who has no second factor.
pub const NOT_ENROLLED: &str = "enable 2FA on your own account first";
/// Error when removing a factor would leave none while 2FA is required.
pub const STILL_REQUIRED: &str = "2FA is required; add another method first";

/// `server_config` key of the requirement for guests, or for admins and users.
/// Not editable through the general config screen.
fn flag_key(guests: bool) -> &'static str {
    if guests {
        "require_2fa_guests"
    } else {
        "require_2fa"
    }
}

/// SQL condition: 2FA is required for `role`. Evaluated inside the statement
/// that uses it, so a removal and a concurrent change of the flag cannot
/// interleave.
pub(crate) fn required_condition(role: Role) -> String {
    // The key is one of two constants, never user input.
    format!(
        "EXISTS (SELECT 1 FROM server_config WHERE key = '{}' AND value = 'true')",
        flag_key(role == Role::Guest)
    )
}

/// Whether users of `role` must have a second factor.
pub async fn required_for(pool: &SqlitePool, role: Role) -> Result<bool> {
    // Not `config::db_get`: a failed read must not mean "not required".
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM server_config WHERE key = ?")
        .bind(flag_key(role == Role::Guest))
        .fetch_optional(pool)
        .await?;
    Ok(value.as_deref() == Some("true"))
}

/// Turns the requirement on or off for guests, or for admins and users.
/// Turning it on signs out everybody it affects who has no factor yet.
///
/// The caller checks that `actor` is an admin.
pub async fn set_required(pool: &SqlitePool, actor: &UserInfo, guests: bool, on: bool) -> Result<()> {
    if !totp::has_any_factor(pool, &actor.id).await? {
        return Err(anyhow!(NOT_ENROLLED));
    }
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO server_config (key, value, updated_at) VALUES (?, ?, ?) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(flag_key(guests))
    .bind(on.to_string())
    .bind(Utc::now().to_rfc3339())
    .execute(&mut *tx)
    .await?;
    if on {
        sqlx::query(&format!(
            "DELETE FROM user_sessions WHERE user_id IN ( \
               SELECT id FROM users u WHERE (u.role = 'GUEST') = ? AND NOT {})",
            totp::HAS_FACTOR
        ))
        .bind(guests)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// An admin removes another user's factors and signs them out.
///
/// The caller checks that `actor_id` is an admin.
pub async fn reset_user(pool: &SqlitePool, actor_id: &str, user_id: &str) -> Result<()> {
    if actor_id == user_id {
        return Err(anyhow!("cannot reset your own 2FA"));
    }
    if !totp::has_any_factor(pool, actor_id).await? {
        return Err(anyhow!(NOT_ENROLLED));
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = ?)")
        .bind(user_id)
        .fetch_one(pool)
        .await?;
    if !exists {
        return Err(anyhow!("user not found"));
    }
    remove_factors(pool, user_id).await
}

/// [`reset_user`] for the command line, where there is no actor.
pub async fn reset_by_email(pool: &SqlitePool, email: &str) -> Result<()> {
    let user_id: String = sqlx::query_scalar("SELECT id FROM users WHERE lower(email) = lower(?)")
        .bind(email.trim())
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| anyhow!("user not found"))?;
    remove_factors(pool, &user_id).await
}

/// Deletes factors, recovery codes, pending challenges and sessions at once.
async fn remove_factors(pool: &SqlitePool, user_id: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    for sql in [
        "DELETE FROM user_totp WHERE user_id = ?",
        "DELETE FROM passkeys WHERE user_id = ?",
        "DELETE FROM recovery_codes WHERE user_id = ?",
        "DELETE FROM auth_challenges WHERE user_id = ?",
        "DELETE FROM user_sessions WHERE user_id = ?",
    ] {
        sqlx::query(sql).bind(user_id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Whether the user may remove one of their factors: not if the role requires
/// 2FA and it is the only one left. A pre-check for a clear answer before a
/// step-up is spent; the removal itself re-checks atomically
/// (`totp::disable`, `passkeys::remove`).
pub async fn can_remove_factor(pool: &SqlitePool, user_id: &str, role: Role) -> Result<bool> {
    if !required_for(pool, role).await? {
        return Ok(true);
    }
    let factors: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM user_totp WHERE user_id = ?1 AND confirmed_at IS NOT NULL) \
              + (SELECT COUNT(*) FROM passkeys WHERE user_id = ?1)",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    Ok(factors > 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{
        auth,
        challenges::{self, ChallengeKind},
        config,
        db::test_pool,
    };

    const NOT_ENROLLED: &str = "enable 2FA on your own account first";

    async fn add_user(db: &SqlitePool, id: &str, role: Role) -> UserInfo {
        let email = format!("{id}@example.com");
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, role, created_at, updated_at) \
             VALUES (?, ?, 'x', ?, 'now', 'now')",
        )
        .bind(id)
        .bind(&email)
        .bind(role.as_str())
        .execute(db)
        .await
        .unwrap();
        UserInfo { id: id.into(), email, role }
    }

    async fn add_totp(db: &SqlitePool, user_id: &str) {
        sqlx::query("INSERT INTO user_totp (user_id, secret, confirmed_at) VALUES (?, 's', 'now')")
            .bind(user_id)
            .execute(db)
            .await
            .unwrap();
    }

    async fn add_passkey(db: &SqlitePool, user_id: &str, id: &str) {
        sqlx::query(
            "INSERT INTO passkeys (id, user_id, name, passkey_json, created_at) \
             VALUES (?, ?, 'key', '{}', 'now')",
        )
        .bind(id)
        .bind(user_id)
        .execute(db)
        .await
        .unwrap();
    }

    async fn add_session(db: &SqlitePool, user_id: &str) {
        sqlx::query(
            "INSERT INTO user_sessions (token, user_id, created_at, expires_at) \
             VALUES (?, ?, 'now', '9999')",
        )
        .bind(format!("session-{user_id}"))
        .bind(user_id)
        .execute(db)
        .await
        .unwrap();
    }

    async fn count(db: &SqlitePool, table: &str, user_id: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE user_id = ?"))
            .bind(user_id)
            .fetch_one(db)
            .await
            .unwrap()
    }

    /// An admin with a factor, as required to change anything.
    async fn enrolled_admin(db: &SqlitePool) -> UserInfo {
        let admin = add_user(db, "admin", Role::Admin).await;
        add_totp(db, "admin").await;
        admin
    }

    /// Every kind of row a reset has to remove.
    async fn add_everything(db: &SqlitePool, user_id: &str) {
        add_totp(db, user_id).await;
        add_passkey(db, user_id, &format!("pk-{user_id}")).await;
        sqlx::query("INSERT INTO recovery_codes (id, user_id, code_hash) VALUES (?, ?, 'h')")
            .bind(format!("rc-{user_id}"))
            .bind(user_id)
            .execute(db)
            .await
            .unwrap();
        challenges::create(db, ChallengeKind::Mfa, Some(user_id), "{}")
            .await
            .unwrap();
        add_session(db, user_id).await;
    }

    const RESET_TABLES: [&str; 5] = [
        "user_totp",
        "passkeys",
        "recovery_codes",
        "auth_challenges",
        "user_sessions",
    ];

    async fn assert_rows(db: &SqlitePool, user_id: &str, expected: i64) {
        for table in RESET_TABLES {
            assert_eq!(count(db, table, user_id).await, expected, "{table} of {user_id}");
        }
    }

    #[tokio::test]
    async fn nothing_is_required_by_default() {
        let db = test_pool().await;
        for role in [Role::Admin, Role::User, Role::Guest] {
            assert!(!required_for(&db, role).await.unwrap());
        }
    }

    #[tokio::test]
    async fn guest_flag_is_independent() {
        let db = test_pool().await;
        let admin = enrolled_admin(&db).await;
        set_required(&db, &admin, true, true).await.unwrap();
        assert!(required_for(&db, Role::Guest).await.unwrap());
        assert!(!required_for(&db, Role::User).await.unwrap());
        assert!(!required_for(&db, Role::Admin).await.unwrap());
        assert_eq!(config::db_get(&db, "require_2fa_guests").await.as_deref(), Some("true"));

        set_required(&db, &admin, false, true).await.unwrap();
        set_required(&db, &admin, true, false).await.unwrap();
        assert!(!required_for(&db, Role::Guest).await.unwrap());
        assert!(required_for(&db, Role::User).await.unwrap());
        assert!(required_for(&db, Role::Admin).await.unwrap());
        assert_eq!(config::db_get(&db, "require_2fa").await.as_deref(), Some("true"));
        assert_eq!(config::db_get(&db, "require_2fa_guests").await.as_deref(), Some("false"));
    }

    #[tokio::test]
    async fn enabling_without_own_factor_is_refused() {
        let db = test_pool().await;
        let admin = add_user(&db, "admin", Role::Admin).await;
        add_user(&db, "u1", Role::User).await;
        add_session(&db, "u1").await;
        for on in [true, false] {
            let err = set_required(&db, &admin, false, on).await.unwrap_err();
            assert_eq!(err.to_string(), NOT_ENROLLED);
        }
        assert_eq!(config::db_get(&db, "require_2fa").await, None);
        assert_eq!(count(&db, "user_sessions", "u1").await, 1);
    }

    #[tokio::test]
    async fn enabling_revokes_sessions_of_unenrolled_only() {
        let db = test_pool().await;
        let admin = enrolled_admin(&db).await;
        for (id, role) in [
            ("totp", Role::User),
            ("passkey", Role::User),
            ("bare", Role::User),
            ("bare-admin", Role::Admin),
            ("guest", Role::Guest),
        ] {
            add_user(&db, id, role).await;
            add_session(&db, id).await;
        }
        add_totp(&db, "totp").await;
        add_passkey(&db, "passkey", "pk").await;
        // A TOTP that was never confirmed is no factor.
        sqlx::query("INSERT INTO user_totp (user_id, secret) VALUES ('bare', 's')")
            .execute(&db)
            .await
            .unwrap();

        // Turning it off revokes nothing.
        set_required(&db, &admin, false, false).await.unwrap();
        assert_eq!(count(&db, "user_sessions", "bare").await, 1);

        set_required(&db, &admin, false, true).await.unwrap();
        for (id, sessions) in [("totp", 1), ("passkey", 1), ("bare", 0), ("bare-admin", 0), ("guest", 1)] {
            assert_eq!(count(&db, "user_sessions", id).await, sessions, "{id}");
        }

        set_required(&db, &admin, true, true).await.unwrap();
        assert_eq!(count(&db, "user_sessions", "guest").await, 0);
    }

    #[tokio::test]
    async fn reset_clears_factors_and_sessions() {
        let db = test_pool().await;
        let admin = enrolled_admin(&db).await;
        add_session(&db, "admin").await;
        for id in ["u1", "u2"] {
            add_user(&db, id, Role::User).await;
            add_everything(&db, id).await;
        }
        reset_user(&db, &admin.id, "u1").await.unwrap();
        assert_rows(&db, "u1", 0).await;
        assert_rows(&db, "u2", 1).await;
        assert_eq!(count(&db, "user_sessions", "admin").await, 1);
    }

    #[tokio::test]
    async fn reset_self_is_refused() {
        let db = test_pool().await;
        let admin = add_user(&db, "admin", Role::Admin).await;
        add_everything(&db, &admin.id).await;
        let err = reset_user(&db, &admin.id, &admin.id).await.unwrap_err();
        assert_eq!(err.to_string(), "cannot reset your own 2FA");
        assert_rows(&db, "admin", 1).await;
    }

    #[tokio::test]
    async fn reset_without_own_factor_is_refused() {
        let db = test_pool().await;
        add_user(&db, "admin", Role::Admin).await;
        add_user(&db, "u1", Role::User).await;
        add_everything(&db, "u1").await;
        let err = reset_user(&db, "admin", "u1").await.unwrap_err();
        assert_eq!(err.to_string(), NOT_ENROLLED);
        assert_rows(&db, "u1", 1).await;
    }

    #[tokio::test]
    async fn reset_of_unknown_user_is_an_error() {
        let db = test_pool().await;
        let admin = enrolled_admin(&db).await;
        let err = reset_user(&db, &admin.id, "nobody").await.unwrap_err();
        assert_eq!(err.to_string(), "user not found");
        let err = reset_by_email(&db, "nobody@example.com").await.unwrap_err();
        assert_eq!(err.to_string(), "user not found");
    }

    #[tokio::test]
    async fn reset_by_email_ignores_case_and_spaces() {
        let db = test_pool().await;
        add_user(&db, "u1", Role::Admin).await;
        add_everything(&db, "u1").await;
        reset_by_email(&db, " U1@Example.COM ").await.unwrap();
        assert_rows(&db, "u1", 0).await;
    }

    #[tokio::test]
    async fn last_factor_cannot_be_removed_when_required() {
        let db = test_pool().await;
        let admin = enrolled_admin(&db).await;
        add_user(&db, "u1", Role::User).await;
        add_totp(&db, "u1").await;
        assert!(can_remove_factor(&db, "u1", Role::User).await.unwrap());

        set_required(&db, &admin, false, true).await.unwrap();
        assert!(!can_remove_factor(&db, "u1", Role::User).await.unwrap());
        // Guests have their own flag.
        assert!(can_remove_factor(&db, "u1", Role::Guest).await.unwrap());

        add_passkey(&db, "u1", "pk1").await;
        assert!(can_remove_factor(&db, "u1", Role::User).await.unwrap());

        sqlx::query("DELETE FROM user_totp WHERE user_id = 'u1'")
            .execute(&db)
            .await
            .unwrap();
        assert!(!can_remove_factor(&db, "u1", Role::User).await.unwrap());
        add_passkey(&db, "u1", "pk2").await;
        assert!(can_remove_factor(&db, "u1", Role::User).await.unwrap());
    }

    #[tokio::test]
    async fn pending_challenge_dies_with_reset() {
        let db = test_pool().await;
        let admin = enrolled_admin(&db).await;
        for id in ["u1", "u2"] {
            add_user(&db, id, Role::User).await;
        }
        let reset = challenges::create(&db, ChallengeKind::Mfa, Some("u1"), "{}")
            .await
            .unwrap();
        let deleted = challenges::create(&db, ChallengeKind::Mfa, Some("u2"), "{}")
            .await
            .unwrap();

        reset_user(&db, &admin.id, "u1").await.unwrap();
        assert!(challenges::take(&db, &reset, ChallengeKind::Mfa).await.is_err());

        auth::delete_user(&db, &admin.id, "u2").await.unwrap();
        assert!(challenges::take(&db, &deleted, ChallengeKind::Mfa).await.is_err());
    }
}
