//! TOTP (RFC 6238) as a second factor, its recovery codes, and the question
//! "does this user have any second factor?".
//!
//! Parameters are the ones every authenticator app (1Password included)
//! assumes: SHA-1, 6 digits, 30 s period, one step of clock skew each way.

use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use rand::{rngs::OsRng, Rng};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqliteConnection, SqlitePool};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use super::mfa_policy;
use crate::models::Role;

// "Has a second factor" is written once, here, as SQL conditions on a
// `users u` row; every query that asks it (login, session issue, the
// requirement switch) uses these.
macro_rules! has_totp_sql {
    () => {
        "EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL)"
    };
}
macro_rules! has_passkey_sql {
    () => {
        "EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = u.id)"
    };
}
/// SQL condition on `users u`: a confirmed TOTP.
pub(crate) const HAS_TOTP: &str = has_totp_sql!();
/// SQL condition on `users u`: at least one passkey.
pub(crate) const HAS_PASSKEY: &str = has_passkey_sql!();
/// SQL condition on `users u`: a confirmed TOTP or a passkey.
pub(crate) const HAS_FACTOR: &str = concat!("(", has_totp_sql!(), " OR ", has_passkey_sql!(), ")");

/// Seconds a code is valid for.
const PERIOD: u64 = 30;
/// Wrong codes after which the user's TOTP is locked.
const MAX_FAILURES: i64 = 5;
/// How long that lock lasts.
const LOCK_SECS: i64 = 15 * 60;
const RECOVERY_CODES: usize = 10;
/// Lowercase base32 without `l`, which reads as `1`.
const RECOVERY_ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwxyz234567";

/// What the user needs to add the account to an authenticator app.
pub struct TotpEnrollment {
    pub secret_base32: String,
    pub otpauth_url: String,
    /// PNG of the QR code of `otpauth_url`.
    pub qr_png_base64: String,
}

/// Starts (or restarts) an enrolment: stores a fresh unconfirmed secret,
/// bound to `binding` (SHA-256 of the session token, or of the `Enroll`
/// challenge id): only [`confirm`] with the same binding turns it on.
/// Fails with `"totp already enabled"` once a secret has been confirmed.
pub async fn begin(pool: &SqlitePool, user_id: &str, email: &str, binding: &str) -> Result<TotpEnrollment> {
    let secret = Secret::generate_secret();
    let bytes = secret
        .to_bytes()
        .map_err(|e| anyhow!("totp secret: {e:?}"))?;
    let secret_base32 = secret.to_encoded().to_string();
    let totp = build(bytes, email)?;
    let qr_png_base64 = totp.get_qr_base64().map_err(|e| anyhow!("totp qr: {e}"))?;

    let stored = sqlx::query(
        "INSERT INTO user_totp (user_id, secret, pending_binding) VALUES (?, ?, ?) \
         ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret, \
           pending_binding = excluded.pending_binding \
         WHERE confirmed_at IS NULL",
    )
    .bind(user_id)
    .bind(&secret_base32)
    .bind(binding)
    .execute(pool)
    .await?;
    if stored.rows_affected() == 0 {
        return Err(anyhow!("totp already enabled"));
    }
    Ok(TotpEnrollment {
        otpauth_url: totp.get_url(),
        secret_base32,
        qr_png_base64,
    })
}

/// Turns the pending secret on, given a current code from it and the
/// binding [`begin`] stored. Returns the new recovery codes, or nothing if the
/// user still has unused ones.
pub async fn confirm(pool: &SqlitePool, user_id: &str, code: &str, binding: &str) -> Result<Vec<String>> {
    let secret: String = sqlx::query_scalar(
        "SELECT secret FROM user_totp \
         WHERE user_id = ? AND confirmed_at IS NULL AND pending_binding = ?",
    )
    .bind(user_id)
    .bind(binding)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| anyhow!("no totp enrollment pending"))?;
    let now = Utc::now();
    let step = matching_step(&secret, code, now.timestamp() as u64)?
        .ok_or_else(|| anyhow!("invalid code"))?;

    let mut tx = pool.begin().await?;
    // Matching on the secret: a concurrent `begin` must not get this code's
    // approval for a secret it was not generated from.
    let updated = sqlx::query(
        "UPDATE user_totp SET confirmed_at = ?, last_step = ?, failed = 0, locked_until = NULL, \
           pending_binding = NULL \
         WHERE user_id = ? AND secret = ? AND confirmed_at IS NULL",
    )
    .bind(now.to_rfc3339())
    .bind(step)
    .bind(user_id)
    .bind(&secret)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(anyhow!("no totp enrollment pending"));
    }
    let unused: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    let codes = if unused == 0 {
        replace_recovery_codes(&mut tx, user_id).await?
    } else {
        Vec::new()
    };
    tx.commit().await?;
    Ok(codes)
}

/// Checks a code of a confirmed TOTP at `now_unix`; each code works once.
/// Fails with `"too many attempts"` while the user is locked out.
pub async fn verify(pool: &SqlitePool, user_id: &str, code: &str, now_unix: u64) -> Result<bool> {
    let now = rfc3339(now_unix as i64)?;
    let locked_until = rfc3339(now_unix as i64 + LOCK_SECS)?;
    // The attempt is counted as a miss before the code is looked at, so that
    // parallel guesses cannot all slip past the limit; a hit resets the count.
    let row = sqlx::query(
        "UPDATE user_totp SET \
           failed = CASE WHEN failed + 1 >= ?1 THEN 0 ELSE failed + 1 END, \
           locked_until = CASE WHEN failed + 1 >= ?1 THEN ?2 END \
         WHERE user_id = ?3 AND confirmed_at IS NOT NULL \
           AND (locked_until IS NULL OR locked_until <= ?4) \
         RETURNING secret",
    )
    .bind(MAX_FAILURES)
    .bind(locked_until)
    .bind(user_id)
    .bind(now)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        // No row: either there is no confirmed TOTP, or it is locked.
        return if is_enabled(pool, user_id).await? {
            Err(anyhow!("too many attempts"))
        } else {
            Ok(false)
        };
    };

    let secret: String = row.try_get("secret")?;
    let Some(step) = matching_step(&secret, code, now_unix)? else {
        return Ok(false);
    };
    // `last_step < ?` makes a code single-use, also between concurrent calls.
    let accepted = sqlx::query(
        "UPDATE user_totp SET last_step = ?1, failed = 0, locked_until = NULL \
         WHERE user_id = ?2 AND last_step < ?1 AND secret = ?3 AND confirmed_at IS NOT NULL",
    )
    .bind(step)
    .bind(user_id)
    .bind(&secret)
    .execute(pool)
    .await?;
    Ok(accepted.rows_affected() == 1)
}

/// Whether `code` is one the user's confirmed TOTP already accepted (its step
/// is at or below `last_step`) and no unused step around `now_unix` matches
/// it. Not an attempt: nothing is counted. For the "wait for the next code"
/// message, so a code reused right after login is not reported as wrong.
pub async fn is_used_code(pool: &SqlitePool, user_id: &str, code: &str, now_unix: u64) -> Result<bool> {
    let row: Option<(String, i64)> = sqlx::query_as(
        "SELECT secret, last_step FROM user_totp WHERE user_id = ? AND confirmed_at IS NOT NULL",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    let Some((secret, last_step)) = row else {
        return Ok(false);
    };
    let steps = matching_steps(&secret, code, now_unix)?;
    Ok(!steps.is_empty() && steps.iter().all(|step| *step <= last_step))
}

/// Uses up a recovery code; case and whitespace do not matter.
pub async fn use_recovery_code(pool: &SqlitePool, user_id: &str, code: &str) -> Result<bool> {
    let normalized: String = code
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let used = sqlx::query(
        "UPDATE recovery_codes SET used_at = ? \
         WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
    )
    .bind(Utc::now().to_rfc3339())
    .bind(user_id)
    .bind(hash_code(&normalized))
    .execute(pool)
    .await?;
    Ok(used.rows_affected() > 0)
}

/// Replaces all recovery codes; the plaintext is returned once and never stored.
pub async fn regenerate_recovery_codes(pool: &SqlitePool, user_id: &str) -> Result<Vec<String>> {
    let mut tx = pool.begin().await?;
    let codes = replace_recovery_codes(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(codes)
}

/// Removes the user's confirmed TOTP; recovery codes and passkeys stay.
/// Refused with `"2FA is required; add another method first"` when the
/// user's role requires 2FA and it is their only factor (checked in the
/// DELETE itself, so two concurrent removals cannot both pass), and with
/// `"totp not enabled"` when there is none.
pub async fn disable(pool: &SqlitePool, user_id: &str, role: Role) -> Result<()> {
    let removed = sqlx::query(&format!(
        "DELETE FROM user_totp WHERE user_id = ?1 AND confirmed_at IS NOT NULL \
           AND (NOT {required} OR EXISTS (SELECT 1 FROM passkeys WHERE user_id = ?1))",
        required = mfa_policy::required_condition(role),
    ))
    .bind(user_id)
    .execute(pool)
    .await?;
    if removed.rows_affected() == 0 {
        return Err(if is_enabled(pool, user_id).await? {
            anyhow!(mfa_policy::STILL_REQUIRED)
        } else {
            anyhow!("totp not enabled")
        });
    }
    Ok(())
}

/// Whether the user has a confirmed TOTP.
pub async fn is_enabled(pool: &SqlitePool, user_id: &str) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = ? AND confirmed_at IS NOT NULL)",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?)
}

/// Whether the user has a confirmed TOTP or at least one passkey.
pub async fn has_any_factor(pool: &SqlitePool, user_id: &str) -> Result<bool> {
    let found: Option<bool> =
        sqlx::query_scalar(&format!("SELECT {HAS_FACTOR} FROM users u WHERE u.id = ?"))
            .bind(user_id)
            .fetch_optional(pool)
            .await?;
    Ok(found.unwrap_or(false))
}

fn build(secret: Vec<u8>, account: &str) -> Result<TOTP> {
    TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        PERIOD,
        secret,
        Some("Bifrost".into()),
        account.into(),
    )
    .map_err(|e| anyhow!("totp: {e}"))
}

/// The time step, within one of `now_unix`'s, whose code is `code`.
fn matching_step(secret_base32: &str, code: &str, now_unix: u64) -> Result<Option<i64>> {
    Ok(matching_steps(secret_base32, code, now_unix)?.first().copied())
}

/// Every time step, within one of `now_unix`'s, whose code is `code`.
fn matching_steps(secret_base32: &str, code: &str, now_unix: u64) -> Result<Vec<i64>> {
    let secret = Secret::Encoded(secret_base32.into())
        .to_bytes()
        .map_err(|e| anyhow!("totp secret: {e:?}"))?;
    // The account name is not part of the code.
    let totp = build(secret, "")?;
    let code = code.trim();
    let current = now_unix / PERIOD;
    Ok((current.saturating_sub(1)..=current + 1)
        .filter(|step| totp.generate(step * PERIOD) == code)
        .map(|step| step as i64)
        .collect())
}

/// `unix` in the format timestamps are stored (and compared) in.
fn rfc3339(unix: i64) -> Result<String> {
    Ok(DateTime::from_timestamp(unix, 0)
        .ok_or_else(|| anyhow!("timestamp out of range"))?
        .to_rfc3339())
}

async fn replace_recovery_codes(db: &mut SqliteConnection, user_id: &str) -> Result<Vec<String>> {
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *db)
        .await?;
    let mut codes = Vec::with_capacity(RECOVERY_CODES);
    for _ in 0..RECOVERY_CODES {
        let code = new_recovery_code();
        sqlx::query("INSERT INTO recovery_codes (id, user_id, code_hash) VALUES (?, ?, ?)")
            .bind(Uuid::new_v4().to_string())
            .bind(user_id)
            .bind(hash_code(&code))
            .execute(&mut *db)
            .await?;
        codes.push(code);
    }
    Ok(codes)
}

/// A random `xxxxx-xxxxx` code (about 50 bits).
fn new_recovery_code() -> String {
    let mut code: String = (0..10)
        .map(|_| RECOVERY_ALPHABET[OsRng.gen_range(0..RECOVERY_ALPHABET.len())] as char)
        .collect();
    code.insert(5, '-');
    code
}

fn hash_code(code: &str) -> String {
    Sha256::digest(code.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Role;
    use crate::server::db::test_pool;

    /// Binding of the pending enrolments in these tests.
    const BIND: &str = "b";

    /// A fixed instant, aligned to the start of a step.
    const NOW: u64 = 1_800_000_000;

    async fn db_with_user() -> SqlitePool {
        let db = test_pool().await;
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, role, created_at, updated_at) \
             VALUES ('u1', 'u1@example.com', 'x', 'USER', 'now', 'now')",
        )
        .execute(&db)
        .await
        .unwrap();
        db
    }

    fn code_at(secret_base32: &str, at: u64) -> String {
        let secret = Secret::Encoded(secret_base32.into()).to_bytes().unwrap();
        TOTP::new(Algorithm::SHA1, 6, 1, 30, secret, None, "a".into())
            .unwrap()
            .generate(at)
    }

    /// A six-digit code that none of the accepted steps around `at` produces.
    fn wrong_code(secret_base32: &str, at: u64) -> String {
        let valid = [at - 30, at, at + 30].map(|t| code_at(secret_base32, t));
        (0..10)
            .map(|d| d.to_string().repeat(6))
            .find(|c| !valid.contains(c))
            .unwrap()
    }

    /// A confirmed TOTP whose `last_step` is rewound, so codes around [`NOW`]
    /// are all still unused.
    async fn enrolled(db: &SqlitePool) -> String {
        let secret = begin(db, "u1", "u1@example.com", BIND)
            .await
            .unwrap()
            .secret_base32;
        let now = Utc::now().timestamp() as u64;
        confirm(db, "u1", &code_at(&secret, now), BIND).await.unwrap();
        sqlx::query("UPDATE user_totp SET last_step = 0")
            .execute(db)
            .await
            .unwrap();
        secret
    }

    fn assert_format(code: &str) {
        let ok = code.len() == 11
            && code.char_indices().all(|(i, c)| match i {
                5 => c == '-',
                _ => matches!(c, 'a'..='k' | 'm'..='z' | '2'..='7'),
            });
        assert!(ok, "bad recovery code {code:?}");
    }

    #[tokio::test]
    async fn otpauth_url_has_issuer_and_label() {
        let db = db_with_user().await;
        let e = begin(&db, "u1", "u1@example.com", BIND).await.unwrap();
        assert!(
            e.otpauth_url.starts_with("otpauth://totp/"),
            "{}",
            e.otpauth_url
        );
        assert!(e.otpauth_url.contains("issuer=Bifrost"));
        assert!(e
            .otpauth_url
            .contains(&format!("secret={}", e.secret_base32)));
        // Base64 of the PNG signature.
        assert!(e.qr_png_base64.starts_with("iVBORw0KGgo"));
    }

    #[tokio::test]
    async fn begin_replaces_pending_and_refuses_when_confirmed() {
        let db = db_with_user().await;
        let first = begin(&db, "u1", "u1@example.com", BIND)
            .await
            .unwrap()
            .secret_base32;
        let second = enrolled(&db).await;
        assert_ne!(first, second);
        let again = begin(&db, "u1", "u1@example.com", BIND).await;
        assert_eq!(again.err().unwrap().to_string(), "totp already enabled");
        assert!(verify(&db, "u1", &code_at(&second, NOW), NOW)
            .await
            .unwrap());
    }

    /// The secret or its confirmation changes between the read of `verify` and
    /// its accepting UPDATE (a trigger on the attempt count stands in for the
    /// concurrent request): the code must not be accepted.
    #[tokio::test]
    async fn verify_refuses_a_totp_changed_under_it() {
        for change in ["secret = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'", "confirmed_at = NULL"] {
            let db = db_with_user().await;
            let secret = enrolled(&db).await;
            sqlx::query(&format!(
                "CREATE TRIGGER swap AFTER UPDATE OF failed ON user_totp \
                 WHEN NEW.failed = OLD.failed + 1 \
                 BEGIN UPDATE user_totp SET {change} WHERE user_id = NEW.user_id; END"
            ))
            .execute(&db)
            .await
            .unwrap();
            assert!(!verify(&db, "u1", &code_at(&secret, NOW), NOW).await.unwrap(), "{change}");
        }
    }

    #[tokio::test]
    async fn unconfirmed_totp_does_not_verify() {
        let db = db_with_user().await;
        let secret = begin(&db, "u1", "u1@example.com", BIND)
            .await
            .unwrap()
            .secret_base32;
        assert!(!verify(&db, "u1", &code_at(&secret, NOW), NOW)
            .await
            .unwrap());
        assert!(!is_enabled(&db, "u1").await.unwrap());
        assert!(!has_any_factor(&db, "u1").await.unwrap());
    }

    #[tokio::test]
    async fn confirm_needs_the_binding_of_begin() {
        let db = db_with_user().await;
        let secret = begin(&db, "u1", "u1@example.com", "session-a")
            .await
            .unwrap()
            .secret_base32;
        let now = Utc::now().timestamp() as u64;
        let err = confirm(&db, "u1", &code_at(&secret, now), "session-b").await.unwrap_err();
        assert_eq!(err.to_string(), "no totp enrollment pending");
        assert!(!is_enabled(&db, "u1").await.unwrap());
        confirm(&db, "u1", &code_at(&secret, now), "session-a").await.unwrap();
    }

    #[tokio::test]
    async fn wrong_code_does_not_confirm() {
        let db = db_with_user().await;
        let secret = begin(&db, "u1", "u1@example.com", BIND)
            .await
            .unwrap()
            .secret_base32;
        let now = Utc::now().timestamp() as u64;
        let err = confirm(&db, "u1", &wrong_code(&secret, now), BIND)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "invalid code");
        assert!(!is_enabled(&db, "u1").await.unwrap());
    }

    #[tokio::test]
    async fn confirmation_code_cannot_be_replayed() {
        let db = db_with_user().await;
        let secret = begin(&db, "u1", "u1@example.com", BIND)
            .await
            .unwrap()
            .secret_base32;
        let now = Utc::now().timestamp() as u64;
        let code = code_at(&secret, now);
        confirm(&db, "u1", &code, BIND).await.unwrap();
        assert!(!verify(&db, "u1", &code, now).await.unwrap());
    }

    #[tokio::test]
    async fn verify_accepts_current_and_adjacent_steps() {
        for at in [NOW - 30, NOW, NOW + 30] {
            let db = db_with_user().await;
            let secret = enrolled(&db).await;
            assert!(
                verify(&db, "u1", &code_at(&secret, at), NOW).await.unwrap(),
                "{at}"
            );
        }
        let db = db_with_user().await;
        let secret = enrolled(&db).await;
        assert!(!verify(&db, "u1", &code_at(&secret, NOW - 90), NOW)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn same_code_twice_is_rejected() {
        let db = db_with_user().await;
        let code = code_at(&enrolled(&db).await, NOW);
        assert!(verify(&db, "u1", &code, NOW).await.unwrap());
        assert!(!verify(&db, "u1", &code, NOW).await.unwrap());
    }

    #[tokio::test]
    async fn concurrent_same_code_only_one_wins() {
        let db = db_with_user().await;
        let code = code_at(&enrolled(&db).await, NOW);
        let (a, b) = tokio::join!(verify(&db, "u1", &code, NOW), verify(&db, "u1", &code, NOW));
        assert!(a.unwrap() ^ b.unwrap());
    }

    #[tokio::test]
    async fn five_misses_lock_totp_for_user() {
        let db = db_with_user().await;
        let secret = enrolled(&db).await;
        let bad = wrong_code(&secret, NOW);
        for _ in 0..5 {
            assert!(!verify(&db, "u1", &bad, NOW).await.unwrap());
        }
        let good = code_at(&secret, NOW);
        for at in [NOW, NOW + 15 * 60 - 1] {
            let err = verify(&db, "u1", &good, at).await.unwrap_err();
            assert_eq!(err.to_string(), "too many attempts");
        }
        // Once the lock is over, there is a fresh budget of attempts.
        let later = NOW + 15 * 60;
        assert!(!verify(&db, "u1", &wrong_code(&secret, later), later)
            .await
            .unwrap());
        assert!(verify(&db, "u1", &code_at(&secret, later), later)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn a_hit_resets_the_miss_count() {
        let db = db_with_user().await;
        let secret = enrolled(&db).await;
        for at in [NOW, NOW + 60] {
            for _ in 0..4 {
                assert!(!verify(&db, "u1", &wrong_code(&secret, at), at)
                    .await
                    .unwrap());
            }
            assert!(verify(&db, "u1", &code_at(&secret, at), at).await.unwrap());
        }
    }

    #[tokio::test]
    async fn confirm_returns_ten_unique_codes_matching_format() {
        let db = db_with_user().await;
        let secret = begin(&db, "u1", "u1@example.com", BIND)
            .await
            .unwrap()
            .secret_base32;
        let now = Utc::now().timestamp() as u64;
        let codes = confirm(&db, "u1", &code_at(&secret, now), BIND).await.unwrap();
        assert_eq!(codes.len(), 10);
        codes.iter().for_each(|c| assert_format(c));
        let unique: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), 10);
        assert!(is_enabled(&db, "u1").await.unwrap());
        assert!(has_any_factor(&db, "u1").await.unwrap());
    }

    #[tokio::test]
    async fn confirm_keeps_unused_recovery_codes() {
        let db = db_with_user().await;
        let old = regenerate_recovery_codes(&db, "u1").await.unwrap();
        let secret = begin(&db, "u1", "u1@example.com", BIND)
            .await
            .unwrap()
            .secret_base32;
        let now = Utc::now().timestamp() as u64;
        assert!(confirm(&db, "u1", &code_at(&secret, now), BIND)
            .await
            .unwrap()
            .is_empty());
        assert!(use_recovery_code(&db, "u1", &old[0]).await.unwrap());
    }

    #[tokio::test]
    async fn recovery_code_is_single_use_and_case_insensitive() {
        let db = db_with_user().await;
        let codes = regenerate_recovery_codes(&db, "u1").await.unwrap();
        let typed = format!("  {} ", codes[0].to_uppercase().replace('-', " - "));
        assert!(!use_recovery_code(&db, "other", &typed).await.unwrap());
        assert!(use_recovery_code(&db, "u1", &typed).await.unwrap());
        assert!(!use_recovery_code(&db, "u1", &codes[0]).await.unwrap());
    }

    #[tokio::test]
    async fn regenerate_invalidates_old_codes() {
        let db = db_with_user().await;
        let old = regenerate_recovery_codes(&db, "u1").await.unwrap();
        let new = regenerate_recovery_codes(&db, "u1").await.unwrap();
        assert!(!use_recovery_code(&db, "u1", &old[0]).await.unwrap());
        assert!(use_recovery_code(&db, "u1", &new[0]).await.unwrap());
    }

    #[tokio::test]
    async fn stored_codes_are_hashed() {
        let db = db_with_user().await;
        let codes = regenerate_recovery_codes(&db, "u1").await.unwrap();
        let stored: Vec<String> = sqlx::query_scalar("SELECT code_hash FROM recovery_codes")
            .fetch_all(&db)
            .await
            .unwrap();
        assert_eq!(stored.len(), 10);
        for hash in &stored {
            assert!(hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()));
            assert!(!codes.contains(hash));
        }
        assert!(stored.contains(&hash_code(&codes[0])));
    }

    #[tokio::test]
    async fn used_code_is_recognised_without_counting_a_miss() {
        let db = db_with_user().await;
        let secret = enrolled(&db).await;
        let code = code_at(&secret, NOW);
        assert!(!is_used_code(&db, "u1", &code, NOW).await.unwrap(), "not used yet");
        assert!(verify(&db, "u1", &code, NOW).await.unwrap());
        for _ in 0..10 {
            assert!(is_used_code(&db, "u1", &code, NOW).await.unwrap());
        }
        let failed: i64 = sqlx::query_scalar("SELECT failed FROM user_totp WHERE user_id = 'u1'")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(failed, 0);
        // The next step's code is not used; a wrong code is not "used" either.
        assert!(!is_used_code(&db, "u1", &code_at(&secret, NOW + 30), NOW).await.unwrap());
        assert!(!is_used_code(&db, "u1", &wrong_code(&secret, NOW), NOW).await.unwrap());
        assert!(!is_used_code(&db, "nobody", &code, NOW).await.unwrap());
    }

    async fn require_for_users(db: &SqlitePool) {
        sqlx::query("INSERT INTO server_config (key, value, updated_at) VALUES ('require_2fa', 'true', 'now')")
            .execute(db)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn disable_refuses_the_last_required_factor() {
        let db = db_with_user().await;
        assert_eq!(
            disable(&db, "u1", Role::User).await.unwrap_err().to_string(),
            "totp not enabled"
        );
        enrolled(&db).await;
        require_for_users(&db).await;
        assert_eq!(
            disable(&db, "u1", Role::User).await.unwrap_err().to_string(),
            "2FA is required; add another method first"
        );
        assert!(is_enabled(&db, "u1").await.unwrap());
        // Guests are not covered by `require_2fa`.
        sqlx::query("UPDATE users SET role = 'GUEST' WHERE id = 'u1'").execute(&db).await.unwrap();
        disable(&db, "u1", Role::Guest).await.unwrap();
        assert!(!is_enabled(&db, "u1").await.unwrap());
    }

    #[tokio::test]
    async fn factor_sql_agrees_with_has_any_factor() {
        let db = db_with_user().await;
        let check = |db: SqlitePool| async move {
            let sql: bool = sqlx::query_scalar(&format!("SELECT {HAS_FACTOR} FROM users u WHERE u.id = 'u1'"))
                .fetch_one(&db)
                .await
                .unwrap();
            assert_eq!(sql, has_any_factor(&db, "u1").await.unwrap());
            sql
        };
        assert!(!check(db.clone()).await);
        begin(&db, "u1", "u1@example.com", BIND).await.unwrap();
        assert!(!check(db.clone()).await, "unconfirmed TOTP is no factor");
        sqlx::query("UPDATE user_totp SET confirmed_at = 'now'").execute(&db).await.unwrap();
        assert!(check(db.clone()).await);
        sqlx::query("DELETE FROM user_totp").execute(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO passkeys (id, user_id, name, passkey_json, created_at) \
             VALUES ('p1', 'u1', 'k', '{}', 'now')",
        )
        .execute(&db)
        .await
        .unwrap();
        assert!(check(db.clone()).await);
    }

    #[tokio::test]
    async fn disable_removes_totp_but_passkeys_still_count() {
        let db = db_with_user().await;
        enrolled(&db).await;
        disable(&db, "u1", Role::User).await.unwrap();
        assert!(!is_enabled(&db, "u1").await.unwrap());
        assert!(!has_any_factor(&db, "u1").await.unwrap());
        sqlx::query(
            "INSERT INTO passkeys (id, user_id, name, passkey_json, created_at) \
             VALUES ('p1', 'u1', 'k', '{}', 'now')",
        )
        .execute(&db)
        .await
        .unwrap();
        assert!(has_any_factor(&db, "u1").await.unwrap());
    }
}
