//! Authentication helpers: password hashing, admin seeding, login, and session
//! validation.
//!
//! All database access uses `sqlx::query(…)` (no compile-time macros) so the
//! crate builds without `DATABASE_URL` set at compile time.

use anyhow::{anyhow, Result};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use chrono::{Duration, Utc};
use sqlx::{Row, SqliteConnection, SqlitePool};
use uuid::Uuid;

use crate::models::auth::{LoginResponse, Role, UserInfo, UserSummary};

// ── Password hashing ──────────────────────────────────────────────────────────

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow!("password hashing failed: {e}"))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

// ── First-run seed ────────────────────────────────────────────────────────────

/// Creates an admin user with the given `email` if the `users` table is empty.
///
/// If `password` is `None`, a random 16-character password is generated.
/// Credentials are printed to the log — change them immediately after the
/// first login.
pub async fn seed_admin_if_empty(
    pool: &SqlitePool,
    email: &str,
    password: Option<&str>,
) -> Result<()> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;

    if count > 0 {
        return Ok(());
    }

    let generated;
    let (password, was_generated) = match password {
        Some(p) => (p, false),
        None => {
            generated = random_password(20);
            (generated.as_str(), true)
        }
    };

    let hash = hash_password(password)?;
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO users (id, email, password_hash, role, created_at, updated_at)
         VALUES (?, ?, ?, 'ADMIN', ?, ?)",
    )
    .bind(&id)
    .bind(email)
    .bind(&hash)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    if was_generated {
        // Printed once, only when we invented it: the operator has no other way
        // to learn it. A password set via ADMIN_PASSWORD is never logged.
        tracing::warn!(
            "first-run admin created: email={email} password={password} \
             (change it under Settings → Account after logging in)"
        );
    } else {
        tracing::info!("first-run admin created: email={email} (password from config)");
    }

    Ok(())
}

fn random_password(len: usize) -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

// ── Login ─────────────────────────────────────────────────────────────────────

/// Session lifetime.
pub const SESSION_HOURS: i64 = 24;

/// Failed logins allowed per e-mail inside [`LOCKOUT_WINDOW`].
const MAX_FAILURES: u32 = 5;
const LOCKOUT_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Caps concurrent Argon2 runs so a login flood can't eat every CPU core.
static HASH_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

/// Recent failed attempts, keyed by lower-cased e-mail.
static FAILURES: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, (u32, std::time::Instant)>>> =
    std::sync::LazyLock::new(Default::default);

/// Hash of a random string: verified against when the e-mail is unknown so
/// both paths take the same time (no user enumeration by timing).
static DUMMY_HASH: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| hash_password(&random_password(24)).expect("dummy hash"));

/// The e-mail as typed, normalised the way failures are counted under.
pub(crate) fn email_key(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Lockout key: per (e-mail, client IP); the e-mail alone without an IP.
pub(crate) fn failure_key(email_key: &str, client_ip: Option<&str>) -> String {
    match client_ip {
        Some(ip) => format!("{email_key}|{ip}"),
        None => email_key.to_owned(),
    }
}

pub(crate) fn is_locked_out(key: &str) -> bool {
    let map = FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    matches!(map.get(key), Some((n, since)) if *n >= MAX_FAILURES && since.elapsed() < LOCKOUT_WINDOW)
}

pub(crate) fn record_failure(key: &str) {
    let mut map = FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    let entry = map.entry(key.to_owned()).or_insert((0, std::time::Instant::now()));
    if entry.1.elapsed() >= LOCKOUT_WINDOW {
        *entry = (0, std::time::Instant::now());
    }
    entry.0 += 1;
    // Keep the map bounded.
    if map.len() > 10_000 {
        map.retain(|_, (_, since)| since.elapsed() < LOCKOUT_WINDOW);
    }
}

pub(crate) fn clear_failures(key: &str) {
    FAILURES.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
}

// ── Per-IP login rate limit ───────────────────────────────────────────────────

/// Login attempts (successful or not) allowed per client IP in [`IP_WINDOW`].
pub const MAX_ATTEMPTS_PER_IP: usize = 5;
pub const IP_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// Sliding-window counter, kept in memory (the app runs as one replica).
pub struct RateLimiter {
    max: usize,
    window: std::time::Duration,
    hits: std::sync::Mutex<std::collections::HashMap<String, std::collections::VecDeque<std::time::Instant>>>,
}

impl RateLimiter {
    pub fn new(max: usize, window: std::time::Duration) -> Self {
        Self { max, window, hits: Default::default() }
    }

    /// Records an attempt by `key` at `now`; `false` once `key` already used
    /// up its `max` attempts inside the window (rejected attempts don't count).
    pub fn allow_at(&self, key: &str, now: std::time::Instant) -> bool {
        let mut map = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 10_000 {
            map.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < self.window));
        }
        let q = map.entry(key.to_owned()).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) >= self.window) {
            q.pop_front();
        }
        if q.len() >= self.max {
            return false;
        }
        q.push_back(now);
        true
    }

    pub fn allow(&self, key: &str) -> bool {
        self.allow_at(key, std::time::Instant::now())
    }
}

static LOGIN_IP_LIMITER: std::sync::LazyLock<RateLimiter> =
    std::sync::LazyLock::new(|| RateLimiter::new(MAX_ATTEMPTS_PER_IP, IP_WINDOW));

/// Client IP as reported by the proxy chain: `CF-Connecting-IP` (set by
/// Cloudflare) first, then the left-most `X-Forwarded-For` entry (Traefik
/// only trusts it from Cloudflare's ranges). `None` when neither is present,
/// i.e. the request did not come through the proxy (local runs, CI).
pub fn client_ip(headers: &axum::http::HeaderMap) -> Option<String> {
    let parse = |v: &str| v.trim().parse::<std::net::IpAddr>().ok().map(ip_bucket);
    headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(parse)
        .or_else(|| {
            headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
                .and_then(parse)
        })
}

/// Per-IP login throttle: `false` means answer `429`. Requests without a
/// proxy-reported IP are only covered by the per-e-mail lockout.
/// IPv6 clients are bucketed by /64 (see [`ip_bucket`]).
pub fn login_allowed(headers: &axum::http::HeaderMap) -> bool {
    match client_ip(headers) {
        Some(ip) => LOGIN_IP_LIMITER.allow(&ip),
        None => true,
    }
}

/// Passkey login starts allowed per client IP in [`IP_WINDOW`]. Looser than
/// [`MAX_ATTEMPTS_PER_IP`]: the login page re-arms the conditional request
/// every few minutes and a start proves nothing.
pub const MAX_PASSKEY_STARTS_PER_IP: usize = 30;

static PASSKEY_START_LIMITER: std::sync::LazyLock<RateLimiter> =
    std::sync::LazyLock::new(|| RateLimiter::new(MAX_PASSKEY_STARTS_PER_IP, IP_WINDOW));

/// Per-IP throttle of `passkey_login_start`. Unlike [`login_allowed`],
/// requests without a proxy-reported IP share one `"unknown"` bucket: a start
/// stores a challenge row, and there is no per-e-mail lockout behind it.
pub fn passkey_start_allowed(headers: &axum::http::HeaderMap) -> bool {
    allow_passkey_start(&PASSKEY_START_LIMITER, headers)
}

fn allow_passkey_start(limiter: &RateLimiter, headers: &axum::http::HeaderMap) -> bool {
    let key = client_ip(headers).unwrap_or_else(|| "unknown".to_owned());
    limiter.allow(&key)
}

/// Rate-limit/lockout bucket key for one client address. A subscriber
/// normally owns a whole IPv6 /64 and can rotate through it freely, so IPv6
/// collapses to its /64; IPv4-mapped IPv6 collapses to the IPv4 address.
fn ip_bucket(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
                format!("{net}/64")
            }
        },
    }
}

/// Runs Argon2 verification off the async runtime, bounded by [`HASH_SLOTS`].
async fn verify_password_bounded(password: String, hash: String) -> bool {
    let Ok(_permit) = HASH_SLOTS.acquire().await else {
        return false;
    };
    tokio::task::spawn_blocking(move || verify_password(&password, &hash))
        .await
        .unwrap_or(false)
}

async fn hash_password_bounded(password: String) -> Result<String> {
    let _permit = HASH_SLOTS.acquire().await.map_err(|e| anyhow!(e))?;
    tokio::task::spawn_blocking(move || hash_password(&password)).await?
}

/// What a correct password leads to.
#[derive(Debug, Clone, PartialEq)]
pub enum LoginOutcome {
    /// No second factor and none required: a session was created.
    Session(LoginResponse),
    /// The user has a second factor; no session yet.
    NeedsFactor { user_id: String, email: String, totp: bool, passkey: bool },
    /// 2FA is required for the user's role and they have no factor; no session.
    NeedsEnrollment { user_id: String, email: String },
}

/// [`login_from`] without a proxy-reported client IP, for tests and local
/// tools: fails unless the password alone signs the user in.
#[allow(dead_code)]
pub async fn login(pool: &SqlitePool, email: &str, password: &str) -> Result<LoginResponse> {
    match login_from(pool, email, password, None).await? {
        LoginOutcome::Session(resp) => Ok(resp),
        _ => Err(anyhow!("second factor required")),
    }
}

/// Validates credentials and decides the next step: a user with a second
/// factor → [`LoginOutcome::NeedsFactor`]; else, if their role requires 2FA →
/// [`LoginOutcome::NeedsEnrollment`]; else a session valid for
/// [`SESSION_HOURS`] is created.
///
/// Errors with `"invalid credentials"` on a wrong e-mail or password and with
/// `"too many attempts"` after [`MAX_FAILURES`] failures for the same e-mail
/// from the same `client_ip`. The lockout is per (e-mail, client IP) so an
/// anonymous attacker can't lock the real owner out from every other address;
/// without a client IP it falls back to the e-mail alone. The failure count is
/// only cleared once a session is issued: a correct password followed by wrong
/// codes keeps counting.
pub async fn login_from(
    pool: &SqlitePool,
    email: &str,
    password: &str,
    client_ip: Option<&str>,
) -> Result<LoginOutcome> {
    let email_key = email_key(email);
    let key = failure_key(&email_key, client_ip);
    let key = key.as_str();
    if is_locked_out(key) {
        return Err(anyhow!("too many attempts"));
    }

    let row = sqlx::query("SELECT id, email, password_hash, role FROM users WHERE lower(email) = ?")
        .bind(&email_key)
        .fetch_optional(pool)
        .await?;

    let stored_hash = row
        .as_ref()
        .map(|r| r.get::<String, _>("password_hash"))
        .unwrap_or_else(|| DUMMY_HASH.clone());

    let ok = verify_password_bounded(password.to_owned(), stored_hash).await;
    let row = match (ok, row) {
        (true, Some(row)) => row,
        _ => {
            record_failure(key);
            return Err(anyhow!("invalid credentials"));
        }
    };

    let role_str: String = row.get("role");
    let role = role_str.parse::<Role>().map_err(|e| anyhow!(e))?;
    let user_id: String = row.get("id");
    let email_out: String = row.get("email");

    let (totp, passkey): (bool, bool) = sqlx::query_as(&format!(
        "SELECT {}, {} FROM users u WHERE u.id = ?",
        super::totp::HAS_TOTP,
        super::totp::HAS_PASSKEY
    ))
    .bind(&user_id)
    .fetch_one(pool)
    .await?;
    if totp || passkey {
        return Ok(LoginOutcome::NeedsFactor { user_id, email: email_out, totp, passkey });
    }
    if super::mfa_policy::required_for(pool, role).await? {
        return Ok(LoginOutcome::NeedsEnrollment { user_id, email: email_out });
    }

    let resp = create_session(pool, &user_id).await?;
    clear_failures(key);
    Ok(LoginOutcome::Session(resp))
}

/// Creates a session for `user_id`, valid for [`SESSION_HOURS`]. Fails with
/// `"user not found"` when the user does not exist.
pub async fn create_session(pool: &SqlitePool, user_id: &str) -> Result<LoginResponse> {
    let mut conn = pool.acquire().await?;
    insert_session(&mut conn, user_id, false).await
}

/// Creates a session at the end of a second-factor login or enrolment, only
/// if the user still exists and still has a factor (checked in the INSERT
/// itself, so a concurrent admin reset or deletion leaves no session behind).
/// With `revoke_others`, the user's other sessions are deleted first, in the
/// same transaction. Fails with `"user not found"` when nothing was created.
pub(crate) async fn create_session_with_factor(
    pool: &SqlitePool,
    user_id: &str,
    revoke_others: bool,
) -> Result<LoginResponse> {
    let mut tx = pool.begin().await?;
    if revoke_others {
        // A first factor: older sessions and any half-begun TOTP enrolment go.
        for sql in [
            "DELETE FROM user_sessions WHERE user_id = ?",
            "DELETE FROM user_totp WHERE user_id = ? AND confirmed_at IS NULL",
        ] {
            sqlx::query(sql).bind(user_id).execute(&mut *tx).await?;
        }
    }
    let resp = insert_session(&mut tx, user_id, true).await?;
    tx.commit().await?;
    Ok(resp)
}

/// Deletes every session of `user_id` except `keep_token`.
pub(crate) async fn revoke_other_sessions(pool: &SqlitePool, user_id: &str, keep_token: &str) -> Result<()> {
    sqlx::query("DELETE FROM user_sessions WHERE user_id = ? AND token != ?")
        .bind(user_id)
        .bind(keep_token)
        .execute(pool)
        .await?;
    Ok(())
}

async fn insert_session(
    db: &mut SqliteConnection,
    user_id: &str,
    require_factor: bool,
) -> Result<LoginResponse> {
    let token = new_token();
    let now = Utc::now();
    let expires_at = (now + Duration::hours(SESSION_HOURS)).to_rfc3339();
    let condition = if require_factor { super::totp::HAS_FACTOR } else { "1" };
    let inserted = sqlx::query(&format!(
        "INSERT INTO user_sessions (token, user_id, created_at, expires_at) \
         SELECT ?, u.id, ?, ? FROM users u WHERE u.id = ? AND {condition}"
    ))
    .bind(&token)
    .bind(now.to_rfc3339())
    .bind(&expires_at)
    .bind(user_id)
    .execute(&mut *db)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(anyhow!("user not found"));
    }

    let row = sqlx::query("SELECT email, role FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(&mut *db)
        .await?;
    let role_str: String = row.get("role");
    let role = role_str.parse::<Role>().map_err(|e| anyhow!(e))?;
    let email: String = row.get("email");
    tracing::info!(email = %email, role = %role_str, "user logged in");
    Ok(LoginResponse { token, email, role })
}

/// 256 random bits, hex-encoded.
pub(crate) fn new_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Deletes the session `token` (logout). Unknown tokens are ignored.
pub async fn logout(pool: &SqlitePool, token: &str) -> Result<()> {
    sqlx::query("DELETE FROM user_sessions WHERE token = ?")
        .bind(token)
        .execute(pool)
        .await?;
    Ok(())
}

/// Deletes expired sessions. Returns how many were removed.
pub async fn purge_expired_user_sessions(pool: &SqlitePool) -> Result<u64> {
    let now = Utc::now().to_rfc3339();
    let res = sqlx::query("DELETE FROM user_sessions WHERE expires_at < ?")
        .bind(&now)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

// ── Session cookie ────────────────────────────────────────────────────────────

/// Name of the HttpOnly cookie that carries the session token.
pub const SESSION_COOKIE: &str = "bifrost_session";

/// `Set-Cookie` value that stores `token`.
///
/// `HttpOnly` keeps it away from page scripts; `SameSite=Lax` stops other
/// sites from sending it with cross-site POSTs (CSRF).
pub fn session_cookie(token: &str, secure: bool) -> String {
    let max_age = SESSION_HOURS * 3600;
    let secure = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
}

/// `Set-Cookie` value that deletes the session cookie.
pub fn clear_session_cookie(secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}")
}

/// Value of the first cookie called `name`; `None` when absent or empty.
pub(crate) fn cookie_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
        .filter(|v| !v.is_empty())
}

/// Reads the session token from the cookie, or from `Authorization: Bearer`
/// (for scripts and API clients).
pub fn token_from_headers(headers: &axum::http::HeaderMap) -> Option<String> {
    cookie_value(headers, SESSION_COOKIE).or_else(|| {
        headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
    })
}

/// Resolves the request's session to a user.
pub async fn user_from_headers(pool: &SqlitePool, headers: &axum::http::HeaderMap) -> Result<UserInfo> {
    let token = token_from_headers(headers).ok_or_else(|| anyhow!("not authenticated"))?;
    validate_session(pool, &token).await
}

// ── Account management ────────────────────────────────────────────────────────

/// Shortest accepted password.
pub const MIN_PASSWORD_LEN: usize = 10;

fn check_password_strength(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(anyhow!("password must have at least {MIN_PASSWORD_LEN} characters"));
    }
    Ok(())
}

/// Changes `user_id`'s password after checking `current`, and signs out every
/// other session of that user (`keep_token` stays valid).
pub async fn change_password(
    pool: &SqlitePool,
    user_id: &str,
    current: &str,
    new: &str,
    keep_token: &str,
) -> Result<()> {
    check_password_strength(new)?;
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| anyhow!("user not found"))?;

    if !verify_password_bounded(current.to_owned(), hash).await {
        return Err(anyhow!("current password is wrong"));
    }

    set_password(pool, user_id, new, Some(keep_token)).await
}

/// Checks the signed-in user's own password to confirm a sensitive action.
/// Wrong passwords count per user (5 in 15 minutes, then
/// `"too many attempts"`), so a stolen session can't guess it.
pub async fn verify_step_up_password(pool: &SqlitePool, user_id: &str, password: &str) -> Result<bool> {
    let key = format!("step-up|{user_id}");
    if is_locked_out(&key) {
        return Err(anyhow!("too many attempts"));
    }
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| anyhow!("user not found"))?;
    if verify_password_bounded(password.to_owned(), hash).await {
        clear_failures(&key);
        Ok(true)
    } else {
        record_failure(&key);
        Ok(false)
    }
}

/// The checks of [`reset_password`] that need no write: the password is
/// strong enough and the user exists. Lets a caller refuse a typo before it
/// spends a step-up.
pub(crate) async fn check_password_reset(pool: &SqlitePool, user_id: &str, new: &str) -> Result<()> {
    check_password_strength(new)?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = ?)")
        .bind(user_id)
        .fetch_one(pool)
        .await?;
    if !exists {
        return Err(anyhow!("user not found"));
    }
    Ok(())
}

/// Admin action: sets a new password and signs the user out everywhere.
pub async fn reset_password(pool: &SqlitePool, user_id: &str, new: &str) -> Result<()> {
    check_password_strength(new)?;
    set_password(pool, user_id, new, None).await
}

/// Stores the new password and, in the same transaction, drops the user's
/// sessions (all but `keep_token`) and pending challenges: a half-finished
/// login made with the old password must not be completable.
async fn set_password(
    pool: &SqlitePool,
    user_id: &str,
    new: &str,
    keep_token: Option<&str>,
) -> Result<()> {
    let hash = hash_password_bounded(new.to_owned()).await?;
    let mut tx = pool.begin().await?;
    let res = sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
        .bind(&hash)
        .bind(Utc::now().to_rfc3339())
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    if res.rows_affected() == 0 {
        return Err(anyhow!("user not found"));
    }
    // `IS NOT` is true for every row when there is no token to keep.
    sqlx::query("DELETE FROM user_sessions WHERE user_id = ? AND token IS NOT ?")
        .bind(user_id)
        .bind(keep_token)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM auth_challenges WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Creates a user. E-mails are unique, case-insensitively.
pub async fn create_user(pool: &SqlitePool, email: &str, password: &str, role: Role) -> Result<UserInfo> {
    let email = email.trim();
    check_new_user(pool, email, password).await?;

    let hash = hash_password_bounded(password.to_owned()).await?;
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, role, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(email)
    .bind(&hash)
    .bind(role.as_str())
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    Ok(UserInfo { id, email: email.to_owned(), role })
}

/// The checks of [`create_user`] that need no write: a plausible e-mail not
/// registered yet and a strong enough password. Lets a caller refuse a typo
/// before it spends a step-up.
pub(crate) async fn check_new_user(pool: &SqlitePool, email: &str, password: &str) -> Result<()> {
    let email = email.trim();
    if !email.contains('@') || email.len() > 254 {
        return Err(anyhow!("invalid e-mail"));
    }
    check_password_strength(password)?;
    let exists: bool = sqlx::query_scalar("SELECT COUNT(*) > 0 FROM users WHERE lower(email) = lower(?)")
        .bind(email)
        .fetch_one(pool)
        .await?;
    if exists {
        return Err(anyhow!("e-mail already registered"));
    }
    Ok(())
}

/// Lists every user with storage usage and quota override.
pub async fn list_users(pool: &SqlitePool) -> Result<Vec<UserSummary>> {
    let now = Utc::now().to_rfc3339();
    let rows = sqlx::query(
        "SELECT u.id, u.email, u.role, u.created_at,
                (SELECT COALESCE(SUM(size), 0) FROM files f WHERE f.user_id = u.id AND f.expires_at > ?) AS used,
                c.quota_bytes
         FROM users u
         LEFT JOIN user_storage_config c ON c.user_id = u.id
         ORDER BY u.created_at",
    )
    .bind(&now)
    .fetch_all(pool)
    .await?;

    rows.into_iter()
        .map(|r| {
            let role: String = r.get("role");
            Ok(UserSummary {
                id: r.get("id"),
                email: r.get("email"),
                role: role.parse::<Role>().map_err(|e| anyhow!(e))?,
                created_at: r.get("created_at"),
                used_bytes: r.get::<i64, _>("used"),
                quota_bytes: r.get::<Option<i64>, _>("quota_bytes"),
            })
        })
        .collect()
}

/// Deletes a user. Refuses to delete `actor_id` itself or the last admin.
/// The user's files stay until they expire (their `user_id` becomes NULL).
pub async fn delete_user(pool: &SqlitePool, actor_id: &str, user_id: &str) -> Result<()> {
    if actor_id == user_id {
        return Err(anyhow!("you cannot delete your own account"));
    }
    let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    let role = role.ok_or_else(|| anyhow!("user not found"))?;
    if role == "ADMIN" {
        let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'ADMIN'")
            .fetch_one(pool)
            .await?;
        if admins <= 1 {
            return Err(anyhow!("cannot delete the last admin"));
        }
    }
    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Sets (or clears, with `None`) a per-user quota override in bytes.
/// `Some(0)` means unlimited.
pub async fn set_user_quota(pool: &SqlitePool, user_id: &str, quota_bytes: Option<i64>) -> Result<()> {
    sqlx::query(
        "INSERT INTO user_storage_config (user_id, quota_bytes) VALUES (?, ?)
         ON CONFLICT(user_id) DO UPDATE SET quota_bytes = excluded.quota_bytes",
    )
    .bind(user_id)
    .bind(quota_bytes)
    .execute(pool)
    .await?;
    Ok(())
}

// ── Session validation ────────────────────────────────────────────────────────

/// Resolves a session token to the owning user, or errors if expired/unknown.
pub async fn validate_session(pool: &SqlitePool, token: &str) -> Result<UserInfo> {
    let now = Utc::now().to_rfc3339();

    let row = sqlx::query(
        "SELECT u.id, u.email, u.role
         FROM user_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token = ? AND s.expires_at > ?",
    )
    .bind(token)
    .bind(&now)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| anyhow!("session not found or expired"))?;

    let role_str: String = row.get("role");
    let role = role_str.parse::<Role>().map_err(|e| anyhow!(e))?;

    Ok(UserInfo {
        id: row.get("id"),
        email: row.get("email"),
        role,
    })
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::db::test_pool;

    #[tokio::test]
    async fn test_seed_creates_admin() {
        let pool = test_pool().await;
        seed_admin_if_empty(&pool, "admin@bifrost.local", None).await.unwrap();

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn test_seed_is_idempotent() {
        let pool = test_pool().await;
        seed_admin_if_empty(&pool, "admin@bifrost.local", None).await.unwrap();
        seed_admin_if_empty(&pool, "admin@bifrost.local", None).await.unwrap(); // second call must not insert

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn test_hash_and_verify() {
        let hash = hash_password("hunter2").unwrap();
        assert!(verify_password("hunter2", &hash));
        assert!(!verify_password("wrong", &hash));
    }

    #[tokio::test]
    async fn test_login_and_session() {
        let pool = test_pool().await;

        // Insert a user manually so we know the password
        let hash = hash_password("secret").unwrap();
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, role, created_at, updated_at)
             VALUES (?, 'user@test.com', ?, 'USER', ?, ?)",
        )
        .bind(&id)
        .bind(&hash)
        .bind(&now)
        .bind(&now)
        .execute(&pool)
        .await
        .unwrap();

        let resp = login(&pool, "user@test.com", "secret").await.unwrap();
        assert_eq!(resp.email, "user@test.com");
        assert_eq!(resp.role, Role::User);

        let info = validate_session(&pool, &resp.token).await.unwrap();
        assert_eq!(info.email, "user@test.com");
    }

    #[tokio::test]
    async fn session_after_factor_needs_user_and_factor() {
        let pool = test_pool().await;
        let user = create_user(&pool, "f@test.com", "long-password-1", Role::User).await.unwrap();
        let old = create_session(&pool, &user.id).await.unwrap();

        // No factor (e.g. an admin reset raced the login): no session.
        let err = create_session_with_factor(&pool, &user.id, true).await.unwrap_err();
        assert_eq!(err.to_string(), "user not found");
        assert!(validate_session(&pool, &old.token).await.is_ok(), "rolled back");
        assert!(create_session_with_factor(&pool, "gone", false).await.is_err());

        sqlx::query("INSERT INTO user_totp (user_id, secret, confirmed_at) VALUES (?, 'X', 'now')")
            .bind(&user.id)
            .execute(&pool)
            .await
            .unwrap();
        let kept = create_session_with_factor(&pool, &user.id, false).await.unwrap();
        assert!(validate_session(&pool, &old.token).await.is_ok());
        let fresh = create_session_with_factor(&pool, &user.id, true).await.unwrap();
        assert!(validate_session(&pool, &fresh.token).await.is_ok());
        assert!(validate_session(&pool, &old.token).await.is_err(), "others revoked");
        assert!(validate_session(&pool, &kept.token).await.is_err(), "others revoked");
    }

    #[tokio::test]
    async fn test_invalid_credentials() {
        let pool = test_pool().await;
        seed_admin_if_empty(&pool, "admin@bifrost.local", None).await.unwrap();

        // wrong email
        assert!(login(&pool, "nobody@example.com", "pass").await.is_err());
    }

    #[test]
    fn sixth_attempt_in_a_minute_is_rejected() {
        let limiter = RateLimiter::new(MAX_ATTEMPTS_PER_IP, IP_WINDOW);
        let t0 = std::time::Instant::now();
        for i in 0..5 {
            assert!(limiter.allow_at("203.0.113.7", t0 + std::time::Duration::from_secs(i)), "attempt {}", i + 1);
        }
        assert!(!limiter.allow_at("203.0.113.7", t0 + std::time::Duration::from_secs(5)), "6th attempt");
        // Other IPs are unaffected.
        assert!(limiter.allow_at("198.51.100.1", t0 + std::time::Duration::from_secs(5)));
        // A minute after the first attempt one slot frees up again.
        assert!(limiter.allow_at("203.0.113.7", t0 + std::time::Duration::from_secs(60)));
        assert!(!limiter.allow_at("203.0.113.7", t0 + std::time::Duration::from_secs(60)));
    }

    #[test]
    fn client_ip_prefers_cloudflare_header() {
        use axum::http::{HeaderMap, HeaderValue};
        let mut h = HeaderMap::new();
        assert_eq!(client_ip(&h), None);
        h.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.9, 10.0.0.1"));
        assert_eq!(client_ip(&h).as_deref(), Some("198.51.100.9"));
        h.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.7"));
        assert_eq!(client_ip(&h).as_deref(), Some("203.0.113.7"));
        // Garbage is ignored rather than used as a bucket key.
        h.insert("cf-connecting-ip", HeaderValue::from_static("not-an-ip"));
        assert_eq!(client_ip(&h).as_deref(), Some("198.51.100.9"));
    }

    #[test]
    fn client_ip_buckets_ipv6_by_slash64() {
        use axum::http::{HeaderMap, HeaderValue};
        let key = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert("cf-connecting-ip", HeaderValue::from_static(v));
            client_ip(&h)
        };
        // Rotating the interface id inside one /64 lands in the same bucket.
        assert_eq!(key("2001:db8:1:2::1").as_deref(), Some("2001:db8:1:2::/64"));
        assert_eq!(key("2001:db8:1:2:dead:beef:0:7"), key("2001:db8:1:2::1"));
        // A different /64 is a different client.
        assert_ne!(key("2001:db8:1:3::1"), key("2001:db8:1:2::1"));
        // IPv4-mapped IPv6 is the IPv4 client.
        assert_eq!(key("::ffff:203.0.113.7").as_deref(), Some("203.0.113.7"));
    }

    #[test]
    fn login_allowed_throttles_a_whole_ipv6_slash64() {
        use axum::http::{HeaderMap, HeaderValue};
        let addrs = [
            "2001:db8:66:1::1",
            "2001:db8:66:1::2",
            "2001:db8:66:1::3",
            "2001:db8:66:1::4",
            "2001:db8:66:1::5",
            "2001:db8:66:1::6",
        ];
        let mut allowed = 0;
        for a in addrs {
            let mut h = HeaderMap::new();
            h.insert("cf-connecting-ip", HeaderValue::from_static(a));
            if login_allowed(&h) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, MAX_ATTEMPTS_PER_IP);
    }

    #[test]
    fn login_allowed_throttles_per_proxy_ip() {
        use axum::http::{HeaderMap, HeaderValue};
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", HeaderValue::from_static("192.0.2.66"));
        for _ in 0..MAX_ATTEMPTS_PER_IP {
            assert!(login_allowed(&h));
        }
        assert!(!login_allowed(&h));
        // No proxy header: left to the per-e-mail lockout.
        assert!(login_allowed(&HeaderMap::new()));
    }

    #[test]
    fn passkey_starts_have_their_own_looser_limit() {
        use axum::http::{HeaderMap, HeaderValue};
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", HeaderValue::from_static("192.0.2.77"));
        for _ in 0..MAX_PASSKEY_STARTS_PER_IP {
            assert!(passkey_start_allowed(&h));
        }
        assert!(!passkey_start_allowed(&h));
        // Separate bucket: the password login from that IP is untouched.
        assert!(login_allowed(&h));
    }

    #[test]
    fn passkey_starts_without_ip_share_one_bucket() {
        use axum::http::HeaderMap;
        let limiter = RateLimiter::new(MAX_PASSKEY_STARTS_PER_IP, IP_WINDOW);
        let none = HeaderMap::new();
        for _ in 0..MAX_PASSKEY_STARTS_PER_IP {
            assert!(allow_passkey_start(&limiter, &none));
        }
        // IP-less requests do not bypass the limit.
        assert!(!allow_passkey_start(&limiter, &none));
    }
}
