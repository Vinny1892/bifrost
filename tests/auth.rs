use chrono::Utc;
use bifrost::server::{auth, db::test_pool};
use uuid::Uuid;

// ── Helpers ────────────────────────────────────────────────────────────────────

async fn insert_user(
    pool: &sqlx::SqlitePool,
    email: &str,
    password: &str,
    role: &str,
) -> String {
    let id = Uuid::new_v4().to_string();
    let hash = auth::hash_password(password).unwrap();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, role, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(email)
    .bind(&hash)
    .bind(role)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await
    .unwrap();
    id
}

// ── Seed ──────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn seed_creates_admin_when_table_empty() {
    let pool = test_pool().await;
    auth::seed_admin_if_empty(&pool, "admin@bifrost.local", None).await.unwrap();

    let (email, role): (String, String) =
        sqlx::query_as("SELECT email, role FROM users LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();

    assert_eq!(email, "admin@bifrost.local");
    assert_eq!(role, "ADMIN");
}

#[tokio::test]
async fn seed_is_idempotent_when_users_exist() {
    let pool = test_pool().await;
    auth::seed_admin_if_empty(&pool, "admin@bifrost.local", None).await.unwrap();
    auth::seed_admin_if_empty(&pool, "admin@bifrost.local", None).await.unwrap(); // must not insert a second row

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

// ── Login ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn correct_credentials_return_login_response() {
    let pool = test_pool().await;
    insert_user(&pool, "alice@example.com", "s3cret", "USER").await;

    let resp = auth::login(&pool, "alice@example.com", "s3cret").await.unwrap();

    assert_eq!(resp.email, "alice@example.com");
    assert_eq!(resp.role, bifrost::models::auth::Role::User);
    assert!(!resp.token.is_empty());
}

#[tokio::test]
async fn wrong_password_is_rejected() {
    let pool = test_pool().await;
    insert_user(&pool, "bob@example.com", "correct", "USER").await;

    let err = auth::login(&pool, "bob@example.com", "wrong").await;
    assert!(err.is_err());
    // Error message must NOT reveal whether the email exists (prevent enumeration)
    assert_eq!(err.unwrap_err().to_string(), "invalid credentials");
}

#[tokio::test]
async fn unknown_email_is_rejected_with_same_message() {
    let pool = test_pool().await;

    let err = auth::login(&pool, "nobody@example.com", "anything").await;
    assert!(err.is_err());
    assert_eq!(err.unwrap_err().to_string(), "invalid credentials");
}

#[tokio::test]
async fn admin_role_is_parsed_correctly() {
    let pool = test_pool().await;
    insert_user(&pool, "admin@example.com", "pw", "ADMIN").await;

    let resp = auth::login(&pool, "admin@example.com", "pw").await.unwrap();
    assert_eq!(resp.role, bifrost::models::auth::Role::Admin);
}

#[tokio::test]
async fn guest_role_is_parsed_correctly() {
    let pool = test_pool().await;
    insert_user(&pool, "guest@example.com", "pw", "GUEST").await;

    let resp = auth::login(&pool, "guest@example.com", "pw").await.unwrap();
    assert_eq!(resp.role, bifrost::models::auth::Role::Guest);
}

// ── Session validation ────────────────────────────────────────────────────────

#[tokio::test]
async fn valid_token_resolves_to_user_info() {
    let pool = test_pool().await;
    insert_user(&pool, "carol@example.com", "pass", "USER").await;

    let resp = auth::login(&pool, "carol@example.com", "pass").await.unwrap();
    let info = auth::validate_session(&pool, &resp.token).await.unwrap();

    assert_eq!(info.email, "carol@example.com");
    assert_eq!(info.role, bifrost::models::auth::Role::User);
    assert!(!info.id.is_empty());
}

#[tokio::test]
async fn unknown_token_is_rejected() {
    let pool = test_pool().await;

    let err = auth::validate_session(&pool, "this-token-does-not-exist").await;
    assert!(err.is_err());
}

#[tokio::test]
async fn expired_session_is_rejected() {
    let pool = test_pool().await;
    let user_id = insert_user(&pool, "dave@example.com", "pw", "USER").await;

    // Insert a session that expired one second ago
    let expired_at = (Utc::now() - chrono::Duration::seconds(1)).to_rfc3339();
    let now = Utc::now().to_rfc3339();
    let token = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO user_sessions (token, user_id, created_at, expires_at)
         VALUES (?, ?, ?, ?)",
    )
    .bind(&token)
    .bind(&user_id)
    .bind(&now)
    .bind(&expired_at)
    .execute(&pool)
    .await
    .unwrap();

    let err = auth::validate_session(&pool, &token).await;
    assert!(err.is_err());
}

#[tokio::test]
async fn each_login_creates_independent_session_token() {
    let pool = test_pool().await;
    insert_user(&pool, "eve@example.com", "pw", "USER").await;

    let r1 = auth::login(&pool, "eve@example.com", "pw").await.unwrap();
    let r2 = auth::login(&pool, "eve@example.com", "pw").await.unwrap();

    assert_ne!(r1.token, r2.token, "each login must produce a unique token");

    // Both tokens must be independently valid
    assert!(auth::validate_session(&pool, &r1.token).await.is_ok());
    assert!(auth::validate_session(&pool, &r2.token).await.is_ok());
}

// ── Hardening ─────────────────────────────────────────────────────────────────

use bifrost::models::Role;

#[tokio::test]
async fn login_locks_out_after_repeated_failures() {
    let pool = test_pool().await;
    auth::create_user(&pool, "lock@example.com", "right-password-1", Role::User).await.unwrap();

    for _ in 0..5 {
        assert!(auth::login(&pool, "lock@example.com", "wrong").await.is_err());
    }
    // Even the right password is refused while locked out.
    let err = auth::login(&pool, "LOCK@example.com", "right-password-1").await.unwrap_err();
    assert_eq!(err.to_string(), "too many attempts");
}

#[tokio::test]
async fn lockout_from_one_client_ip_does_not_block_another() {
    let pool = test_pool().await;
    auth::create_user(&pool, "victim@example.com", "right-password-1", Role::Admin).await.unwrap();

    // An anonymous attacker burns the failure budget for the victim's e-mail.
    for _ in 0..5 {
        assert!(auth::login_from(&pool, "victim@example.com", "wrong", Some("203.0.113.7")).await.is_err());
    }
    // The attacker's IP is locked out, even with the right password...
    let err = auth::login_from(&pool, "victim@example.com", "right-password-1", Some("203.0.113.7"))
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "too many attempts");
    // ...but the real owner, from another IP, still signs in.
    let resp = auth::login_from(&pool, "VICTIM@example.com", "right-password-1", Some("198.51.100.20"))
        .await
        .unwrap();
    assert_eq!(resp.email, "victim@example.com");
}

#[tokio::test]
async fn change_password_requires_current_and_revokes_other_sessions() {
    let pool = test_pool().await;
    let user = auth::create_user(&pool, "pw@example.com", "first-password-1", Role::User).await.unwrap();
    let a = auth::login(&pool, "pw@example.com", "first-password-1").await.unwrap();
    let b = auth::login(&pool, "pw@example.com", "first-password-1").await.unwrap();

    assert!(auth::change_password(&pool, &user.id, "wrong", "second-password-2", &a.token).await.is_err());
    assert!(auth::change_password(&pool, &user.id, "first-password-1", "short", &a.token).await.is_err());

    auth::change_password(&pool, &user.id, "first-password-1", "second-password-2", &a.token).await.unwrap();
    assert!(auth::validate_session(&pool, &a.token).await.is_ok(), "current session stays");
    assert!(auth::validate_session(&pool, &b.token).await.is_err(), "other sessions revoked");
    assert!(auth::login(&pool, "pw@example.com", "second-password-2").await.is_ok());
}

#[tokio::test]
async fn logout_revokes_session() {
    let pool = test_pool().await;
    auth::create_user(&pool, "out@example.com", "some-password-1", Role::User).await.unwrap();
    let s = auth::login(&pool, "out@example.com", "some-password-1").await.unwrap();
    auth::logout(&pool, &s.token).await.unwrap();
    assert!(auth::validate_session(&pool, &s.token).await.is_err());
}

#[tokio::test]
async fn cannot_delete_self_or_last_admin() {
    let pool = test_pool().await;
    let admin = auth::create_user(&pool, "root@example.com", "admin-password-1", Role::Admin).await.unwrap();
    let other = auth::create_user(&pool, "two@example.com", "admin-password-2", Role::Admin).await.unwrap();

    assert!(auth::delete_user(&pool, &admin.id, &admin.id).await.is_err());
    auth::delete_user(&pool, &admin.id, &other.id).await.unwrap();
    // `admin` is now the last admin; a (hypothetical) other actor can't remove it.
    assert!(auth::delete_user(&pool, "someone-else", &admin.id).await.is_err());
}

#[tokio::test]
async fn duplicate_email_is_rejected_case_insensitively() {
    let pool = test_pool().await;
    auth::create_user(&pool, "dup@example.com", "dup-password-1", Role::User).await.unwrap();
    assert!(auth::create_user(&pool, "DUP@example.com", "dup-password-2", Role::User).await.is_err());
}

#[test]
fn session_token_is_read_from_cookie_or_bearer() {
    use axum::http::{header, HeaderMap, HeaderValue};
    let mut h = HeaderMap::new();
    h.insert(header::COOKIE, HeaderValue::from_static("theme=dark; bifrost_session=abc123; x=1"));
    assert_eq!(auth::token_from_headers(&h).as_deref(), Some("abc123"));

    let mut h = HeaderMap::new();
    h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer tok"));
    assert_eq!(auth::token_from_headers(&h).as_deref(), Some("tok"));

    assert!(auth::token_from_headers(&HeaderMap::new()).is_none());
    let cookie = auth::session_cookie("t", true);
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax") && cookie.contains("Secure"));
}
