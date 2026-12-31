use chrono::Utc;
use bifrost::server::{
    auth,
    challenges::{self, ChallengeKind},
    db::test_pool,
};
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
    let outcome = auth::login_from(&pool, "VICTIM@example.com", "right-password-1", Some("198.51.100.20"))
        .await
        .unwrap();
    let auth::LoginOutcome::Session(resp) = outcome else { panic!("expected a session") };
    assert_eq!(resp.email, "victim@example.com");
}

async fn enable_totp(pool: &sqlx::SqlitePool, user_id: &str) {
    sqlx::query("INSERT INTO user_totp (user_id, secret, confirmed_at) VALUES (?, 'JBSWY3DPEHPK3PXP', 'now')")
        .bind(user_id)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn password_of_user_with_factor_creates_no_session() {
    let pool = test_pool().await;
    let user = auth::create_user(&pool, "twofa@example.com", "right-password-1", Role::User).await.unwrap();
    enable_totp(&pool, &user.id).await;

    let outcome = auth::login_from(&pool, " TwoFA@example.com", "right-password-1", None).await.unwrap();
    match outcome {
        auth::LoginOutcome::NeedsFactor { user_id, email, totp, passkey } => {
            assert_eq!(user_id, user.id);
            assert_eq!(email, "twofa@example.com");
            assert!(totp);
            assert!(!passkey);
        }
        _ => panic!("expected NeedsFactor"),
    }
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_sessions").fetch_one(&pool).await.unwrap();
    assert_eq!(sessions, 0);
    assert!(auth::login(&pool, "twofa@example.com", "right-password-1").await.is_err());
}

#[tokio::test]
async fn required_2fa_without_factor_needs_enrollment() {
    let pool = test_pool().await;
    let user = auth::create_user(&pool, "new@example.com", "right-password-1", Role::User).await.unwrap();
    auth::create_user(&pool, "guest2@example.com", "right-password-1", Role::Guest).await.unwrap();
    sqlx::query("INSERT INTO server_config (key, value, updated_at) VALUES ('require_2fa', 'true', 'now')")
        .execute(&pool)
        .await
        .unwrap();

    let outcome = auth::login_from(&pool, "new@example.com", "right-password-1", None).await.unwrap();
    assert!(
        matches!(&outcome, auth::LoginOutcome::NeedsEnrollment { user_id, email }
            if *user_id == user.id && email == "new@example.com"),
        "expected NeedsEnrollment"
    );
    // Guests follow their own flag, which is off.
    let outcome = auth::login_from(&pool, "guest2@example.com", "right-password-1", None).await.unwrap();
    assert!(matches!(outcome, auth::LoginOutcome::Session(_)));
}

#[tokio::test]
async fn password_step_does_not_clear_lockout_before_second_factor() {
    let pool = test_pool().await;
    let user = auth::create_user(&pool, "slow@example.com", "right-password-1", Role::User).await.unwrap();
    enable_totp(&pool, &user.id).await;
    for _ in 0..4 {
        assert!(auth::login_from(&pool, "slow@example.com", "wrong", Some("203.0.113.50")).await.is_err());
    }
    // The right password alone must not reset the failure count...
    assert!(matches!(
        auth::login_from(&pool, "slow@example.com", "right-password-1", Some("203.0.113.50")).await.unwrap(),
        auth::LoginOutcome::NeedsFactor { .. }
    ));
    assert!(auth::login_from(&pool, "slow@example.com", "wrong", Some("203.0.113.50")).await.is_err());
    // ...so the fifth failure locks the (e-mail, IP) out.
    let err = auth::login_from(&pool, "slow@example.com", "right-password-1", Some("203.0.113.50"))
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "too many attempts");
}

#[tokio::test]
async fn create_session_refuses_unknown_user() {
    let pool = test_pool().await;
    assert!(auth::create_session(&pool, "no-such-user").await.is_err());
    let user = auth::create_user(&pool, "cs@example.com", "right-password-1", Role::Admin).await.unwrap();
    let resp = auth::create_session(&pool, &user.id).await.unwrap();
    assert_eq!(resp.email, "cs@example.com");
    assert_eq!(resp.role, Role::Admin);
    assert_eq!(auth::validate_session(&pool, &resp.token).await.unwrap().id, user.id);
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

/// A second-factor or enrolment challenge opened with the old password must
/// not be able to finish a login after the password changed.
#[tokio::test]
async fn password_change_and_reset_purge_pending_challenges() {
    let pool = test_pool().await;
    let user = auth::create_user(&pool, "ch@example.com", "first-password-1", Role::User).await.unwrap();
    let session = auth::login(&pool, "ch@example.com", "first-password-1").await.unwrap();
    let pending = |kind| challenges::create(&pool, kind, Some(&user.id), "{}");

    let mfa = pending(ChallengeKind::Mfa).await.unwrap();
    auth::reset_password(&pool, &user.id, "second-password-2").await.unwrap();
    assert!(challenges::get(&pool, &mfa, ChallengeKind::Mfa).await.is_err(), "reset");

    let enroll = pending(ChallengeKind::Enroll).await.unwrap();
    auth::change_password(&pool, &user.id, "second-password-2", "third-password-3", &session.token)
        .await
        .unwrap();
    assert!(challenges::get(&pool, &enroll, ChallengeKind::Enroll).await.is_err(), "change");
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
