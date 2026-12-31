//! HTTP status codes of the Dioxus server functions in `src/api.rs`.
//!
//! Mounts the real server-function routes (the same `register_server_functions`
//! that `serve_dioxus_application` uses in production) on a headless router
//! backed by an in-memory database, then checks that the guards answer
//! `401` (no session / wrong login) and `403` (signed in, not admin) instead
//! of a generic `500`.
//!
//! Run with:
//!   cargo test --features server --test server_fns

use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use dioxus::server::{DioxusRouterExt, FullstackState, ServerFunction};
use sqlx::SqlitePool;
use totp_rs::{Algorithm, Secret, TOTP};
use tower::ServiceExt;

use bifrost::api::{ADMIN_ONLY, NOT_AUTHENTICATED};
use bifrost::models::{
    EnrollResult, LoginResponse, LoginStep, PasskeyChallenge, Role, SecurityStatus,
    TotpEnrollmentView, UserInfo,
};
use serde_json::Value;
use bifrost::server::{auth, challenges::MFA_COOKIE, db, totp};

const PASSWORD: &str = "correct-horse-battery";

/// The registered path of the server function named `name`
/// (Dioxus appends a hash: `/api/get_app_config8761…`).
fn path_of(name: &str) -> &'static str {
    let mut matches: Vec<&'static str> = ServerFunction::collect()
        .into_iter()
        .filter(|f| f.method() == Method::POST)
        .map(|f| f.path())
        .filter(|p| {
            p.strip_prefix("/api/")
                .and_then(|rest| rest.strip_prefix(name))
                .is_some_and(|hash| hash.chars().all(|c| c.is_ascii_digit()))
        })
        .collect();
    matches.dedup();
    assert_eq!(
        matches.len(),
        1,
        "server function {name}: found {matches:?}"
    );
    matches[0]
}

/// POSTs `body` (JSON) to server function `name`; returns status and body.
async fn call(app: &Router, name: &str, body: &str, cookie: Option<&str>) -> (StatusCode, String) {
    let (status, _, text) = call_full(app, name, body, cookie).await;
    (status, text)
}

/// [`call`], also returning the response headers (to check `Set-Cookie`).
async fn call_full(
    app: &Router,
    name: &str,
    body: &str,
    cookie: Option<&str>,
) -> (StatusCode, HeaderMap, String) {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path_of(name))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json");
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&bytes).into_owned())
}

/// `name=value` of every `Set-Cookie` in `headers`.
fn set_cookies(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .map(|v| v.trim().to_owned())
        .collect()
}

/// The `name=value` pair that sets cookie `name` to a non-empty value.
fn cookie_set(headers: &HeaderMap, name: &str) -> Option<String> {
    set_cookies(headers)
        .into_iter()
        .find(|c| c.strip_prefix(name).and_then(|r| r.strip_prefix('=')).is_some_and(|v| !v.is_empty()))
}

fn login_body(email: &str) -> String {
    serde_json::json!({ "email": email, "password": PASSWORD }).to_string()
}

fn code_body(code: &str) -> String {
    serde_json::json!({ "code": code }).to_string()
}

fn totp_of(secret_base32: &str) -> TOTP {
    let bytes = Secret::Encoded(secret_base32.to_owned()).to_bytes().unwrap();
    TOTP::new(Algorithm::SHA1, 6, 1, 30, bytes, None, String::new()).unwrap()
}

/// The current code of a TOTP secret.
fn code_for(secret_base32: &str) -> String {
    totp_of(secret_base32).generate_current().unwrap()
}

/// A 6-digit code that is valid in none of the accepted steps right now.
fn wrong_code_for(secret_base32: &str) -> String {
    let totp = totp_of(secret_base32);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let valid: Vec<String> = [now - 60, now - 30, now, now + 30, now + 60]
        .iter()
        .map(|t| totp.generate(*t))
        .collect();
    (0..1_000_000)
        .map(|n| format!("{n:06}"))
        .find(|c| !valid.contains(c))
        .unwrap()
}

/// Creates a user with a confirmed TOTP; returns the user and the secret.
async fn user_with_totp(pool: &SqlitePool, email: &str, role: Role) -> (UserInfo, String) {
    let user = auth::create_user(pool, email, PASSWORD, role).await.unwrap();
    let secret = Secret::generate_secret().to_encoded().to_string();
    sqlx::query("INSERT INTO user_totp (user_id, secret, confirmed_at) VALUES (?, ?, 'now')")
        .bind(&user.id)
        .bind(&secret)
        .execute(pool)
        .await
        .unwrap();
    (user, secret)
}

/// Password step for a user with a factor: returns the `bifrost_mfa` cookie.
async fn mfa_login(app: &Router, email: &str) -> String {
    let (status, headers, text) = call_full(app, "login_user", &login_body(email), None).await;
    assert_eq!(status, StatusCode::OK, "login {email}: {text}");
    cookie_set(&headers, MFA_COOKIE).unwrap_or_else(|| panic!("no mfa cookie for {email}: {headers:?}"))
}

async fn set_required(pool: &SqlitePool, on: bool) {
    sqlx::query(
        "INSERT INTO server_config (key, value, updated_at) VALUES ('require_2fa', ?, 'now') \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .bind(on.to_string())
    .execute(pool)
    .await
    .unwrap();
}

async fn login_without_2fa_returns_session_cookie(app: &Router, pool: &SqlitePool) {
    auth::create_user(pool, "plain@example.com", PASSWORD, Role::User).await.unwrap();
    let (status, headers, text) =
        call_full(app, "login_user", &login_body("plain@example.com"), None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let step: LoginStep = serde_json::from_str(&text).unwrap();
    let LoginStep::Session(resp) = step else { panic!("expected a session: {text}") };
    assert_eq!(resp.email, "plain@example.com");
    assert!(resp.token.is_empty(), "the token stays in the HttpOnly cookie");
    let session = cookie_set(&headers, auth::SESSION_COOKIE).expect("session cookie");
    assert!(cookie_set(&headers, MFA_COOKIE).is_none());
    let (status, text) = call(app, "get_session_user", "{}", Some(&session)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
}

async fn login_with_totp_returns_second_factor_and_only_mfa_cookie(app: &Router, pool: &SqlitePool) {
    user_with_totp(pool, "second@example.com", Role::User).await;
    let (status, headers, text) =
        call_full(app, "login_user", &login_body("second@example.com"), None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let step: LoginStep = serde_json::from_str(&text).unwrap();
    assert_eq!(
        step,
        LoginStep::SecondFactor { email: "second@example.com".into(), totp: true, passkey: false }
    );
    assert!(cookie_set(&headers, MFA_COOKIE).is_some(), "{headers:?}");
    assert!(cookie_set(&headers, auth::SESSION_COOKIE).is_none(), "{headers:?}");
    assert_eq!(set_cookies(&headers).len(), 1);
}

async fn mfa_cookie_does_not_authenticate(app: &Router, pool: &SqlitePool) {
    user_with_totp(pool, "halfway@example.com", Role::User).await;
    let mfa = mfa_login(app, "halfway@example.com").await;
    let (status, text) = call(app, "get_session_user", "{}", Some(&mfa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    // Not even under the session cookie's name.
    let value = mfa.split_once('=').unwrap().1;
    let disguised = format!("{}={value}", auth::SESSION_COOKIE);
    let (status, text) = call(app, "get_session_user", "{}", Some(&disguised)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
}

async fn verify_second_factor_with_valid_code_sets_session(app: &Router, pool: &SqlitePool) {
    let (user, secret) = user_with_totp(pool, "verify@example.com", Role::User).await;
    let mfa = mfa_login(app, "verify@example.com").await;
    let (status, headers, text) =
        call_full(app, "verify_second_factor", &code_body(&code_for(&secret)), Some(&mfa)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let resp: LoginResponse = serde_json::from_str(&text).unwrap();
    assert!(resp.token.is_empty());
    assert_eq!(set_cookies(&headers).len(), 1, "only the session cookie: {headers:?}");
    let session = cookie_set(&headers, auth::SESSION_COOKIE).expect("session cookie");
    let (status, text) = call(app, "get_session_user", "{}", Some(&session)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let me: UserInfo = serde_json::from_str(&text).unwrap();
    assert_eq!(me.id, user.id);
    // The challenge is used up.
    let (status, text) =
        call(app, "verify_second_factor", &code_body(&code_for(&secret)), Some(&mfa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert!(text.contains("login expired"), "{text}");
    // Without any challenge cookie.
    let (status, text) = call(app, "verify_second_factor", &code_body("123456"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert!(text.contains("login expired"), "{text}");
}

async fn verify_second_factor_wrong_code_five_times_expires_login(app: &Router, pool: &SqlitePool) {
    let (_, secret) = user_with_totp(pool, "wrong@example.com", Role::User).await;
    let mfa = mfa_login(app, "wrong@example.com").await;
    let wrong = wrong_code_for(&secret);
    for i in 0..5 {
        let (status, text) = call(app, "verify_second_factor", &code_body(&wrong), Some(&mfa)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {}: {text}", i + 1);
        assert!(text.contains("invalid code"), "attempt {}: {text}", i + 1);
    }
    let (status, text) =
        call(app, "verify_second_factor", &code_body(&code_for(&secret)), Some(&mfa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "6th: {text}");
    assert!(text.contains("login expired"), "6th: {text}");
    // The failures also count against the password lockout of the e-mail.
    let (status, text) = call(app, "login_user", &login_body("wrong@example.com"), None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{text}");
}

async fn recovery_code_completes_login(app: &Router, pool: &SqlitePool) -> String {
    let (user, _) = user_with_totp(pool, "recover@example.com", Role::User).await;
    let codes = totp::regenerate_recovery_codes(pool, &user.id).await.unwrap();
    let mfa = mfa_login(app, "recover@example.com").await;
    // A wrong recovery code counts like a wrong TOTP.
    let (status, text) =
        call(app, "verify_second_factor", &code_body("aaaaa-aaaaa"), Some(&mfa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert!(text.contains("invalid code"), "{text}");
    let (status, headers, text) =
        call_full(app, "verify_second_factor", &code_body(&codes[0].to_uppercase()), Some(&mfa)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let session = cookie_set(&headers, auth::SESSION_COOKIE).expect("session cookie");
    // Single use.
    let mfa = mfa_login(app, "recover@example.com").await;
    let (status, text) = call(app, "verify_second_factor", &code_body(&codes[0]), Some(&mfa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    session
}

async fn security_status_reports_factors(app: &Router, recover_session: &str) {
    let (status, text) = call(app, "get_security_status", "{}", Some(recover_session)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let s: SecurityStatus = serde_json::from_str(&text).unwrap();
    assert!(s.totp);
    assert!(s.passkeys.is_empty());
    assert_eq!(s.recovery_left, 9);
    assert!(!s.required);
}

async fn login_email_case_insensitive_through_factor(app: &Router, pool: &SqlitePool) {
    let (user, secret) = user_with_totp(pool, "alice@x.com", Role::User).await;
    let (status, headers, text) =
        call_full(app, "login_user", &login_body("  Alice@X.com "), None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let step: LoginStep = serde_json::from_str(&text).unwrap();
    assert!(
        matches!(&step, LoginStep::SecondFactor { email, .. } if email == "alice@x.com"),
        "{text}"
    );
    let mfa = cookie_set(&headers, MFA_COOKIE).unwrap();
    let (status, headers, text) =
        call_full(app, "verify_second_factor", &code_body(&code_for(&secret)), Some(&mfa)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let session = cookie_set(&headers, auth::SESSION_COOKIE).unwrap();
    let (_, text) = call(app, "get_session_user", "{}", Some(&session)).await;
    let me: UserInfo = serde_json::from_str(&text).unwrap();
    assert_eq!(me.id, user.id);
    assert_eq!(me.email, "alice@x.com");
}

/// Also covers `enroll_challenge_cannot_call_other_fns`.
async fn enforced_enrollment_flow(app: &Router, pool: &SqlitePool) {
    auth::create_user(pool, "enroll@example.com", PASSWORD, Role::User).await.unwrap();
    // A session from before the requirement; enrolling must revoke it.
    let old = auth::login(pool, "enroll@example.com", PASSWORD).await.unwrap();
    set_required(pool, true).await;

    let (status, headers, text) =
        call_full(app, "login_user", &login_body("enroll@example.com"), None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let step: LoginStep = serde_json::from_str(&text).unwrap();
    assert_eq!(step, LoginStep::Enroll { email: "enroll@example.com".into() });
    assert!(cookie_set(&headers, auth::SESSION_COOKIE).is_none());
    let mfa = cookie_set(&headers, MFA_COOKIE).expect("mfa cookie");

    // enroll_challenge_cannot_call_other_fns
    for (name, body) in [
        ("list_users", "{}"),
        ("get_file_info", r#"{"file_id":"x"}"#),
        ("get_session_user", "{}"),
        ("get_security_status", "{}"),
    ] {
        let (status, text) = call(app, name, body, Some(&mfa)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name} with enroll challenge: {text}");
    }
    // ...nor finish a second-factor login.
    let (status, text) = call(app, "verify_second_factor", &code_body("123456"), Some(&mfa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");

    let (status, text) = call(app, "enroll_totp_begin", "{}", Some(&mfa)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let view: TotpEnrollmentView = serde_json::from_str(&text).unwrap();
    assert!(view.otpauth_url.starts_with("otpauth://totp/"), "{}", view.otpauth_url);
    assert!(view.otpauth_url.contains("issuer=Bifrost"));
    assert!(view.otpauth_url.contains(&view.secret));
    assert!(!view.qr_png_base64.is_empty());

    let wrong = wrong_code_for(&view.secret);
    let (status, text) = call(app, "enroll_totp_confirm", &code_body(&wrong), Some(&mfa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert!(text.contains("invalid code"), "{text}");

    let (status, headers, text) =
        call_full(app, "enroll_totp_confirm", &code_body(&code_for(&view.secret)), Some(&mfa)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let result: EnrollResult = serde_json::from_str(&text).unwrap();
    assert!(result.signed_in);
    assert_eq!(result.recovery_codes.len(), 10);
    assert_eq!(set_cookies(&headers).len(), 1, "only the session cookie: {headers:?}");
    let session = cookie_set(&headers, auth::SESSION_COOKIE).expect("session cookie");
    let (status, text) = call(app, "get_session_user", "{}", Some(&session)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("enroll@example.com"), "{text}");
    let (status, text) = call(app, "get_security_status", "{}", Some(&session)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let s: SecurityStatus = serde_json::from_str(&text).unwrap();
    assert!(s.totp && s.required);
    assert!(auth::validate_session(pool, &old.token).await.is_err(), "older session revoked");

    // The enrolment challenge is gone.
    let (status, text) = call(app, "enroll_totp_begin", "{}", Some(&mfa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");

    // An Enroll challenge whose user meanwhile got a factor is dead.
    let racer = auth::create_user(pool, "racer@example.com", PASSWORD, Role::User).await.unwrap();
    let racer_mfa = mfa_login(app, "racer@example.com").await;
    sqlx::query("INSERT INTO user_totp (user_id, secret, confirmed_at) VALUES (?, 'AAAA', 'now')")
        .bind(&racer.id)
        .execute(pool)
        .await
        .unwrap();
    for name in ["enroll_totp_begin", "enroll_totp_confirm"] {
        let body = if name == "enroll_totp_begin" { "{}".to_owned() } else { code_body("123456") };
        let (status, text) = call(app, name, &body, Some(&racer_mfa)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {text}");
        assert!(text.contains("login expired"), "{name}: {text}");
    }

    set_required(pool, false).await;
}

/// A signed-in user without a factor enrols TOTP from Settings.
async fn session_enrollment(app: &Router, pool: &SqlitePool) {
    auth::create_user(pool, "self@example.com", PASSWORD, Role::User).await.unwrap();
    let other = auth::login(pool, "self@example.com", PASSWORD).await.unwrap();
    let mine = auth::login(pool, "self@example.com", PASSWORD).await.unwrap();
    let cookie = format!("{}={}", auth::SESSION_COOKIE, mine.token);

    let (status, text) = call(app, "enroll_totp_begin", "{}", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let view: TotpEnrollmentView = serde_json::from_str(&text).unwrap();
    let (status, text) =
        call(app, "enroll_totp_confirm", &code_body(&code_for(&view.secret)), Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let result: EnrollResult = serde_json::from_str(&text).unwrap();
    assert!(!result.signed_in);
    assert_eq!(result.recovery_codes.len(), 10);
    assert!(auth::validate_session(pool, &mine.token).await.is_ok(), "this session stays");
    assert!(auth::validate_session(pool, &other.token).await.is_err(), "other sessions revoked");

    // With a factor, adding TOTP again needs a step-up (Task 6).
    let (status, text) = call(app, "enroll_totp_begin", "{}", Some(&cookie)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    assert!(text.contains("step-up required"), "{text}");
}

const PASSKEY_FAILED: &str = "passkey verification failed";

async fn attempts(pool: &SqlitePool, mfa_cookie: &str) -> i64 {
    let id = mfa_cookie.strip_prefix(&format!("{MFA_COOKIE}=")).unwrap();
    sqlx::query_scalar("SELECT attempts FROM auth_challenges WHERE id = ?")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn passkey_count(pool: &SqlitePool, user_id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Anyone may start a passkey login; no cookie is set (a pending
/// second-factor cookie must survive it).
async fn passkey_login_start_without_session_is_allowed(app: &Router) -> PasskeyChallenge {
    let (status, headers, text) = call_full(app, "passkey_login_start", "{}", None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(set_cookies(&headers).is_empty(), "no cookie: {headers:?}");
    let started: PasskeyChallenge = serde_json::from_str(&text).unwrap();
    assert_eq!(started.challenge_id.len(), 64);
    let v: Value = serde_json::from_str(&started.options).unwrap();
    assert_eq!(v["mediation"], "conditional");
    assert_eq!(v["publicKey"]["allowCredentials"], serde_json::json!([]));
    assert_eq!(v["publicKey"]["userVerification"], "required");
    assert_eq!(v["publicKey"]["rpId"], "localhost");
    started
}

async fn passkey_login_finish_with_garbage_is_401_not_500(app: &Router) {
    let started = passkey_login_start_without_session_is_allowed(app).await;
    for credential in ["garbage", "{}", r#"{"id":"x","rawId":"x","type":"public-key"}"#] {
        let body = serde_json::json!({ "challenge_id": started.challenge_id, "credential": credential });
        let (status, headers, text) = call_full(app, "passkey_login_finish", &body.to_string(), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{credential}: {text}");
        assert!(text.contains(PASSKEY_FAILED), "{credential}: {text}");
        assert!(cookie_set(&headers, auth::SESSION_COOKIE).is_none());
    }
    let body = serde_json::json!({ "challenge_id": "nope", "credential": "{}" });
    let (status, text) = call(app, "passkey_login_finish", &body.to_string(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
}

/// The passkey second factor works only on an `Mfa` challenge; a failed
/// assertion counts like a wrong code.
async fn passkey_factor_guards(app: &Router, pool: &SqlitePool) {
    let garbage = serde_json::json!({ "credential": "garbage" }).to_string();
    for (name, body) in [("passkey_factor_start", "{}"), ("passkey_factor_finish", garbage.as_str())] {
        let (status, text) = call(app, name, body, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {text}");
        assert!(text.contains("login expired"), "{name}: {text}");
    }

    user_with_totp(pool, "pk-totp@example.com", Role::User).await;
    let mfa = mfa_login(app, "pk-totp@example.com").await;
    let (status, text) = call(app, "passkey_factor_start", "{}", Some(&mfa)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("no passkeys"), "{text}");

    let (status, headers, text) = call_full(app, "passkey_factor_finish", &garbage, Some(&mfa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert!(text.contains(PASSKEY_FAILED), "{text}");
    assert!(cookie_set(&headers, auth::SESSION_COOKIE).is_none());
    assert_eq!(attempts(pool, &mfa).await, 1);
}

async fn passkey_registration_guards(app: &Router, pool: &SqlitePool) {
    // Settings, first factor: options for a discoverable, verified passkey.
    let user = auth::create_user(pool, "pk-self@example.com", PASSWORD, Role::User).await.unwrap();
    let session = auth::login(pool, "pk-self@example.com", PASSWORD).await.unwrap();
    let cookie = format!("{}={}", auth::SESSION_COOKIE, session.token);
    let (status, text) = call(app, "passkey_register_start", "{}", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let started: PasskeyChallenge = serde_json::from_str(&text).unwrap();
    assert_eq!(started.challenge_id.len(), 64);
    let v: Value = serde_json::from_str(&started.options).unwrap();
    assert_eq!(v["publicKey"]["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(v["publicKey"]["authenticatorSelection"]["userVerification"], "required");
    assert_eq!(v["publicKey"]["user"]["name"], "pk-self@example.com");
    assert_eq!(v["publicKey"]["rp"]["name"], "Bifrost");

    let finish = |name: &str, credential: &str| {
        serde_json::json!({ "challenge_id": started.challenge_id, "name": name, "credential": credential })
            .to_string()
    };
    let (status, text) = call(app, "passkey_register_finish", &finish(&"x".repeat(61), "{}"), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    let (status, text) = call(app, "passkey_register_finish", &finish("Laptop", "garbage"), Some(&cookie)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert!(text.contains(PASSKEY_FAILED), "{text}");
    assert_eq!(passkey_count(pool, &user.id).await, 0);

    // With a factor already, adding a passkey needs a step-up (Task 6).
    let (_, totp_secret) = user_with_totp(pool, "pk-has-factor@example.com", Role::User).await;
    assert!(!totp_secret.is_empty());
    let mfa = mfa_login(app, "pk-has-factor@example.com").await;
    let (_, headers, text) = call_full(app, "verify_second_factor", &code_body(&code_for(&totp_secret)), Some(&mfa)).await;
    let with_factor = cookie_set(&headers, auth::SESSION_COOKIE).unwrap_or_else(|| panic!("{text}"));
    for (name, body) in [("passkey_register_start", "{}".to_owned()), ("passkey_register_finish", finish("", "{}"))] {
        let (status, text) = call(app, name, &body, Some(&with_factor)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {text}");
        assert!(text.contains("step-up required"), "{name}: {text}");
    }

    // Enrolment at login: the state stays in the Enroll challenge.
    let enrollee = auth::create_user(pool, "pk-enroll@example.com", PASSWORD, Role::User).await.unwrap();
    set_required(pool, true).await;
    let mfa = mfa_login(app, "pk-enroll@example.com").await;
    let (status, headers, text) = call_full(app, "passkey_register_start", "{}", Some(&mfa)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(set_cookies(&headers).is_empty(), "{headers:?}");
    let started: PasskeyChallenge = serde_json::from_str(&text).unwrap();
    assert!(started.challenge_id.is_empty(), "the cookie id is not echoed");
    let v: Value = serde_json::from_str(&started.options).unwrap();
    assert_eq!(v["publicKey"]["user"]["name"], "pk-enroll@example.com");
    let id = mfa.strip_prefix(&format!("{MFA_COOKIE}=")).unwrap();
    let state: String = sqlx::query_scalar("SELECT state_json FROM auth_challenges WHERE id = ?")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
    let state: Value = serde_json::from_str(&state).unwrap();
    assert_eq!(state["email"], "pk-enroll@example.com", "the e-mail key survives");
    assert!(state.get("passkey_reg").is_some());

    let body = serde_json::json!({ "challenge_id": "", "name": "", "credential": "garbage" }).to_string();
    let (status, headers, text) = call_full(app, "passkey_register_finish", &body, Some(&mfa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert!(text.contains(PASSKEY_FAILED), "{text}");
    assert!(cookie_set(&headers, auth::SESSION_COOKIE).is_none());
    assert_eq!(attempts(pool, &mfa).await, 1);
    assert_eq!(passkey_count(pool, &enrollee.id).await, 0);
    set_required(pool, false).await;
}

async fn require_2fa_is_not_editable(app: &Router, pool: &SqlitePool, admin: &str) {
    for key in ["require_2fa", "require_2fa_guests"] {
        let body = serde_json::json!({ "key": key, "value": "true" }).to_string();
        let (status, text) = call(app, "set_app_config", &body, Some(admin)).await;
        assert_ne!(status, StatusCode::OK, "{key}: {text}");
    }
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM server_config WHERE key LIKE 'require_2fa%'")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

async fn cookie_for(pool: &sqlx::SqlitePool, email: &str, role: Role) -> String {
    auth::create_user(pool, email, PASSWORD, role)
        .await
        .unwrap();
    let resp = auth::login(pool, email, PASSWORD).await.unwrap();
    format!("{}={}", auth::SESSION_COOKIE, resp.token)
}

/// Server functions read the global pool, so everything shares one test
/// (one pool, one runtime).
#[tokio::test(flavor = "multi_thread")]
async fn server_functions_answer_401_and_403() {
    let pool = db::test_pool().await;
    db::set_global_pool(pool.clone());
    let app: Router = Router::new()
        .register_server_functions()
        .with_state(FullstackState::headless());

    let user = cookie_for(&pool, "user@example.com", Role::User).await;
    let admin = cookie_for(&pool, "admin@example.com", Role::Admin).await;
    let stale = format!("{}=not-a-real-session", auth::SESSION_COOKIE);

    let set_cfg = r#"{"key":"storage.default_quota","value":"5GB"}"#;
    let turn = r#"{"key_id":"k","api_token":"t"}"#;

    // Admin-only functions: anonymous → 401, USER → 403.
    let admin_only: &[(&str, &str)] = &[
        ("get_app_config", "{}"),
        ("set_app_config", set_cfg),
        ("save_turn", turn),
        ("clear_turn", "{}"),
        (
            "save_r2",
            r#"{"account_or_endpoint":"a","bucket":"b","access_key_id":"c","secret_access_key":"d"}"#,
        ),
        ("clear_r2", "{}"),
        ("get_integrations", "{}"),
        ("list_users", "{}"),
        (
            "create_user",
            r#"{"email":"x@example.com","password":"long-enough-pass","admin":true}"#,
        ),
        ("delete_user", r#"{"user_id":"x"}"#),
        (
            "reset_user_password",
            r#"{"user_id":"x","new":"long-enough-pass"}"#,
        ),
        ("set_user_quota", r#"{"user_id":"x","quota":"1GB"}"#),
    ];
    for (name, body) in admin_only {
        let (status, text) = call(&app, name, body, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "anonymous {name}: {text}");
        assert!(text.contains(NOT_AUTHENTICATED), "anonymous {name}: {text}");

        let (status, text) = call(&app, name, body, Some(&stale)).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "stale session {name}: {text}"
        );

        let (status, text) = call(&app, name, body, Some(&user)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "USER {name}: {text}");
        assert!(text.contains(ADMIN_ONLY), "USER {name}: {text}");
    }

    // Signed-in functions: anonymous → 401.
    let signed_in: &[(&str, &str)] = &[
        ("get_session_user", "{}"),
        (
            "change_password",
            r#"{"current":"a","new":"long-enough-pass"}"#,
        ),
        ("get_file_info", r#"{"file_id":"x"}"#),
        ("generate_share_link", r#"{"file_id":"x"}"#),
        ("create_p2p_session", "{}"),
        ("get_security_status", "{}"),
        ("enroll_totp_begin", "{}"),
        ("enroll_totp_confirm", r#"{"code":"123456"}"#),
        ("passkey_register_start", "{}"),
        (
            "passkey_register_finish",
            r#"{"challenge_id":"x","name":"k","credential":"{}"}"#,
        ),
    ];
    for (name, body) in signed_in {
        let (status, text) = call(&app, name, body, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "anonymous {name}: {text}");
        assert!(text.contains(NOT_AUTHENTICATED), "anonymous {name}: {text}");
    }

    // The USER passes the session check (the guard is about the role only).
    let (status, text) = call(&app, "get_session_user", "{}", Some(&user)).await;
    assert_eq!(status, StatusCode::OK, "USER get_session_user: {text}");

    // Admin passes the role check.
    let (status, text) = call(&app, "get_app_config", "{}", Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "admin get_app_config: {text}");
    let (status, text) = call(&app, "set_app_config", set_cfg, Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "admin set_app_config: {text}");

    // Wrong credentials → 401 with the generic message (no user enumeration).
    for email in ["nobody@example.com", "user@example.com"] {
        let body = format!(r#"{{"email":"{email}","password":"wrong-password"}}"#);
        let (status, text) = call(&app, "login_user", &body, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "login {email}: {text}");
        assert!(
            text.contains("invalid email or password"),
            "login {email}: {text}"
        );
    }

    // Right credentials → 200 and a session cookie.
    let body = format!(r#"{{"email":"admin@example.com","password":"{PASSWORD}"}}"#);
    let (status, text) = call(&app, "login_user", &body, None).await;
    assert_eq!(status, StatusCode::OK, "login admin: {text}");

    // Two-step login (2FA).
    require_2fa_is_not_editable(&app, &pool, &admin).await;
    login_without_2fa_returns_session_cookie(&app, &pool).await;
    login_with_totp_returns_second_factor_and_only_mfa_cookie(&app, &pool).await;
    mfa_cookie_does_not_authenticate(&app, &pool).await;
    verify_second_factor_with_valid_code_sets_session(&app, &pool).await;
    verify_second_factor_wrong_code_five_times_expires_login(&app, &pool).await;
    let recover_session = recovery_code_completes_login(&app, &pool).await;
    security_status_reports_factors(&app, &recover_session).await;
    login_email_case_insensitive_through_factor(&app, &pool).await;
    session_enrollment(&app, &pool).await;
    enforced_enrollment_flow(&app, &pool).await;

    // Passkeys.
    passkey_login_finish_with_garbage_is_401_not_500(&app).await;
    passkey_factor_guards(&app, &pool).await;
    passkey_registration_guards(&app, &pool).await;
}
