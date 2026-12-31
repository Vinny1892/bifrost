//! Integration tests for the Axum HTTP handlers.
//!
//! Covers `download_handler`, `share_link_handler`, and `upload_handler` using
//! an in-memory SQLite database and a temporary directory for local storage.
//!
//! Run with:
//!   cargo test --features server --test handlers

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    routing::{get, post},
    Router,
};
use bytes::Bytes;
use chrono::Utc;
use tempfile::tempdir;
use tower::ServiceExt;

use bifrost::models::Role;
use bifrost::server::{
    auth,
    challenges,
    config::StorageAppConfig,
    csrf,
    db::test_pool,
    download::{download_handler, health_handler, share_link_handler},
    storage::{BackendKind, LocalStorage, StorageRouter},
    upload::{insert_test_file, upload_handler, AppState},
    well_known,
};

/// Upload cap used by the test app.
const MAX_UPLOAD: u64 = 1024 * 1024;

// ── Helpers ───────────────────────────────────────────────────────────────────

async fn setup() -> (Router, sqlx::SqlitePool, Arc<StorageRouter>, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let local = Arc::new(LocalStorage::new(dir.path()).await.unwrap());
    let router = Arc::new(StorageRouter::new(
        StorageAppConfig::default(),
        Some(local),
        None,
    ));
    let db = test_pool().await;
    let state = AppState {
        db: db.clone(),
        storage: router.clone(),
        max_upload_bytes: Some(MAX_UPLOAD),
    };
    let app = Router::new()
        .route("/f/{file_id}", get(download_handler))
        .route("/share/{token}", get(share_link_handler))
        .route("/api/upload", post(upload_handler))
        .route("/healthz", get(health_handler))
        .with_state(state);
    (app, db, router, dir)
}

/// Creates a user and returns a `Cookie` header value for its session.
async fn login_cookie(db: &sqlx::SqlitePool, email: &str) -> String {
    login_cookie_as(db, email, Role::User).await
}

/// Creates a user with `role` and returns a `Cookie` header value for its session.
async fn login_cookie_as(db: &sqlx::SqlitePool, email: &str, role: Role) -> String {
    auth::create_user(db, email, "correct-horse-battery", role).await.unwrap();
    let resp = auth::login(db, email, "correct-horse-battery").await.unwrap();
    format!("{}={}", auth::SESSION_COOKIE, resp.token)
}

/// Marks `file_id` as uploaded by the user with `email`.
async fn set_owner(db: &sqlx::SqlitePool, file_id: &str, email: &str) {
    sqlx::query("UPDATE files SET user_id = (SELECT id FROM users WHERE email = ?) WHERE id = ?")
        .bind(email)
        .bind(file_id)
        .execute(db)
        .await
        .unwrap();
}

fn get_request(uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().uri(uri);
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    b.body(Body::empty()).unwrap()
}

fn upload_request(cookie: Option<&str>, ct: &str, body: Bytes) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri("/api/upload")
        .header("content-type", ct)
        .header("content-length", body.len());
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    b.body(Body::from(body)).unwrap()
}

/// Builds a minimal `multipart/form-data` body with a single `file` field.
fn make_multipart(filename: &str, content_type: &str, data: &[u8]) -> (String, Bytes) {
    let boundary = "----TestBoundaryXYZ";
    let header = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\
         Content-Type: {content_type}\r\n\r\n"
    );
    let footer = format!("\r\n--{boundary}--\r\n");
    let mut body = header.into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(footer.as_bytes());
    (
        format!("multipart/form-data; boundary={boundary}"),
        Bytes::from(body),
    )
}

// ── Download handler ──────────────────────────────────────────────────────────

#[tokio::test]
async fn download_existing_file_returns_200_with_headers() {
    let (app, db, router, _dir) = setup().await;
    let cookie = login_cookie(&db, "download_existing_fi@example.com").await;

    let id = "aaaaaaaa-bb00-0000-0000-000000000001";
    insert_test_file(&db, id, "report.pdf", 7).await;
    set_owner(&db, id, "download_existing_fi@example.com").await;
    router
        .backend_for(BackendKind::Local)
        .unwrap()
        .put(id, Bytes::from("PDF content here"))
        .await
        .unwrap();

    let resp = app
        .oneshot(
            get_request(&format!("/f/{id}"), Some(&cookie)),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);

    let headers = resp.headers();
    assert!(
        headers
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("report.pdf"),
        "Content-Disposition must contain the filename"
    );
    assert_eq!(
        headers.get("content-type").unwrap(),
        "application/octet-stream"
    );
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
}

#[tokio::test]
async fn download_expired_file_returns_404() {
    let (app, db, router, _dir) = setup().await;
    let cookie = login_cookie(&db, "download_expired_fil@example.com").await;

    let id = "aaaaaaaa-bb00-0000-0000-000000000002";
    insert_test_file(&db, id, "stale.txt", -1).await; // expired yesterday
    router
        .backend_for(BackendKind::Local)
        .unwrap()
        .put(id, Bytes::from("old data"))
        .await
        .unwrap();

    let resp = app
        .oneshot(
            get_request(&format!("/f/{id}"), Some(&cookie)),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn download_unknown_id_returns_404() {
    let (app, db, _router, _dir) = setup().await;
    let cookie = login_cookie(&db, "download_unknown_id_@example.com").await;

    let id = uuid::Uuid::new_v4();
    let resp = app
        .oneshot(
            get_request(&format!("/f/{id}"), Some(&cookie)),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

// ── Share-link handler ────────────────────────────────────────────────────────

#[tokio::test]
async fn share_link_valid_token_downloads_file() {
    let (app, db, router, _dir) = setup().await;
    let cookie = login_cookie(&db, "share_link_valid_tok@example.com").await;

    let file_id = "aaaaaaaa-bb00-0000-0000-000000000003";
    insert_test_file(&db, file_id, "shared.zip", 7).await;
    router
        .backend_for(BackendKind::Local)
        .unwrap()
        .put(file_id, Bytes::from("zip bytes"))
        .await
        .unwrap();

    let token = "valid-token-abc";
    let now = Utc::now().to_rfc3339();
    let expires = (Utc::now() + chrono::Duration::minutes(10)).to_rfc3339();
    sqlx::query(
        "INSERT INTO share_links (token, file_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(token)
    .bind(file_id)
    .bind(&now)
    .bind(&expires)
    .execute(&db)
    .await
    .unwrap();

    let resp = app
        .oneshot(
            get_request(&format!("/share/{token}"), Some(&cookie)),
        )
        .await
        .unwrap();

    // The share link downloads the file directly (no redirect leaking the ID).
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("location").is_none());
    let disposition = resp.headers().get("content-disposition").unwrap().to_str().unwrap();
    assert!(disposition.contains("shared.zip"), "{disposition}");
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], b"zip bytes");
}

#[tokio::test]
async fn share_link_expired_token_returns_404() {
    let (app, db, _router, _dir) = setup().await;
    let cookie = login_cookie(&db, "share_link_expired_t@example.com").await;

    let file_id = "aaaaaaaa-bb00-0000-0000-000000000004";
    insert_test_file(&db, file_id, "old.zip", 7).await;

    let token = "expired-token-xyz";
    let past = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    sqlx::query(
        "INSERT INTO share_links (token, file_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(token)
    .bind(file_id)
    .bind(&past)
    .bind(&past)
    .execute(&db)
    .await
    .unwrap();

    let resp = app
        .oneshot(
            get_request(&format!("/share/{token}"), Some(&cookie)),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn share_link_unknown_token_returns_404() {
    let (app, db, _router, _dir) = setup().await;
    let cookie = login_cookie(&db, "share_link_unknown_t@example.com").await;

    let resp = app
        .oneshot(
            get_request("/share/no-such-token", Some(&cookie)),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

// ── Links require a session ───────────────────────────────────────────────────

#[tokio::test]
async fn download_without_session_is_refused() {
    let (app, db, router, _dir) = setup().await;
    let id = "aaaaaaaa-bb00-0000-0000-000000000010";
    insert_test_file(&db, id, "secret.pdf", 7).await;
    router.backend_for(BackendKind::Local).unwrap().put(id, Bytes::from("x")).await.unwrap();

    // API client: 401.
    let resp = app.clone().oneshot(get_request(&format!("/f/{id}"), None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Browser: sent to login, then back to the link.
    let req = Request::builder()
        .uri(format!("/f/{id}"))
        .header("accept", "text/html,application/xhtml+xml")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert!(resp.status().is_redirection());
    assert_eq!(resp.headers().get("location").unwrap(), &format!("/login?next=/f/{id}"));
}

#[tokio::test]
async fn download_with_only_mfa_cookie_is_refused() {
    let (app, db, router, _dir) = setup().await;
    let user = auth::create_user(&db, "halfway_f@example.com", "correct-horse-battery", Role::User)
        .await
        .unwrap();
    let id = "aaaaaaaa-bb00-0000-0000-000000000012";
    insert_test_file(&db, id, "secret.pdf", 7).await;
    set_owner(&db, id, "halfway_f@example.com").await;
    router.backend_for(BackendKind::Local).unwrap().put(id, Bytes::from("x")).await.unwrap();

    // A pending second-factor challenge of the owner is not a session.
    let challenge = challenges::create(&db, challenges::ChallengeKind::Mfa, Some(&user.id), "{}")
        .await
        .unwrap();
    let cookie = format!("{}={challenge}", challenges::MFA_COOKIE);
    let resp = app.oneshot(get_request(&format!("/f/{id}"), Some(&cookie))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn share_link_without_session_is_refused() {
    let (app, db, _router, _dir) = setup().await;
    let file_id = "aaaaaaaa-bb00-0000-0000-000000000011";
    insert_test_file(&db, file_id, "s.zip", 7).await;
    let expires = (Utc::now() + chrono::Duration::minutes(10)).to_rfc3339();
    sqlx::query("INSERT INTO share_links (token, file_id, created_at, expires_at) VALUES ('tok123', ?, ?, ?)")
        .bind(file_id)
        .bind(Utc::now().to_rfc3339())
        .bind(&expires)
        .execute(&db)
        .await
        .unwrap();

    let resp = app.oneshot(get_request("/share/tok123", None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ── Owner-or-admin on /f/{id} ─────────────────────────────────────────────────

#[tokio::test]
async fn download_of_another_users_file_returns_404() {
    let (app, db, router, _dir) = setup().await;
    let _owner = login_cookie(&db, "owner_f@example.com").await;
    let intruder = login_cookie(&db, "intruder_f@example.com").await;

    let id = "aaaaaaaa-bb00-0000-0000-000000000020";
    insert_test_file(&db, id, "private.pdf", 7).await;
    set_owner(&db, id, "owner_f@example.com").await;
    router.backend_for(BackendKind::Local).unwrap().put(id, Bytes::from("x")).await.unwrap();

    // Same answer as a missing file: the ID can't be probed.
    let resp = app.oneshot(get_request(&format!("/f/{id}"), Some(&intruder))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn admin_can_download_any_users_file() {
    let (app, db, router, _dir) = setup().await;
    let _owner = login_cookie(&db, "owner_a@example.com").await;
    let admin = login_cookie_as(&db, "admin_a@example.com", Role::Admin).await;

    let id = "aaaaaaaa-bb00-0000-0000-000000000021";
    insert_test_file(&db, id, "report.pdf", 7).await;
    set_owner(&db, id, "owner_a@example.com").await;
    router.backend_for(BackendKind::Local).unwrap().put(id, Bytes::from("x")).await.unwrap();

    let resp = app.oneshot(get_request(&format!("/f/{id}"), Some(&admin))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn unowned_file_is_admin_only() {
    let (app, db, router, _dir) = setup().await;
    let user = login_cookie(&db, "plain_u@example.com").await;
    let admin = login_cookie_as(&db, "admin_u@example.com", Role::Admin).await;

    let id = "aaaaaaaa-bb00-0000-0000-000000000022";
    insert_test_file(&db, id, "legacy.bin", 7).await; // user_id NULL
    router.backend_for(BackendKind::Local).unwrap().put(id, Bytes::from("x")).await.unwrap();

    let resp = app.clone().oneshot(get_request(&format!("/f/{id}"), Some(&user))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = app.oneshot(get_request(&format!("/f/{id}"), Some(&admin))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn share_token_grants_download_to_other_signed_in_users() {
    let (app, db, router, _dir) = setup().await;
    let _owner = login_cookie(&db, "owner_s@example.com").await;
    let friend = login_cookie(&db, "friend_s@example.com").await;

    let file_id = "aaaaaaaa-bb00-0000-0000-000000000023";
    insert_test_file(&db, file_id, "shared.zip", 7).await;
    set_owner(&db, file_id, "owner_s@example.com").await;
    router.backend_for(BackendKind::Local).unwrap().put(file_id, Bytes::from("zip")).await.unwrap();
    let expires = (Utc::now() + chrono::Duration::minutes(10)).to_rfc3339();
    sqlx::query("INSERT INTO share_links (token, file_id, created_at, expires_at) VALUES ('tokfriend', ?, ?, ?)")
        .bind(file_id)
        .bind(Utc::now().to_rfc3339())
        .bind(&expires)
        .execute(&db)
        .await
        .unwrap();

    let resp = app.oneshot(get_request("/share/tokfriend", Some(&friend))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ── Upload handler ────────────────────────────────────────────────────────────

#[tokio::test]
async fn upload_with_only_mfa_cookie_is_refused() {
    let (app, db, _router, _dir) = setup().await;
    let user = auth::create_user(&db, "halfway_u@example.com", "correct-horse-battery", Role::User)
        .await
        .unwrap();
    let challenge = challenges::create(&db, challenges::ChallengeKind::Mfa, Some(&user.id), "{}")
        .await
        .unwrap();
    let cookie = format!("{}={challenge}", challenges::MFA_COOKIE);
    let (ct, body) = make_multipart("hello.txt", "text/plain", b"hello world");
    let resp = app.oneshot(upload_request(Some(&cookie), &ct, body)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn upload_without_session_returns_401() {
    let (app, _db, _router, _dir) = setup().await;
    let (ct, body) = make_multipart("hello.txt", "text/plain", b"hello world");
    let resp = app.oneshot(upload_request(None, &ct, body)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn upload_with_bogus_session_returns_401() {
    let (app, _db, _router, _dir) = setup().await;
    let (ct, body) = make_multipart("hello.txt", "text/plain", b"hello world");
    let cookie = format!("{}=not-a-real-token", auth::SESSION_COOKIE);
    let resp = app.oneshot(upload_request(Some(&cookie), &ct, body)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn upload_stores_file_owned_by_user() {
    let (app, db, router, _dir) = setup().await;
    let cookie = login_cookie(&db, "alice@example.com").await;

    let (ct, body) = make_multipart("hello.txt", "text/plain", b"hello world");
    let resp = app.oneshot(upload_request(Some(&cookie), &ct, body)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    let id = json["file_id"].as_str().unwrap().to_owned();

    let (size, owner): (i64, Option<String>) = sqlx::query_as(
        "SELECT f.size, u.email FROM files f LEFT JOIN users u ON u.id = f.user_id WHERE f.id = ?",
    )
    .bind(&id)
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(size, 11);
    assert_eq!(owner.as_deref(), Some("alice@example.com"));

    let stored = router.backend_for(BackendKind::Local).unwrap().get(&id).await.unwrap();
    assert_eq!(&stored[..], b"hello world");
}

#[tokio::test]
async fn upload_over_limit_returns_413_and_stores_nothing() {
    let (app, db, _router, dir) = setup().await;
    let cookie = login_cookie(&db, "bob@example.com").await;

    let big = vec![b'x'; (MAX_UPLOAD + 200 * 1024) as usize];
    let (ct, body) = make_multipart("big.bin", "application/octet-stream", &big);
    let resp = app.oneshot(upload_request(Some(&cookie), &ct, body)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let files: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files").fetch_one(&db).await.unwrap();
    assert_eq!(files, 0);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "no object or temp file left");
}

#[tokio::test]
async fn upload_over_user_quota_returns_413() {
    let (app, db, _router, _dir) = setup().await;
    let cookie = login_cookie(&db, "carol@example.com").await;
    let uid: String = sqlx::query_scalar("SELECT id FROM users WHERE email = 'carol@example.com'")
        .fetch_one(&db)
        .await
        .unwrap();
    auth::set_user_quota(&db, &uid, Some(100)).await.unwrap();

    let (ct, body) = make_multipart("q.bin", "application/octet-stream", &[0u8; 500]);
    let resp = app.oneshot(upload_request(Some(&cookie), &ct, body)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn upload_without_file_field_returns_400() {
    let (app, db, _router, _dir) = setup().await;
    let cookie = login_cookie(&db, "dave@example.com").await;

    let boundary = "----TestBoundaryXYZ";
    let body = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"other\"\r\n\r\n\
         value\r\n\
         --{boundary}--\r\n"
    );
    let ct = format!("multipart/form-data; boundary={boundary}");
    let resp = app.oneshot(upload_request(Some(&cookie), &ct, Bytes::from(body))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn upload_zero_byte_file_returns_ok() {
    let (app, db, _router, _dir) = setup().await;
    let cookie = login_cookie(&db, "erin@example.com").await;
    let (ct, body) = make_multipart("empty.bin", "application/octet-stream", b"");
    let resp = app.oneshot(upload_request(Some(&cookie), &ct, body)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn healthz_returns_ok() {
    let (app, _db, _router, _dir) = setup().await;
    let resp = app
        .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ── /.well-known (password managers) ─────────────────────────────────────────

/// The well-known routes behind the CSRF guard, as `main` mounts them.
fn well_known_app(base_url: &str) -> Router {
    well_known::router(base_url).layer(axum::middleware::from_fn_with_state(
        csrf::CsrfConfig::from_base_url(base_url),
        csrf::csrf_guard,
    ))
}

#[tokio::test]
async fn well_known_change_password_redirects() {
    let resp = well_known_app("http://localhost:8080")
        .oneshot(get_request("/.well-known/change-password", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()["location"], "/settings");
}

#[tokio::test]
async fn passkey_endpoints_json_has_no_double_slash() {
    let resp = well_known_app("http://localhost:8080/")
        .oneshot(get_request("/.well-known/passkey-endpoints", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "application/json");
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "enroll": "http://localhost:8080/settings",
            "manage": "http://localhost:8080/settings",
        })
    );
}
