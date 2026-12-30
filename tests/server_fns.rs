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
    http::{header, Method, Request, StatusCode},
    Router,
};
use dioxus::server::{DioxusRouterExt, FullstackState, ServerFunction};
use tower::ServiceExt;

use bifrost::api::{ADMIN_ONLY, NOT_AUTHENTICATED};
use bifrost::models::Role;
use bifrost::server::{auth, db};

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
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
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
}
