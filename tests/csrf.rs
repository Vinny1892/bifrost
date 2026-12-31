//! CSRF / CSWSH guard (pentest finding M1).
//!
//! Run with:
//!   cargo test --features server --test csrf

use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    middleware,
    routing::{get, post},
    Router,
};
use tower::ServiceExt;

use bifrost::server::csrf::{check, csrf_guard, origin_of, CsrfConfig, CsrfRejection};

const APP: &str = "https://airdrop.vinny.dev.br";
const SERVER_FN: &str = "/api/get_session_user876157577076300450";

fn cfg() -> CsrfConfig {
    CsrfConfig::from_base_url(APP)
}

fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.insert(*k, HeaderValue::from_static(v));
    }
    h
}

fn post_fn(pairs: &[(&'static str, &'static str)]) -> Result<(), CsrfRejection> {
    check(&Method::POST, SERVER_FN, &headers(pairs), &cfg())
}

// ── Pure decision function ───────────────────────────────────────────────────

#[test]
fn origin_normalisation() {
    assert_eq!(origin_of("https://Airdrop.Vinny.dev.br/").as_deref(), Some(APP));
    assert_eq!(origin_of("http://localhost:8080/x?y").as_deref(), Some("http://localhost:8080"));
    assert_eq!(origin_of("null"), None);
    assert_eq!(origin_of("ftp://x"), None);
    assert_eq!(origin_of("https://user@evil.example"), None);
}

#[test]
fn foreign_origins_are_refused_on_server_fns() {
    for origin in [
        "https://evil.example",
        "null",
        "https://airdrop.vinny.dev.br.evil.example",
        "https://fortuna.vinny.dev.br",
        "http://airdrop.vinny.dev.br",
    ] {
        let mut h = headers(&[("host", "airdrop.vinny.dev.br"), ("content-type", "application/json")]);
        h.insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
        assert_eq!(
            check(&Method::POST, SERVER_FN, &h, &cfg()),
            Err(CsrfRejection::ForeignOrigin),
            "origin {origin} must be refused"
        );
    }
}

#[test]
fn same_site_sibling_fetch_is_refused() {
    assert_eq!(
        post_fn(&[("sec-fetch-site", "same-site"), ("content-type", "application/json")]),
        Err(CsrfRejection::CrossSiteFetch)
    );
    assert_eq!(post_fn(&[("sec-fetch-site", "cross-site")]), Err(CsrfRejection::CrossSiteFetch));
}

#[test]
fn text_plain_and_forms_are_refused_on_server_fns() {
    for ct in ["text/plain", "text/plain;charset=UTF-8", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"] {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
        assert_eq!(
            check(&Method::POST, SERVER_FN, &h, &cfg()),
            Err(CsrfRejection::BadContentType),
            "content-type {ct} must be refused"
        );
    }
}

#[test]
fn legitimate_ui_calls_pass() {
    // Browser, same origin, JSON body.
    assert_eq!(
        post_fn(&[
            ("origin", APP),
            ("sec-fetch-site", "same-origin"),
            ("content-type", "application/json"),
        ]),
        Ok(())
    );
    // Zero-argument server fn: the Dioxus client sends no body and no type.
    assert_eq!(post_fn(&[("origin", APP), ("sec-fetch-site", "same-origin")]), Ok(()));
    // Dev/E2E: base_url differs from the port the browser used, Host matches.
    let dev = CsrfConfig::from_base_url("http://localhost:8080");
    let h = headers(&[("origin", "http://127.0.0.1:41234"), ("host", "127.0.0.1:41234"), ("content-type", "application/json; charset=utf-8")]);
    assert_eq!(check(&Method::POST, SERVER_FN, &h, &dev), Ok(()));
    // ...but an https deployment never trusts a plain-http origin via Host.
    assert_eq!(check(&Method::POST, SERVER_FN, &h, &cfg()), Err(CsrfRejection::ForeignOrigin));
    // Non-browser client (no Origin, no Sec-Fetch-Site).
    assert_eq!(post_fn(&[("content-type", "application/json")]), Ok(()));
}

#[test]
fn upload_keeps_multipart_but_checks_origin() {
    let ok = headers(&[("origin", APP), ("content-type", "multipart/form-data; boundary=abc")]);
    assert_eq!(check(&Method::POST, "/api/upload", &ok, &cfg()), Ok(()));
    let json = headers(&[("origin", APP), ("content-type", "text/plain")]);
    assert_eq!(check(&Method::POST, "/api/upload", &json, &cfg()), Err(CsrfRejection::BadContentType));
    let evil = headers(&[("origin", "https://evil.example"), ("content-type", "multipart/form-data; boundary=abc")]);
    assert_eq!(check(&Method::POST, "/api/upload", &evil, &cfg()), Err(CsrfRejection::ForeignOrigin));
}

#[test]
fn chunked_upload_accepts_octet_stream_only_on_chunk_puts() {
    let chunk = "/api/upload/chunked/2f6b7c1e-0000-4000-8000-000000000000/0";
    let octet = headers(&[("origin", APP), ("content-type", "application/octet-stream")]);
    assert_eq!(check(&Method::PUT, chunk, &octet, &cfg()), Ok(()));
    // Other body types on the chunk path are refused...
    let text = headers(&[("origin", APP), ("content-type", "text/plain")]);
    assert_eq!(check(&Method::PUT, chunk, &text, &cfg()), Err(CsrfRejection::BadContentType));
    // ...and octet-stream is refused everywhere else under /api/.
    for (method, path) in [
        (Method::POST, "/api/upload/chunked"),
        (Method::POST, "/api/upload/chunked/2f6b7c1e-0000-4000-8000-000000000000/complete"),
        (Method::POST, "/api/upload"),
        (Method::POST, SERVER_FN),
        (Method::PUT, "/api/other/thing"),
    ] {
        assert_eq!(check(&method, path, &octet, &cfg()), Err(CsrfRejection::BadContentType), "{method} {path}");
    }
    // The JSON start request and the body-less complete/abort calls pass.
    let json = headers(&[("origin", APP), ("content-type", "application/json")]);
    assert_eq!(check(&Method::POST, "/api/upload/chunked", &json, &cfg()), Ok(()));
    let bare = headers(&[("origin", APP)]);
    let complete = "/api/upload/chunked/2f6b7c1e-0000-4000-8000-000000000000/complete";
    assert_eq!(check(&Method::POST, complete, &bare, &cfg()), Ok(()));
    assert_eq!(check(&Method::DELETE, "/api/upload/chunked/2f6b7c1e-0000-4000-8000-000000000000", &bare, &cfg()), Ok(()));
    // Origin rules are unchanged.
    let evil = headers(&[("origin", "https://evil.example"), ("content-type", "application/octet-stream")]);
    assert_eq!(check(&Method::PUT, chunk, &evil, &cfg()), Err(CsrfRejection::ForeignOrigin));
}

#[test]
fn websocket_upgrade_checks_origin() {
    let ws = "/ws/signal/2f6b7c1e-0000-4000-8000-000000000000";
    let evil = headers(&[("origin", "https://evil.example"), ("upgrade", "websocket")]);
    assert_eq!(check(&Method::GET, ws, &evil, &cfg()), Err(CsrfRejection::ForeignOrigin));
    let sibling = headers(&[("origin", "https://grafana.vinny.dev.br"), ("upgrade", "websocket")]);
    assert_eq!(check(&Method::GET, ws, &sibling, &cfg()), Err(CsrfRejection::ForeignOrigin));
    let ours = headers(&[("origin", APP), ("upgrade", "websocket"), ("sec-fetch-site", "same-origin")]);
    assert_eq!(check(&Method::GET, ws, &ours, &cfg()), Ok(()));
}

#[test]
fn plain_gets_are_untouched() {
    // Navigations from other sites (share links, /f/ downloads) keep working.
    let h = headers(&[("sec-fetch-site", "cross-site"), ("origin", "https://evil.example")]);
    assert_eq!(check(&Method::GET, "/share/abc", &h, &cfg()), Ok(()));
    assert_eq!(check(&Method::GET, "/", &h, &cfg()), Ok(()));
}

// ── Wired as Axum middleware ─────────────────────────────────────────────────

fn app() -> Router {
    Router::new()
        .route(SERVER_FN, post(|| async { "{\"role\":\"Admin\"}" }))
        .route("/ws/signal/{sid}", get(|| async { "would upgrade" }))
        .route("/share/{token}", get(|| async { "file" }))
        .layer(middleware::from_fn_with_state(cfg(), csrf_guard))
}

async fn status(req: Request<Body>) -> StatusCode {
    app().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn pentest_repro_gets_403() {
    // The exact Troia repro: foreign Origin + text/plain.
    let req = Request::post(SERVER_FN)
        .header("host", "airdrop.vinny.dev.br")
        .header("origin", "https://evil.example")
        .header("content-type", "text/plain")
        .header("cookie", "bifrost_session=x")
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(status(req).await, StatusCode::FORBIDDEN);

    // text/plain alone (no Origin) is refused too.
    let req = Request::post(SERVER_FN).header("content-type", "text/plain").body(Body::from("{}")).unwrap();
    assert_eq!(status(req).await, StatusCode::FORBIDDEN);

    // Foreign Origin with JSON is refused.
    let req = Request::post(SERVER_FN)
        .header("origin", "https://evil.example")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(status(req).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ws_upgrade_from_foreign_origin_gets_403() {
    let req = Request::get("/ws/signal/abc?role=receiver")
        .header("origin", "https://evil.example")
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Body::empty())
        .unwrap();
    assert_eq!(status(req).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn same_origin_ui_flow_passes() {
    let req = Request::post(SERVER_FN)
        .header("host", "airdrop.vinny.dev.br")
        .header("origin", APP)
        .header("sec-fetch-site", "same-origin")
        .body(Body::empty())
        .unwrap();
    assert_eq!(status(req).await, StatusCode::OK);

    let req = Request::get("/share/tok")
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .unwrap();
    assert_eq!(status(req).await, StatusCode::OK);
}
