//! `/.well-known` URLs that password managers look up (1Password, iCloud
//! Keychain). Public: they only say where the settings page is.

use axum::{
    http::{header, StatusCode},
    routing::get,
    Json, Router,
};

/// `change-password` (302 to `/settings`) and `passkey-endpoints` (where to
/// enrol and manage passkeys, on `base_url`).
pub fn router(base_url: &str) -> Router {
    let settings = format!("{}/settings", base_url.trim().trim_end_matches('/'));
    let endpoints = serde_json::json!({ "enroll": settings, "manage": settings });
    Router::new()
        .route(
            "/.well-known/change-password",
            get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/settings")]) }),
        )
        .route(
            "/.well-known/passkey-endpoints",
            get(move || std::future::ready(Json(endpoints.clone()))),
        )
}
