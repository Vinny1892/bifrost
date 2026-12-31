//! Cross-site request forgery (CSRF) and cross-site WebSocket hijacking
//! (CSWSH) protection.
//!
//! The session cookie is `SameSite=Lax`, which only stops *cross-site*
//! requests. Every sibling subdomain of the registrable domain (for example
//! any `*.vinny.dev.br`) is *same-site*, so the browser still attaches the
//! cookie to requests it makes to Bifrost. A `text/plain` POST is a CORS
//! "simple request" (no preflight), and a WebSocket upgrade is never
//! preflighted, so without this layer a page on any sibling origin could call
//! admin server functions or join signaling sessions as the signed-in user.
//!
//! The layer guards every unsafe request (anything but `GET`, `HEAD`,
//! `OPTIONS`) and every WebSocket upgrade (`/ws/*`):
//!
//! 1. `Origin`, when present, must be this application's own origin — the
//!    origin of `server.base_url`, or `scheme://<Host header>`. `null` and
//!    look-alikes (`https://app.example.evil`) are refused.
//! 2. `Sec-Fetch-Site`, when present, must be `same-origin` or `none`
//!    (`same-site` is exactly the sibling-subdomain attack).
//! 3. Server-function calls under `/api/` must not carry a non-JSON body
//!    type: `Content-Type`, when present, must be `application/json` (the
//!    Dioxus client sends JSON, or no body and no type for zero-argument
//!    functions). `/api/upload` keeps `multipart/form-data`, and chunk
//!    `PUT`s under `/api/upload/chunked/` send `application/octet-stream`.
//!    This forces a preflight on any cross-origin attempt to send a body.
//!
//! Requests without `Origin` and without `Sec-Fetch-Site` come from
//! non-browser clients (curl, scripts); browsers always send `Origin` on
//! cross-origin POSTs and on WebSocket upgrades, so they cannot reach that
//! branch from another site.

use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

/// Path of the multipart upload endpoint (the only `/api/` POST that is not JSON).
const UPLOAD_PATH: &str = "/api/upload";

/// Prefix of the chunked-upload endpoints; their chunk `PUT`s carry raw bytes.
const CHUNKED_PREFIX: &str = "/api/upload/chunked/";

/// Why a request was refused. The text is safe to return to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrfRejection {
    /// `Origin` is present and is not this application's origin.
    ForeignOrigin,
    /// `Sec-Fetch-Site` says the request came from another origin.
    CrossSiteFetch,
    /// A server function was called with a non-JSON body type.
    BadContentType,
}

impl CsrfRejection {
    pub fn message(self) -> &'static str {
        match self {
            Self::ForeignOrigin => "cross-origin request refused",
            Self::CrossSiteFetch => "cross-site request refused",
            Self::BadContentType => "unsupported content type",
        }
    }
}

impl IntoResponse for CsrfRejection {
    fn into_response(self) -> Response {
        (StatusCode::FORBIDDEN, self.message()).into_response()
    }
}

/// Configuration for the layer: the application's public origin.
#[derive(Debug, Clone, Default)]
pub struct CsrfConfig {
    /// Normalised origin of `server.base_url` (`scheme://host[:port]`,
    /// lowercase), if it parses.
    pub allowed_origin: Option<String>,
}

impl CsrfConfig {
    pub fn from_base_url(base_url: &str) -> Self {
        Self {
            allowed_origin: origin_of(base_url),
        }
    }
}

/// `scheme://authority` of a URL, lowercase, without path or trailing slash.
pub fn origin_of(url: &str) -> Option<String> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(format!("{scheme}://{}", authority.to_ascii_lowercase()))
}

fn header_str(headers: &HeaderMap, name: impl header::AsHeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn origin_allowed(origin: &str, headers: &HeaderMap, cfg: &CsrfConfig) -> bool {
    let Some(origin) = origin_of(origin) else {
        // `null`, opaque or malformed origins are never ours.
        return false;
    };
    if cfg.allowed_origin.as_deref() == Some(origin.as_str()) {
        return true;
    }
    // Same origin as the Host the browser addressed (covers dev/E2E, where
    // base_url may name a different host or port than the browser used).
    // An https deployment never accepts a plain-http origin (MITM'd page).
    let https_only = cfg.allowed_origin.as_deref().is_some_and(|o| o.starts_with("https://"));
    match (header_str(headers, header::HOST), origin.split_once("://")) {
        (Some(host), Some((scheme, authority))) => {
            host.eq_ignore_ascii_case(authority) && (!https_only || scheme == "https")
        }
        _ => false,
    }
}

fn is_websocket_upgrade(path: &str, headers: &HeaderMap) -> bool {
    path.starts_with("/ws/")
        || header_str(headers, header::UPGRADE).is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
}

/// Pure decision function, unit-testable without a server.
pub fn check(method: &Method, path: &str, headers: &HeaderMap, cfg: &CsrfConfig) -> Result<(), CsrfRejection> {
    let safe_method = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if safe_method && !is_websocket_upgrade(path, headers) {
        return Ok(());
    }

    if let Some(origin) = header_str(headers, header::ORIGIN) {
        if !origin_allowed(origin, headers, cfg) {
            return Err(CsrfRejection::ForeignOrigin);
        }
    } else if headers.contains_key(header::ORIGIN) {
        // Present but not valid UTF-8/visible ASCII.
        return Err(CsrfRejection::ForeignOrigin);
    }

    if let Some(site) = header_str(headers, "sec-fetch-site") {
        if !(site.eq_ignore_ascii_case("same-origin") || site.eq_ignore_ascii_case("none")) {
            return Err(CsrfRejection::CrossSiteFetch);
        }
    }

    if !safe_method && path.starts_with("/api/") {
        if let Some(value) = headers.get(header::CONTENT_TYPE) {
            let ct = value.to_str().unwrap_or_default();
            let mime = ct.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
            let ok = if path == UPLOAD_PATH {
                mime == "multipart/form-data"
            } else if *method == Method::PUT && path.starts_with(CHUNKED_PREFIX) {
                mime == "application/octet-stream"
            } else {
                mime == "application/json"
            };
            if !ok {
                return Err(CsrfRejection::BadContentType);
            }
        }
    }

    Ok(())
}

/// Axum middleware: refuse forged cross-origin requests with `403`.
pub async fn csrf_guard(State(cfg): State<CsrfConfig>, req: Request<Body>, next: Next) -> Response {
    match check(req.method(), req.uri().path(), req.headers(), &cfg) {
        Ok(()) => next.run(req).await,
        Err(rejection) => {
            tracing::warn!(
                method = %req.method(),
                path = %req.uri().path(),
                reason = rejection.message(),
                "csrf guard refused request"
            );
            rejection.into_response()
        }
    }
}
