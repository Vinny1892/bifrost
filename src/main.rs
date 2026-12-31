//! Application entry point.
//!
//! # Server mode
//!
//! Starts an Axum HTTP server on `0.0.0.0:8080` (or configured address).
//! The router exposes:
//!
//! * `POST /api/upload`               — multipart file upload (signed in)
//! * `/api/upload/chunked[/…]`        — chunked upload of big files (signed in)
//! * `GET  /f/:file_id`               — streaming file download
//! * `GET  /share/:token`             — 10-minute share-link download
//! * `GET  /api/ice-config?session=`  — STUN/TURN servers for a P2P session
//! * `GET  /ws/signal/:session_id`    — WebRTC signaling WebSocket
//! * `GET  /healthz`                  — liveness/readiness probe
//! * `GET  /.well-known/change-password`, `/.well-known/passkey-endpoints`
//!   (public, for password managers)
//!
//! Dioxus server functions (`get_file_info`, `generate_share_link`,
//! `create_p2p_session`) are available via the fullstack runtime on the
//! standard server-function endpoint.
//!
//! A background task runs hourly to purge expired files and sessions.
//!
//! # Client mode (`feature = "web"`)
//!
//! Calls `dioxus::launch(App)` which mounts the WASM application.

mod api;
mod app;
mod components;
mod models;
mod pages;

#[cfg(all(not(target_arch = "wasm32"), feature = "server"))]
mod server;

use app::App;

fn main() {
    #[cfg(feature = "server")]
    {
        let runtime = tokio::runtime::Runtime::new().expect("failed to create tokio runtime");
        let args: Vec<String> = std::env::args().collect();
        match args.get(1).map(String::as_str) {
            // `bifrost backup <dest>`: encrypted, consistent copy of the live DB.
            Some("backup") => {
                let Some(dest) = args.get(2) else {
                    eprintln!("usage: bifrost backup <destination.db>");
                    std::process::exit(2);
                };
                if let Err(e) = runtime.block_on(run_backup(dest)) {
                    eprintln!("backup failed: {e}");
                    std::process::exit(1);
                }
            }
            // `bifrost reset-2fa <email>`: way back in for a user who lost their factors.
            Some("reset-2fa") => {
                let Some(email) = args.get(2) else {
                    eprintln!("usage: bifrost reset-2fa <email>");
                    std::process::exit(2);
                };
                if let Err(e) = runtime.block_on(run_reset_2fa(email)) {
                    eprintln!("reset-2fa failed: {e}");
                    std::process::exit(1);
                }
            }
            _ => runtime.block_on(run_server()),
        }
    }

    #[cfg(not(feature = "server"))]
    {
        dioxus::launch(App);
    }
}

// ── CLI subcommands ───────────────────────────────────────────────────────────

/// What every subcommand needs: the configured database, its key and its URL.
#[cfg(feature = "server")]
struct CliDb {
    pool: sqlx::SqlitePool,
    key: String,
    url: String,
}

#[cfg(feature = "server")]
async fn open_cli_db() -> anyhow::Result<CliDb> {
    let _ = dotenvy::dotenv();
    let cfg = server::config::BifrostConfig::load();
    let key = cfg
        .database
        .key
        .ok_or_else(|| anyhow::anyhow!("BIFROST_DB_KEY is not set"))?;
    let url = cfg.database.url;
    let pool = server::db::init_db(&url, &key).await?;
    Ok(CliDb { pool, key, url })
}

#[cfg(feature = "server")]
async fn run_backup(dest: &str) -> anyhow::Result<()> {
    let db = open_cli_db().await?;
    server::db::backup_to(&db.pool, std::path::Path::new(dest), &db.key).await?;
    println!("encrypted backup written to {dest} (same BIFROST_DB_KEY)");
    Ok(())
}

#[cfg(feature = "server")]
async fn run_reset_2fa(email: &str) -> anyhow::Result<()> {
    let db = open_cli_db().await?;
    // The URL tells a wrong working directory (a new, empty DB) from a typo.
    server::mfa_policy::reset_by_email(&db.pool, email)
        .await
        .map_err(|e| match e.to_string().as_str() {
            "user not found" => anyhow::anyhow!("user not found: {email} (database: {})", db.url),
            _ => e,
        })?;
    println!("2FA reset for {email}; sessions revoked");
    Ok(())
}

// ── Server entry point ────────────────────────────────────────────────────────

#[cfg(feature = "server")]
async fn run_server() {
    use std::sync::Arc;

    use axum::{extract::DefaultBodyLimit, routing, Router};
    use dioxus::prelude::{DioxusRouterExt, ServeConfig};
    use server::{
        auth::seed_admin_if_empty,
        chunked::{self, UploadSessions},
        cleanup,
        config::BifrostConfig,
        db::{init_db, set_global_pool},
        download::{download_handler, health_handler, share_link_handler},
        ice::{ice_config_handler, IceState},
        signaling::{signaling_ws_handler, SignalingRegistry, SignalingState},
        storage::{LocalStorage, S3Storage, StorageRouter},
        upload::{upload_handler, AppState},
    };
    use server::config::QuotaBytes;

    // Load .env file if present. Must run BEFORE BifrostConfig::load() so
    // env vars from .env are visible. dotenvy never overwrites existing
    // env vars, so `dx serve`'s PORT/IP take precedence automatically.
    let _ = dotenvy::dotenv();

    let cfg = BifrostConfig::load();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(cfg.server.log.parse().unwrap_or_else(|_| {
                    "bifrost=info".parse().unwrap()
                })),
        )
        .init();

    // The whole database is encrypted (SQLCipher); refuse to run without a key.
    let Some(db_key) = cfg.database.key.clone() else {
        tracing::error!(
            "BIFROST_DB_KEY is not set. The database is encrypted and needs a key of at least {} characters \
             (generate one with `openssl rand -hex 32`). Keep it safe: without it the data cannot be read.",
            server::db::MIN_KEY_LEN
        );
        std::process::exit(1);
    };

    let pool = match init_db(&cfg.database.url, &db_key).await {
        Ok(pool) => pool,
        Err(e) => {
            tracing::error!("database init failed: {e}");
            std::process::exit(1);
        }
    };
    set_global_pool(pool.clone());

    seed_admin_if_empty(&pool, &cfg.admin.email, cfg.admin.password.as_deref())
        .await
        .expect("admin seed failed");

    cfg.sync_to_db(&pool)
        .await
        .expect("config sync to db failed");

    // Build storage backends from config
    let local = if let Some(local_cfg) = &cfg.storage.local {
        let backend = LocalStorage::new(&local_cfg.path)
            .await
            .expect("local storage init failed");
        // Uploads cut off by the last shutdown leave temp files behind.
        match backend.remove_stale_parts().await {
            Ok(0) => {}
            Ok(n) => tracing::info!("storage: removed {n} unfinished upload temp files"),
            Err(e) => tracing::warn!("storage: could not sweep unfinished upload temp files: {e}"),
        }
        Some(Arc::new(backend))
    } else {
        None
    };

    let s3 = if let Some(s3_cfg) = &cfg.storage.s3 {
        let backend = S3Storage::new(s3_cfg).expect("S3 storage init failed");
        Some(Arc::new(backend))
    } else {
        None
    };

    if local.is_none() && s3.is_none() {
        panic!("no storage backend configured — add [storage.local] or [storage.s3] to bifrost.toml");
    }

    let router = Arc::new(StorageRouter::new(cfg.storage.clone(), local, s3));

    let max_upload_bytes = match cfg.server.max_upload_size {
        QuotaBytes::Unlimited => None,
        QuotaBytes::Bytes(b) => Some(b),
    };

    let state = AppState {
        db: pool.clone(),
        storage: router.clone(),
        max_upload_bytes,
        uploads: UploadSessions::default(),
    };

    let signaling = SignalingState {
        registry: SignalingRegistry::default(),
        db: pool.clone(),
    };

    let http = reqwest::Client::new();
    let turn = std::sync::Arc::new(std::sync::RwLock::new(cfg.turn.clone()));

    // R2/TURN saved in Settings → Integrations (env/TOML values win).
    let integrations = server::integrations::Integrations::new(
        cfg.storage.s3.clone(),
        &cfg.turn,
        router.clone(),
        turn.clone(),
        http.clone(),
    );
    integrations.load_saved(&pool).await;
    server::integrations::set_global(integrations);

    let ice = IceState {
        db: pool.clone(),
        turn,
        http,
    };

    if cfg.server.cookie_secure() {
        tracing::info!("session cookie: Secure");
    } else {
        tracing::warn!("session cookie is NOT Secure (base_url is not https); set COOKIE_SECURE=true behind a TLS proxy");
    }
    // The global copy is read by server functions; it never needs the DB key.
    let mut global_cfg = cfg.clone();
    global_cfg.database.key = None;
    server::config::set_global(global_cfg);

    tokio::spawn(cleanup::run(pool, router));
    tokio::spawn(cleanup::run_upload_reaper(state.uploads.clone()));

    // Multipart framing adds a little on top of the file itself.
    let body_limit = match max_upload_bytes {
        Some(max) => DefaultBodyLimit::max(usize::try_from(max).unwrap_or(usize::MAX).saturating_add(1024 * 1024)),
        None => DefaultBodyLimit::disable(),
    };

    // Custom API routes (state fully resolved → Router<()>). No CORS layer:
    // the UI is same-origin, and other sites must not call these.
    let api_router: Router = Router::new()
        .route("/api/upload", routing::post(upload_handler).layer(body_limit))
        // Chunked uploads (files over 32 MiB; Cloudflare refuses requests over
        // 100 MB). The chunk handler reads the raw body and enforces the chunk
        // size itself, so no body-limit layer applies to it.
        .route("/api/upload/chunked", routing::post(chunked::init_handler))
        .route("/api/upload/chunked/{upload_id}", routing::delete(chunked::abort_handler))
        .route("/api/upload/chunked/{upload_id}/complete", routing::post(chunked::complete_handler))
        .route("/api/upload/chunked/{upload_id}/{index}", routing::put(chunked::chunk_handler))
        .route("/f/{file_id}", routing::get(download_handler))
        .route("/share/{token}", routing::get(share_link_handler))
        .route("/healthz", routing::get(health_handler))
        .with_state(state.clone())
        .route("/api/ice-config", routing::get(ice_config_handler).with_state(ice))
        .route(
            "/ws/signal/{session_id}",
            routing::get(signaling_ws_handler).with_state(signaling),
        );

    // Dioxus fullstack router: serves assets, server functions, and SSR fallback.
    // We merge the API router FIRST so those routes take priority.
    // The CSRF guard wraps everything (server functions included): unsafe
    // requests and WebSocket upgrades from another origin get 403.
    let csrf = server::csrf::CsrfConfig::from_base_url(&cfg.server.base_url);
    if csrf.allowed_origin.is_none() {
        tracing::warn!("server.base_url is not an http(s) URL; CSRF guard only accepts the Host origin");
    }
    let router = Router::new()
        .serve_dioxus_application(ServeConfig::new(), App)
        .merge(api_router)
        .merge(server::well_known::router(&cfg.server.base_url))
        .layer(axum::middleware::from_fn_with_state(csrf, server::csrf::csrf_guard));

    // `fullstack_address_or_localhost` reads IP/PORT set by `dx serve`.
    // In production (no dx), it falls back to IP/PORT env vars or 127.0.0.1:8080.
    // We map HOST → IP so users can set HOST in bifrost.toml for production.
    if std::env::var("IP").is_err() {
        std::env::set_var("IP", &cfg.server.host);
    }
    if std::env::var("PORT").is_err() {
        std::env::set_var("PORT", cfg.server.port.to_string());
    }

    let address = dioxus::cli_config::fullstack_address_or_localhost();
    tracing::info!("bifrost listening on http://{address}");

    let listener = tokio::net::TcpListener::bind(address)
        .await
        .unwrap_or_else(|e| panic!("failed to bind to {address}: {e}"));

    axum::serve(listener, router.into_make_service())
        .await
        .expect("server error");
}
