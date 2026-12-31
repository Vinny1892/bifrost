//! Data models shared between the client (WASM) and the server.
//!
//! All types in this module implement [`serde::Serialize`] and
//! [`serde::Deserialize`] so they can be sent over the network as JSON or
//! via Dioxus server-function serialisation.

pub mod auth;
pub mod file;
pub mod session;

pub use auth::{
    EnrollResult, LoginResponse, LoginStep, PasskeyChallenge, Role, SecurityStatus,
    TotpEnrollmentView, UserInfo, UserSummary,
};
#[cfg_attr(target_arch = "wasm32", allow(unused_imports))]
pub use auth::PasskeyInfo;
pub use file::{FileInfo, ShareLinkResponse, UploadResponse};
pub use session::CreateSessionResponse;
#[cfg(feature = "server")]
pub use session::{P2pSession, SessionState, SignalMessage};

/// A single row from the `server_config` table.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct AppConfigEntry {
    pub key: String,
    pub value: String,
}

/// Where an integration's settings come from.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq)]
pub enum IntegrationSource {
    /// `bifrost.toml` / environment variables: read-only in the UI.
    Environment,
    /// Saved by an admin in Settings → Integrations (encrypted database).
    Settings,
    /// Not configured.
    None,
}

/// Cloudflare R2 status for the admin UI. Never carries the secret key.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct R2Status {
    pub source: IntegrationSource,
    pub bucket: String,
    pub endpoint: String,
    /// First characters of the access key ID, e.g. `"a1b2…"`.
    pub access_key_hint: String,
    /// Live files currently stored on R2 and their total size.
    pub files_on_r2: i64,
    pub bytes_on_r2: i64,
    /// Share of each quota kept on local disk (0 = all new uploads go to R2).
    pub local_ratio: u8,
}

/// Cloudflare TURN status for the admin UI. Never carries the API token.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct TurnStatus {
    pub source: IntegrationSource,
    pub key_id: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct IntegrationStatus {
    pub r2: R2Status,
    pub turn: TurnStatus,
}
