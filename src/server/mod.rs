//! Server-only modules.
//!
//! Everything in this module is compiled only for the server target
//! (not WASM). The modules are:
//!
//! | Module | Responsibility |
//! |--------|---------------|
//! | [`db`] | SQLite pool initialisation and migrations |
//! | [`storage`] | Pluggable file storage backends |
//! | [`upload`] | Multipart upload handler + share-link generator |
//! | [`chunked`] | Chunked uploads (files over 32 MiB, Cloudflare's 100 MB cap) |
//! | [`download`] | File download + share-link resolution |
//! | [`sessions`] | P2P session CRUD |
//! | [`signaling`] | WebRTC signaling relay over WebSocket |
//! | [`cleanup`] | Background task that deletes expired files/sessions |
//! | [`auth`] | Passwords, sessions, session cookie, user management |
//! | [`challenges`] | Short-lived 2FA and passkey challenges |
//! | [`totp`] | TOTP codes, recovery codes and factor lookup |
//! | [`mfa_policy`] | Who must use 2FA, and resetting a user's factors |
//! | [`passkeys`] | WebAuthn passkeys: registration, login, second factor |
//! | [`ice`] | STUN/TURN configuration for WebRTC peers |
//! | [`csrf`] | Origin / Sec-Fetch-Site / Content-Type guard (CSRF, CSWSH) |
//! | [`well_known`] | `/.well-known` URLs for password managers |

pub mod auth;
pub mod challenges;
pub mod chunked;
pub mod cleanup;
pub mod config;
pub mod csrf;
pub mod db;
pub mod download;
pub mod ice;
pub mod integrations;
pub mod mfa_policy;
pub mod passkeys;
pub mod sessions;
pub mod signaling;
pub mod storage;
pub mod totp;
pub mod upload;
pub mod well_known;
