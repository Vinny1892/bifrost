//! Authentication and authorisation types shared between client and server.

use serde::{Deserialize, Serialize};

/// Access level granted to a user account.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Role {
    Admin,
    User,
    Guest,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "ADMIN",
            Role::User => "USER",
            Role::Guest => "GUEST",
        }
    }
}

impl std::str::FromStr for Role {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ADMIN" => Ok(Role::Admin),
            "USER" => Ok(Role::User),
            "GUEST" => Ok(Role::Guest),
            other => Err(format!("unknown role: {other}")),
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returned by the `login_user` server function on success.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoginResponse {
    /// Opaque session token — store client-side and pass to authenticated calls.
    pub token: String,
    pub email: String,
    pub role: Role,
}

/// What `login_user` answers after a correct password.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "step")]
pub enum LoginStep {
    /// Signed in: the session cookie is set.
    Session(LoginResponse),
    /// The user has a second factor: finish with a code (or passkey). Only the
    /// `bifrost_mfa` challenge cookie is set.
    SecondFactor { email: String, totp: bool, passkey: bool },
    /// 2FA is required and the user has no factor yet: enrol one first. Only
    /// the `bifrost_mfa` challenge cookie is set.
    Enroll { email: String },
}

/// A TOTP secret waiting for its first code, to add to an authenticator app.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
// Built by the server; the browser pages that read it come with the 2FA UI.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub struct TotpEnrollmentView {
    pub otpauth_url: String,
    /// Base32, for typing in by hand.
    pub secret: String,
    /// PNG of the QR code of `otpauth_url`.
    pub qr_png_base64: String,
}

/// Result of confirming a TOTP enrolment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
// Built by the server; the browser pages that read it come with the 2FA UI.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub struct EnrollResult {
    /// Shown once; empty when the user still had unused codes.
    pub recovery_codes: Vec<String>,
    /// `true` when the enrolment finished a login and set the session cookie.
    pub signed_in: bool,
}

/// A registered passkey, as listed in Settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
// Built by the server; the browser pages that read it come with the 2FA UI.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub struct PasskeyInfo {
    pub id: String,
    pub name: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

/// A started passkey ceremony: the options for `navigator.credentials` and
/// the id the finishing call must send back. `challenge_id` is empty when the
/// ceremony lives in the `bifrost_mfa` challenge (enrolment at login).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
// Built by the server; the browser pages that read it come with the 2FA UI.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub struct PasskeyChallenge {
    pub challenge_id: String,
    /// JSON of the WebAuthn options (`{"publicKey": …}`).
    pub options: String,
}

/// The signed-in user's second factors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
// Built by the server; the browser pages that read it come with the 2FA UI.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub struct SecurityStatus {
    pub totp: bool,
    pub passkeys: Vec<PasskeyInfo>,
    pub recovery_left: u32,
    /// Whether the user's role must have a second factor.
    pub required: bool,
}

/// Lightweight user info returned by `get_session_user`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct UserInfo {
    pub id: String,
    pub email: String,
    pub role: Role,
}

/// A user row as shown in the admin user list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserSummary {
    pub id: String,
    pub email: String,
    pub role: Role,
    pub created_at: String,
    /// Bytes stored in files that have not expired yet.
    pub used_bytes: i64,
    /// Per-user quota override: `None` = global default, `Some(0)` = unlimited.
    pub quota_bytes: Option<i64>,
}
