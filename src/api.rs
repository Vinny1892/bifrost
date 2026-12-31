//! Dioxus server functions.
//!
//! This module is compiled on **both** the WASM client and the server target.
//! On the client, the `#[server]` macro replaces the function body with an
//! HTTP request. On the server, the function body runs directly.
//!
//! # Authentication
//!
//! Login sets an HttpOnly `bifrost_session` cookie; the browser sends it with
//! every server-function call, upload and WebSocket. Functions that need a
//! user call [`guard::current_user`] / [`guard::require_admin`]; the token is
//! never readable from page scripts.
//!
//! Internal errors are logged and replaced by a generic message so database
//! or storage details never reach the client.

use dioxus::prelude::*;

use crate::models::{
    AppConfigEntry, CreateSessionResponse, EnrollResult, FileInfo, IntegrationStatus,
    LoginResponse, LoginStep, PasskeyChallenge, SecurityStatus, ShareLinkResponse,
    TotpEnrollmentView, UserInfo, UserSummary,
};

/// Message returned when the request carries no valid session.
pub const NOT_AUTHENTICATED: &str = "not authenticated";

/// Message returned when the pending second-factor / enrolment challenge is
/// missing, expired, used up or no longer applies: start over at the password.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub const LOGIN_EXPIRED: &str = "login expired";

/// Message returned for a wrong TOTP or recovery code.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub const INVALID_CODE: &str = "invalid code";

/// Message returned when a sensitive action needs a fresh second factor.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub const STEP_UP_REQUIRED: &str = "step-up required";

/// Message returned when TOTP is added a second time.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub const TOTP_ALREADY_ENABLED: &str = "totp already enabled";

/// Message returned for a step-up code that was already accepted (e.g. the
/// one just typed at login).
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub const CODE_ALREADY_USED: &str = "code already used, wait for the next one";

/// Message returned when a signed-in non-admin calls an admin function.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub const ADMIN_ONLY: &str = "admin only";

#[cfg(feature = "server")]
mod guard {
    use dioxus::fullstack::{FullstackContext, HeaderMap, HeaderValue};
    use dioxus::prelude::ServerFnError;

    use crate::models::{Role, UserInfo};
    use crate::server::{auth, challenges, db::global_pool, mfa_policy, passkeys, totp};

    /// Logs `e` and returns a generic error for the client.
    pub fn internal(e: impl std::fmt::Display) -> ServerFnError {
        tracing::error!("server function failed: {e}");
        ServerFnError::new("internal error, please try again")
    }

    pub async fn headers() -> Result<HeaderMap, ServerFnError> {
        FullstackContext::extract::<HeaderMap, _>().await
    }

    /// `429 Too Many Requests` with a message for the user.
    pub fn too_many(message: &str) -> ServerFnError {
        ServerFnError::ServerError {
            message: message.to_owned(),
            code: 429,
            details: None,
        }
    }

    /// `401 Unauthorized`: no valid session (or wrong credentials on login).
    pub fn unauthorized(message: &str) -> ServerFnError {
        ServerFnError::ServerError {
            message: message.to_owned(),
            code: 401,
            details: None,
        }
    }

    /// `403 Forbidden`: signed in, but the role may not do this.
    pub fn forbidden(message: &str) -> ServerFnError {
        ServerFnError::ServerError {
            message: message.to_owned(),
            code: 403,
            details: None,
        }
    }

    /// The signed-in user and their session token, or `401`.
    pub async fn current_user() -> Result<(UserInfo, String), ServerFnError> {
        let headers = headers().await?;
        let token = auth::token_from_headers(&headers)
            .ok_or_else(|| unauthorized(super::NOT_AUTHENTICATED))?;
        let user = auth::validate_session(global_pool(), &token)
            .await
            .map_err(|_| unauthorized(super::NOT_AUTHENTICATED))?;
        Ok((user, token))
    }

    /// The signed-in admin: `401` without a session, `403` for other roles.
    pub async fn require_admin() -> Result<UserInfo, ServerFnError> {
        require_admin_session().await.map(|(user, _)| user)
    }

    /// [`require_admin`], also returning the session token (for a step-up).
    pub async fn require_admin_session() -> Result<(UserInfo, String), ServerFnError> {
        let (user, token) = current_user().await?;
        if user.role != Role::Admin {
            return Err(forbidden(super::ADMIN_ONLY));
        }
        Ok((user, token))
    }

    pub fn set_cookie(value: String) {
        if let (Some(ctx), Ok(v)) = (FullstackContext::current(), HeaderValue::from_str(&value)) {
            ctx.add_response_header(dioxus::fullstack::http::header::SET_COOKIE, v);
        }
    }

    pub fn cookie_secure() -> bool {
        crate::server::config::global().server.cookie_secure()
    }

    /// `400 Bad Request` with a message for the user.
    pub fn bad_request(message: &str) -> ServerFnError {
        ServerFnError::ServerError {
            message: message.to_owned(),
            code: 400,
            details: None,
        }
    }

    /// The WebAuthn relying party of `server.base_url`, built per call; `400
    /// "passkeys unavailable on this host"` when it has no domain name.
    pub fn webauthn() -> Result<webauthn_rs::Webauthn, ServerFnError> {
        passkeys::webauthn(&crate::server::config::global().server.base_url)
            .map_err(|_| bad_request(passkeys::UNAVAILABLE))
    }

    /// Maps a passkey ceremony error: a failed verification is `401`, never
    /// `500`; anything else is internal.
    pub fn passkey_error(e: anyhow::Error) -> ServerFnError {
        match e.to_string().as_str() {
            passkeys::VERIFICATION_FAILED => unauthorized(passkeys::VERIFICATION_FAILED),
            passkeys::NO_PASSKEYS => bad_request(passkeys::NO_PASSKEYS),
            passkeys::NAME_TOO_LONG => bad_request(passkeys::NAME_TOO_LONG),
            _ => internal(e),
        }
    }

    /// `429` for a locked-out login (password or code).
    pub fn locked_out() -> ServerFnError {
        too_many("too many failed attempts, try again in 15 minutes")
    }

    /// The live challenge of `kind` named by the `bifrost_mfa` cookie, with
    /// its user id and the normalised e-mail it was started with; `401
    /// "login expired"` otherwise.
    pub async fn pending_challenge(
        headers: &HeaderMap,
        kind: challenges::ChallengeKind,
    ) -> Result<Pending, ServerFnError> {
        let expired = || unauthorized(super::LOGIN_EXPIRED);
        let id = challenges::mfa_from_headers(headers).ok_or_else(expired)?;
        let challenge = challenges::get(global_pool(), &id, kind)
            .await
            .map_err(|_| expired())?;
        let user_id = challenge.user_id.ok_or_else(expired)?;
        let email_key = serde_json::from_str::<serde_json::Value>(&challenge.state_json)
            .ok()
            .and_then(|v| v.get("email")?.as_str().map(str::to_owned))
            .ok_or_else(expired)?;
        Ok(Pending { id, user_id, email_key })
    }

    /// A pending `Mfa` / `Enroll` challenge.
    pub struct Pending {
        pub id: String,
        pub user_id: String,
        /// Lower-cased, trimmed e-mail typed at the password step: the key of
        /// the per-(e-mail, IP) failure counter.
        pub email_key: String,
    }

    /// Who is enrolling a factor: a signed-in user (Settings) or a login that
    /// must enrol before it gets a session.
    pub enum Enroller {
        Session { user: UserInfo, token: String },
        Challenge(Pending),
    }

    /// A live `Enroll` challenge cookie wins (the login in progress must
    /// enrol, whatever session the browser also holds); otherwise a valid
    /// session; else `401`.
    pub async fn enroller(headers: &HeaderMap) -> Result<Enroller, ServerFnError> {
        if challenges::mfa_from_headers(headers).is_some() {
            if let Ok(p) = pending_challenge(headers, challenges::ChallengeKind::Enroll).await {
                return Ok(Enroller::Challenge(p));
            }
        }
        if let Some(token) = auth::token_from_headers(headers) {
            if let Ok(user) = auth::validate_session(global_pool(), &token).await {
                return Ok(Enroller::Session { user, token });
            }
        }
        Err(unauthorized(super::NOT_AUTHENTICATED))
    }

    /// A refused input (`400`, `404` for "user not found"); database errors
    /// stay internal.
    pub fn input_error(e: anyhow::Error) -> ServerFnError {
        if e.downcast_ref::<sqlx::Error>().is_some() {
            return internal(e);
        }
        match e.to_string().as_str() {
            "user not found" => not_found("user not found"),
            message => bad_request(message),
        }
    }

    /// `404 Not Found` with a message for the user.
    pub fn not_found(message: &str) -> ServerFnError {
        ServerFnError::ServerError {
            message: message.to_owned(),
            code: 404,
            details: None,
        }
    }

    /// `409 Conflict` with a message for the user.
    pub fn conflict(message: &str) -> ServerFnError {
        ServerFnError::ServerError {
            message: message.to_owned(),
            code: 409,
            details: None,
        }
    }

    /// Uses up a fresh step-up of this session; `403 "step-up required"`
    /// when there is none.
    pub async fn take_step_up(user_id: &str, token: &str) -> Result<(), ServerFnError> {
        match challenges::take_step_up(global_pool(), user_id, token).await {
            Ok(()) => Ok(()),
            Err(e) if e.to_string() == super::STEP_UP_REQUIRED => {
                Err(forbidden(super::STEP_UP_REQUIRED))
            }
            Err(e) => Err(internal(e)),
        }
    }

    /// [`take_step_up`] when the user has a second factor. Without one there
    /// is nothing to confirm with, and nothing it would protect: the session
    /// alone could enrol a factor and then step up.
    pub async fn step_up_if_enrolled(user_id: &str, token: &str) -> Result<(), ServerFnError> {
        if totp::has_any_factor(global_pool(), user_id).await.map_err(internal)? {
            take_step_up(user_id, token).await?;
        }
        Ok(())
    }

    /// The signed-in admin and their session token; the admin must have a
    /// second factor (`403 "enable 2FA on your own account first"`), since
    /// the 2FA admin actions need a step-up.
    pub async fn enrolled_admin() -> Result<(UserInfo, String), ServerFnError> {
        let (user, token) = require_admin_session().await?;
        if !totp::has_any_factor(global_pool(), &user.id).await.map_err(internal)? {
            return Err(forbidden(mfa_policy::NOT_ENROLLED));
        }
        Ok((user, token))
    }
}

// ── Authentication ────────────────────────────────────────────────────────────

/// Validates `email` + `password`. Without a second factor (and none
/// required) it starts a session and sets the session cookie; otherwise it
/// only sets the `bifrost_mfa` challenge cookie and says what comes next.
///
/// A returned [`LoginResponse::token`] is always empty: the token lives only
/// in the HttpOnly cookie.
#[server]
pub async fn login_user(email: String, password: String) -> Result<LoginStep, ServerFnError> {
    use crate::server::{auth, challenges, challenges::ChallengeKind, db::global_pool};

    let headers = guard::headers().await?;
    if !auth::login_allowed(&headers) {
        return Err(guard::too_many("too many login attempts, try again in a minute"));
    }

    let client_ip = auth::client_ip(&headers);
    let outcome = auth::login_from(global_pool(), &email, &password, client_ip.as_deref())
        .await
        .map_err(|e| match e.to_string().as_str() {
            "invalid credentials" => guard::unauthorized("invalid email or password"),
            "too many attempts" => guard::locked_out(),
            _ => guard::internal(e),
        })?;

    // The challenge remembers the e-mail as typed (normalised) so wrong codes
    // count against the same (e-mail, IP) lockout as wrong passwords.
    let state = serde_json::json!({ "email": auth::email_key(&email) }).to_string();
    let (kind, user_id, step) = match outcome {
        auth::LoginOutcome::Session(resp) => {
            guard::set_cookie(auth::session_cookie(&resp.token, guard::cookie_secure()));
            return Ok(LoginStep::Session(LoginResponse {
                token: String::new(),
                ..resp
            }));
        }
        auth::LoginOutcome::NeedsFactor { user_id, email, totp, passkey } => (
            ChallengeKind::Mfa,
            user_id,
            LoginStep::SecondFactor { email, totp, passkey },
        ),
        auth::LoginOutcome::NeedsEnrollment { user_id, email } => {
            (ChallengeKind::Enroll, user_id, LoginStep::Enroll { email })
        }
    };
    let id = challenges::create(global_pool(), kind, Some(&user_id), &state)
        .await
        .map_err(guard::internal)?;
    guard::set_cookie(challenges::mfa_cookie(&id, guard::cookie_secure()));
    Ok(step)
}

/// Finishes a login with a TOTP code or a recovery code; sets the session
/// cookie. A wrong code counts against the challenge (5 → gone) and against
/// the per-(e-mail, IP) lockout.
#[server]
pub async fn verify_second_factor(code: String) -> Result<LoginResponse, ServerFnError> {
    use crate::server::{auth, challenges, challenges::ChallengeKind, db::global_pool, totp};

    let headers = guard::headers().await?;
    let pending = guard::pending_challenge(&headers, ChallengeKind::Mfa).await?;
    let client_ip = auth::client_ip(&headers);
    let key = auth::failure_key(&pending.email_key, client_ip.as_deref());
    if auth::is_locked_out(&key) {
        return Err(guard::locked_out());
    }

    let pool = global_pool();
    let code = code.trim();
    let ok = if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        let now = chrono::Utc::now().timestamp().max(0) as u64;
        match totp::verify(pool, &pending.user_id, code, now).await {
            Ok(ok) => ok,
            Err(e) if e.to_string() == "too many attempts" => return Err(guard::locked_out()),
            Err(e) => return Err(guard::internal(e)),
        }
    } else {
        // Recovery codes have no throttle of their own: the challenge and
        // the lockout below are what limit guessing.
        totp::use_recovery_code(pool, &pending.user_id, code)
            .await
            .map_err(guard::internal)?
    };
    if !ok {
        challenges::fail(pool, &pending.id).await.map_err(guard::internal)?;
        auth::record_failure(&key);
        return Err(guard::unauthorized(INVALID_CODE));
    }

    // Single use: only one concurrent finisher gets the challenge.
    let challenge = challenges::take(pool, &pending.id, ChallengeKind::Mfa)
        .await
        .map_err(|_| guard::unauthorized(LOGIN_EXPIRED))?;
    if challenge.user_id.as_deref() != Some(pending.user_id.as_str()) {
        return Err(guard::unauthorized(LOGIN_EXPIRED));
    }
    let resp = auth::create_session_with_factor(pool, &pending.user_id, false)
        .await
        .map_err(|e| match e.to_string().as_str() {
            "user not found" => guard::unauthorized(LOGIN_EXPIRED),
            _ => guard::internal(e),
        })?;
    auth::clear_failures(&key);
    // One Set-Cookie per response: the stale `bifrost_mfa` expires by itself.
    guard::set_cookie(auth::session_cookie(&resp.token, guard::cookie_secure()));
    Ok(LoginResponse {
        token: String::new(),
        ..resp
    })
}

/// Starts a TOTP enrolment: from Settings (signed in), or from a login that
/// must enrol first (`Enroll` challenge cookie).
#[server]
pub async fn enroll_totp_begin() -> Result<TotpEnrollmentView, ServerFnError> {
    use crate::server::{challenges, db::global_pool, totp};

    let headers = guard::headers().await?;
    let pool = global_pool();
    // The pending secret is bound to what started it, and only a confirm
    // from the same session (or the same Enroll challenge) turns it on.
    let (user_id, email, binding) = match guard::enroller(&headers).await? {
        guard::Enroller::Session { user, token } => {
            // Answered before a step-up is spent on it.
            if totp::is_enabled(pool, &user.id).await.map_err(guard::internal)? {
                return Err(guard::bad_request(TOTP_ALREADY_ENABLED));
            }
            // Adding to an existing factor needs a fresh step-up. The pending
            // secret it creates is the authorisation confirm relies on.
            guard::step_up_if_enrolled(&user.id, &token).await?;
            (user.id, user.email, challenges::session_hash(&token))
        }
        guard::Enroller::Challenge(pending) => {
            // Only the password was proven: never add to an existing factor.
            if totp::has_any_factor(pool, &pending.user_id).await.map_err(guard::internal)? {
                return Err(guard::unauthorized(LOGIN_EXPIRED));
            }
            let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = ?")
                .bind(&pending.user_id)
                .fetch_optional(pool)
                .await
                .map_err(guard::internal)?
                .ok_or_else(|| guard::unauthorized(LOGIN_EXPIRED))?;
            (pending.user_id, email, challenges::session_hash(&pending.id))
        }
    };
    let e = totp::begin(pool, &user_id, &email, &binding)
        .await
        .map_err(|e| match e.to_string().as_str() {
            TOTP_ALREADY_ENABLED => guard::bad_request(TOTP_ALREADY_ENABLED),
            _ => guard::internal(e),
        })?;
    Ok(TotpEnrollmentView {
        otpauth_url: e.otpauth_url,
        secret: e.secret_base32,
        qr_png_base64: e.qr_png_base64,
    })
}

/// Confirms the pending TOTP with a current code. The user's other sessions
/// are signed out. On the enrolment-at-login path it also starts the session
/// (`signed_in: true`) and sets the session cookie.
#[server]
pub async fn enroll_totp_confirm(code: String) -> Result<EnrollResult, ServerFnError> {
    use crate::server::{auth, challenges, challenges::ChallengeKind, db::global_pool, totp};

    let headers = guard::headers().await?;
    let pool = global_pool();
    match guard::enroller(&headers).await? {
        guard::Enroller::Session { user, token } => {
            // No step-up here: the pending secret is bound to this session
            // and exists only because enroll_totp_begin allowed it (first
            // factor, or a step-up); adding a first factor drops it.
            let recovery_codes = totp::confirm(pool, &user.id, &code, &challenges::session_hash(&token))
                .await
                .map_err(|e| match e.to_string().as_str() {
                    "invalid code" => guard::unauthorized(INVALID_CODE),
                    "no totp enrollment pending" => guard::bad_request("no totp enrollment pending"),
                    _ => guard::internal(e),
                })?;
            auth::revoke_other_sessions(pool, &user.id, &token)
                .await
                .map_err(guard::internal)?;
            Ok(EnrollResult { recovery_codes, signed_in: false })
        }
        guard::Enroller::Challenge(pending) => {
            if totp::has_any_factor(pool, &pending.user_id).await.map_err(guard::internal)? {
                return Err(guard::unauthorized(LOGIN_EXPIRED));
            }
            let binding = challenges::session_hash(&pending.id);
            let recovery_codes = match totp::confirm(pool, &pending.user_id, &code, &binding).await {
                Ok(codes) => codes,
                Err(e) if e.to_string() == "invalid code" => {
                    challenges::fail(pool, &pending.id).await.map_err(guard::internal)?;
                    return Err(guard::unauthorized(INVALID_CODE));
                }
                Err(e) if e.to_string() == "no totp enrollment pending" => {
                    return Err(guard::bad_request("no totp enrollment pending"));
                }
                Err(e) => return Err(guard::internal(e)),
            };
            challenges::take(pool, &pending.id, ChallengeKind::Enroll)
                .await
                .map_err(|_| guard::unauthorized(LOGIN_EXPIRED))?;
            // First factor: sign out every older session, then start this one,
            // only if the user and the factor still exist.
            let resp = auth::create_session_with_factor(pool, &pending.user_id, true)
                .await
                .map_err(|e| match e.to_string().as_str() {
                    "user not found" => guard::unauthorized(LOGIN_EXPIRED),
                    _ => guard::internal(e),
                })?;
            let client_ip = auth::client_ip(&headers);
            auth::clear_failures(&auth::failure_key(&pending.email_key, client_ip.as_deref()));
            guard::set_cookie(auth::session_cookie(&resp.token, guard::cookie_secure()));
            Ok(EnrollResult { recovery_codes, signed_in: true })
        }
    }
}

// ── Passkeys ──────────────────────────────────────────────────────────────────

/// The origin passkeys work on (that of `server.base_url`), or `""` when it has
/// no domain name. Public: the login page hides passkeys on any other host.
#[server]
pub async fn passkey_origin() -> Result<String, ServerFnError> {
    use crate::server::{config, passkeys};

    Ok(passkeys::relying_party(&config::global().server.base_url)
        .map(|(_, url)| url.origin().ascii_serialization())
        .unwrap_or_default())
}

/// Starts a passwordless passkey login (conditional UI or the button). No
/// session and no cookie: the challenge id travels in the body, so a pending
/// second-factor or enrolment cookie is left alone. The options carry
/// `mediation: "conditional"`; the button path strips it.
#[server]
pub async fn passkey_login_start() -> Result<PasskeyChallenge, ServerFnError> {
    use crate::server::{auth, db::global_pool, passkeys};

    let headers = guard::headers().await?;
    if !auth::passkey_start_allowed(&headers) {
        return Err(guard::too_many("too many login attempts, try again in a minute"));
    }
    let wa = guard::webauthn()?;
    let (challenge_id, options) = passkeys::login_start(global_pool(), &wa)
        .await
        .map_err(|e| match e.to_string().as_str() {
            passkeys::TOO_MANY_LOGINS => guard::too_many("too many login attempts, try again in a minute"),
            _ => guard::internal(e),
        })?;
    Ok(PasskeyChallenge { challenge_id, options })
}

/// Finishes a passkey login and sets the session cookie. Any failure is `401
/// "passkey verification failed"`; the challenge is used up either way.
#[server]
pub async fn passkey_login_finish(
    challenge_id: String,
    credential: String,
) -> Result<LoginResponse, ServerFnError> {
    use crate::server::{auth, db::global_pool, passkeys};

    let headers = guard::headers().await?;
    if !auth::login_allowed(&headers) {
        return Err(guard::too_many("too many login attempts, try again in a minute"));
    }
    let wa = guard::webauthn()?;
    let pool = global_pool();
    let user_id = passkeys::login_finish(pool, &wa, &challenge_id, &credential)
        .await
        .map_err(guard::passkey_error)?;
    let resp = auth::create_session_with_factor(pool, &user_id, false)
        .await
        .map_err(|e| match e.to_string().as_str() {
            "user not found" => guard::unauthorized(passkeys::VERIFICATION_FAILED),
            _ => guard::internal(e),
        })?;
    guard::set_cookie(auth::session_cookie(&resp.token, guard::cookie_secure()));
    Ok(LoginResponse {
        token: String::new(),
        ..resp
    })
}

/// Starts finishing a password login with a passkey instead of a code: an
/// assertion limited to that user's passkeys, kept in the `Mfa` challenge.
/// Returns the options JSON.
#[server]
pub async fn passkey_factor_start() -> Result<String, ServerFnError> {
    use crate::server::{challenges::ChallengeKind, db::global_pool, passkeys};

    let headers = guard::headers().await?;
    let pending = guard::pending_challenge(&headers, ChallengeKind::Mfa).await?;
    let wa = guard::webauthn()?;
    passkeys::factor_start(global_pool(), &wa, &pending.user_id, &pending.id)
        .await
        .map_err(|e| match e.to_string().as_str() {
            "challenge expired" => guard::unauthorized(LOGIN_EXPIRED),
            _ => guard::passkey_error(e),
        })
}

/// Finishes a password login with the passkey assertion; sets the session
/// cookie. A failed assertion counts like a wrong code (challenge attempts
/// and the per-(e-mail, IP) lockout).
#[server]
pub async fn passkey_factor_finish(credential: String) -> Result<LoginResponse, ServerFnError> {
    use crate::server::{auth, challenges, challenges::ChallengeKind, db::global_pool, passkeys};

    let headers = guard::headers().await?;
    let pending = guard::pending_challenge(&headers, ChallengeKind::Mfa).await?;
    let client_ip = auth::client_ip(&headers);
    let key = auth::failure_key(&pending.email_key, client_ip.as_deref());
    if auth::is_locked_out(&key) {
        return Err(guard::locked_out());
    }
    let wa = guard::webauthn()?;
    let pool = global_pool();
    if let Err(e) = passkeys::factor_finish(pool, &wa, &pending.user_id, &pending.id, &credential).await {
        if e.to_string() != passkeys::VERIFICATION_FAILED {
            return Err(guard::internal(e));
        }
        challenges::fail(pool, &pending.id).await.map_err(guard::internal)?;
        auth::record_failure(&key);
        return Err(guard::unauthorized(passkeys::VERIFICATION_FAILED));
    }

    let challenge = challenges::take(pool, &pending.id, ChallengeKind::Mfa)
        .await
        .map_err(|_| guard::unauthorized(LOGIN_EXPIRED))?;
    if challenge.user_id.as_deref() != Some(pending.user_id.as_str()) {
        return Err(guard::unauthorized(LOGIN_EXPIRED));
    }
    let resp = auth::create_session_with_factor(pool, &pending.user_id, false)
        .await
        .map_err(|e| match e.to_string().as_str() {
            "user not found" => guard::unauthorized(LOGIN_EXPIRED),
            _ => guard::internal(e),
        })?;
    auth::clear_failures(&key);
    guard::set_cookie(auth::session_cookie(&resp.token, guard::cookie_secure()));
    Ok(LoginResponse {
        token: String::new(),
        ..resp
    })
}

/// Starts adding a passkey: from Settings (signed in; returns a
/// `challenge_id` to send back), or from a login that must enrol (the state
/// stays in the `Enroll` challenge; `challenge_id` is empty).
#[server]
pub async fn passkey_register_start() -> Result<PasskeyChallenge, ServerFnError> {
    use crate::models::Role;
    use crate::server::{challenges, challenges::ChallengeKind, db::global_pool, passkeys, totp};

    let headers = guard::headers().await?;
    let pool = global_pool();
    let enroller = guard::enroller(&headers).await?;
    let wa = guard::webauthn()?;
    match enroller {
        guard::Enroller::Session { user, token } => {
            // Adding to an existing factor needs a fresh step-up; the
            // registration challenge it creates carries that authorisation.
            guard::step_up_if_enrolled(&user.id, &token).await?;
            let (challenge_id, options) =
                passkeys::register_start(pool, &wa, &user, &challenges::session_hash(&token))
                .await
                .map_err(guard::internal)?;
            Ok(PasskeyChallenge { challenge_id, options })
        }
        guard::Enroller::Challenge(pending) => {
            // Only the password was proven: never add to an existing factor.
            if totp::has_any_factor(pool, &pending.user_id).await.map_err(guard::internal)? {
                return Err(guard::unauthorized(LOGIN_EXPIRED));
            }
            let challenge = challenges::get(pool, &pending.id, ChallengeKind::Enroll)
                .await
                .map_err(|_| guard::unauthorized(LOGIN_EXPIRED))?;
            let (email, role): (String, String) =
                sqlx::query_as("SELECT email, role FROM users WHERE id = ?")
                    .bind(&pending.user_id)
                    .fetch_optional(pool)
                    .await
                    .map_err(guard::internal)?
                    .ok_or_else(|| guard::unauthorized(LOGIN_EXPIRED))?;
            let user = UserInfo {
                id: pending.user_id,
                email,
                role: role.parse::<Role>().map_err(guard::internal)?,
            };
            let options = passkeys::register_start_in(pool, &wa, &user, &challenge)
                .await
                .map_err(guard::internal)?;
            Ok(PasskeyChallenge { challenge_id: String::new(), options })
        }
    }
}

/// Saves the new passkey. If it is the account's first factor, the user's
/// other sessions are signed out and fresh recovery codes are returned (else
/// an empty list). On the enrolment-at-login path it also starts the session
/// (`signed_in: true`); `challenge_id` is ignored there.
#[server]
pub async fn passkey_register_finish(
    challenge_id: String,
    name: String,
    credential: String,
) -> Result<EnrollResult, ServerFnError> {
    use crate::server::{auth, challenges, challenges::ChallengeKind, db::global_pool, passkeys, totp};

    let headers = guard::headers().await?;
    let pool = global_pool();
    let enroller = guard::enroller(&headers).await?;
    let wa = guard::webauthn()?;
    match enroller {
        guard::Enroller::Session { user, token } => {
            // No step-up here: the registration challenge (bound to this
            // user) was only created after one, when a factor existed.
            let first = !totp::has_any_factor(pool, &user.id).await.map_err(guard::internal)?;
            let session = challenges::session_hash(&token);
            passkeys::register_finish(pool, &wa, &user.id, &session, &challenge_id, &name, &credential)
                .await
                .map_err(guard::passkey_error)?;
            if !first {
                return Ok(EnrollResult { recovery_codes: Vec::new(), signed_in: false });
            }
            let recovery_codes = totp::regenerate_recovery_codes(pool, &user.id)
                .await
                .map_err(guard::internal)?;
            auth::revoke_other_sessions(pool, &user.id, &token)
                .await
                .map_err(guard::internal)?;
            Ok(EnrollResult { recovery_codes, signed_in: false })
        }
        guard::Enroller::Challenge(pending) => {
            if totp::has_any_factor(pool, &pending.user_id).await.map_err(guard::internal)? {
                return Err(guard::unauthorized(LOGIN_EXPIRED));
            }
            let name = passkeys::clean_name(&name).map_err(guard::passkey_error)?;
            let challenge = challenges::get(pool, &pending.id, ChallengeKind::Enroll)
                .await
                .map_err(|_| guard::unauthorized(LOGIN_EXPIRED))?;
            let passkey = match passkeys::verify_registration(&wa, &challenge.state_json, &credential) {
                Ok(passkey) => passkey,
                Err(e) => {
                    if e.to_string() != passkeys::VERIFICATION_FAILED {
                        return Err(guard::internal(e));
                    }
                    challenges::fail(pool, &pending.id).await.map_err(guard::internal)?;
                    return Err(guard::unauthorized(passkeys::VERIFICATION_FAILED));
                }
            };
            // Single use: only one concurrent finisher stores the passkey.
            challenges::take(pool, &pending.id, ChallengeKind::Enroll)
                .await
                .map_err(|_| guard::unauthorized(LOGIN_EXPIRED))?;
            passkeys::store(pool, &pending.user_id, &name, &passkey)
                .await
                .map_err(guard::passkey_error)?;
            let recovery_codes = totp::regenerate_recovery_codes(pool, &pending.user_id)
                .await
                .map_err(guard::internal)?;
            // First factor: sign out every older session, then start this one,
            // only if the user and the factor still exist.
            let resp = auth::create_session_with_factor(pool, &pending.user_id, true)
                .await
                .map_err(|e| match e.to_string().as_str() {
                    "user not found" => guard::unauthorized(LOGIN_EXPIRED),
                    _ => guard::internal(e),
                })?;
            let client_ip = auth::client_ip(&headers);
            auth::clear_failures(&auth::failure_key(&pending.email_key, client_ip.as_deref()));
            guard::set_cookie(auth::session_cookie(&resp.token, guard::cookie_secure()));
            Ok(EnrollResult { recovery_codes, signed_in: true })
        }
    }
}

/// The signed-in user's second factors and whether their role requires one.
#[server]
pub async fn get_security_status() -> Result<SecurityStatus, ServerFnError> {
    use crate::server::{db::global_pool, mfa_policy, passkeys, totp};

    let (user, _) = guard::current_user().await?;
    let pool = global_pool();
    let totp = totp::is_enabled(pool, &user.id).await.map_err(guard::internal)?;
    let passkeys = passkeys::list(pool, &user.id).await.map_err(guard::internal)?;
    let recovery_left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
    )
    .bind(&user.id)
    .fetch_one(pool)
    .await
    .map_err(guard::internal)?;
    let required = mfa_policy::required_for(pool, user.role)
        .await
        .map_err(guard::internal)?;
    Ok(SecurityStatus {
        totp,
        passkeys,
        recovery_left: u32::try_from(recovery_left).unwrap_or(0),
        required,
    })
}

// ── Step-up ───────────────────────────────────────────────────────────────────
//
// Sensitive security actions need a second factor proven moments before: a
// `StepUp` challenge bound to the session (SHA-256 of its token), verified by
// a TOTP code or a passkey, valid 5 minutes and used up by one action.

/// Confirms the signed-in user with a current TOTP code (not a recovery
/// code). Wrong codes count against the per-user TOTP lock; the code just
/// used (e.g. at login) is `400 "code already used, wait for the next one"`.
#[server]
pub async fn step_up_totp(code: String) -> Result<(), ServerFnError> {
    use crate::server::{challenges, db::global_pool, totp};

    let (user, token) = guard::current_user().await?;
    let pool = global_pool();
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(guard::unauthorized(INVALID_CODE));
    }
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    if totp::is_used_code(pool, &user.id, code, now).await.map_err(guard::internal)? {
        return Err(guard::bad_request(CODE_ALREADY_USED));
    }
    match totp::verify(pool, &user.id, code, now).await {
        Ok(true) => {}
        Ok(false) => return Err(guard::unauthorized(INVALID_CODE)),
        Err(e) if e.to_string() == "too many attempts" => return Err(guard::locked_out()),
        Err(e) => return Err(guard::internal(e)),
    }
    let id = challenges::step_up_begin(pool, &user.id, &token)
        .await
        .map_err(guard::internal)?;
    challenges::mark_verified(pool, &id).await.map_err(guard::internal)
}

/// Starts confirming the signed-in user with one of their passkeys; returns
/// the options JSON. Replaces the session's earlier unfinished attempt.
#[server]
pub async fn step_up_passkey_start() -> Result<String, ServerFnError> {
    use crate::server::{challenges, db::global_pool, passkeys};

    let (user, token) = guard::current_user().await?;
    let wa = guard::webauthn()?;
    let pool = global_pool();
    // Checked first: no orphan step-up, and a pending one is not dropped.
    if passkeys::list(pool, &user.id).await.map_err(guard::internal)?.is_empty() {
        return Err(guard::bad_request(passkeys::NO_PASSKEYS));
    }
    let id = challenges::step_up_begin(pool, &user.id, &token)
        .await
        .map_err(guard::internal)?;
    passkeys::factor_start(pool, &wa, &user.id, &id)
        .await
        .map_err(guard::passkey_error)
}

/// Finishes [`step_up_passkey_start`]. A failed assertion is `401` and
/// counts against the step-up (5 → gone).
#[server]
pub async fn step_up_passkey_finish(credential: String) -> Result<(), ServerFnError> {
    use crate::server::{challenges, db::global_pool, passkeys};

    let (user, token) = guard::current_user().await?;
    let wa = guard::webauthn()?;
    let pool = global_pool();
    let failed = || guard::unauthorized(passkeys::VERIFICATION_FAILED);
    let pending = challenges::find_step_up(pool, &user.id, &challenges::session_hash(&token))
        .await
        .map_err(guard::internal)?
        .ok_or_else(failed)?;
    if let Err(e) = passkeys::factor_finish(pool, &wa, &user.id, &pending.id, &credential).await {
        if e.to_string() != passkeys::VERIFICATION_FAILED {
            return Err(guard::internal(e));
        }
        challenges::fail(pool, &pending.id).await.map_err(guard::internal)?;
        return Err(failed());
    }
    challenges::mark_verified(pool, &pending.id)
        .await
        .map_err(|_| failed())
}

/// Turns off the signed-in user's TOTP (step-up). `409` when 2FA is required
/// for their role and it is their only factor.
#[server]
pub async fn disable_totp() -> Result<(), ServerFnError> {
    use crate::server::{db::global_pool, mfa_policy, totp};

    let (user, token) = guard::current_user().await?;
    let pool = global_pool();
    if !totp::is_enabled(pool, &user.id).await.map_err(guard::internal)? {
        return Err(guard::bad_request("totp not enabled"));
    }
    // Answered before a step-up is spent on it; the DELETE re-checks.
    if !mfa_policy::can_remove_factor(pool, &user.id, user.role.clone()).await.map_err(guard::internal)? {
        return Err(guard::conflict(mfa_policy::STILL_REQUIRED));
    }
    guard::take_step_up(&user.id, &token).await?;
    totp::disable(pool, &user.id, user.role)
        .await
        .map_err(|e| match e.to_string().as_str() {
            mfa_policy::STILL_REQUIRED => guard::conflict(mfa_policy::STILL_REQUIRED),
            "totp not enabled" => guard::bad_request("totp not enabled"),
            _ => guard::internal(e),
        })
}

/// Removes one of the signed-in user's passkeys (step-up). `409` when 2FA is
/// required for their role and it is their only factor.
#[server]
pub async fn remove_passkey(id: String) -> Result<(), ServerFnError> {
    use crate::server::{db::global_pool, mfa_policy, passkeys};

    let (user, token) = guard::current_user().await?;
    let pool = global_pool();
    if !mfa_policy::can_remove_factor(pool, &user.id, user.role.clone()).await.map_err(guard::internal)? {
        return Err(guard::conflict(mfa_policy::STILL_REQUIRED));
    }
    guard::take_step_up(&user.id, &token).await?;
    passkeys::remove(pool, &user.id, user.role, &id)
        .await
        .map_err(|e| match e.to_string().as_str() {
            mfa_policy::STILL_REQUIRED => guard::conflict(mfa_policy::STILL_REQUIRED),
            passkeys::PASSKEY_NOT_FOUND => guard::not_found(passkeys::PASSKEY_NOT_FOUND),
            _ => guard::internal(e),
        })
}

/// Replaces the signed-in user's recovery codes (step-up); the new ones are
/// returned once.
#[server]
pub async fn regenerate_recovery_codes() -> Result<Vec<String>, ServerFnError> {
    use crate::server::{db::global_pool, totp};

    let (user, token) = guard::current_user().await?;
    guard::take_step_up(&user.id, &token).await?;
    totp::regenerate_recovery_codes(global_pool(), &user.id)
        .await
        .map_err(guard::internal)
}

/// Turns "require 2FA" on or off for guests (`guests: true`) or for admins
/// and users. Admin with a second factor, after a step-up. Turning it on
/// signs out everybody affected who has no factor yet.
#[server]
pub async fn set_mfa_required(guests: bool, on: bool) -> Result<(), ServerFnError> {
    use crate::server::{db::global_pool, mfa_policy};

    let (admin, token) = guard::enrolled_admin().await?;
    guard::take_step_up(&admin.id, &token).await?;
    mfa_policy::set_required(global_pool(), &admin, guests, on)
        .await
        .map_err(|e| match e.to_string().as_str() {
            mfa_policy::NOT_ENROLLED => guard::forbidden(mfa_policy::NOT_ENROLLED),
            _ => guard::internal(e),
        })?;
    tracing::info!(admin = %admin.email, guests, on, "2FA requirement changed");
    Ok(())
}

/// Removes another user's second factors and signs them out. Admin with a
/// second factor, after a step-up; not for the admin's own account.
#[server]
pub async fn reset_user_2fa(user_id: String) -> Result<(), ServerFnError> {
    use crate::server::{db::global_pool, mfa_policy};

    let (admin, token) = guard::enrolled_admin().await?;
    if admin.id == user_id {
        return Err(guard::bad_request("cannot reset your own 2FA"));
    }
    guard::take_step_up(&admin.id, &token).await?;
    mfa_policy::reset_user(global_pool(), &admin.id, &user_id)
        .await
        .map_err(|e| match e.to_string().as_str() {
            "user not found" => guard::not_found("user not found"),
            "cannot reset your own 2FA" => guard::bad_request("cannot reset your own 2FA"),
            mfa_policy::NOT_ENROLLED => guard::forbidden(mfa_policy::NOT_ENROLLED),
            _ => guard::internal(e),
        })?;
    tracing::info!(admin = %admin.email, user_id = %user_id, "2FA reset by admin");
    Ok(())
}

/// Ends the current session and clears the cookie. Succeeds even when not
/// signed in.
#[server]
pub async fn logout_user() -> Result<(), ServerFnError> {
    let headers = guard::headers().await?;
    if let Some(token) = crate::server::auth::token_from_headers(&headers) {
        crate::server::auth::logout(crate::server::db::global_pool(), &token)
            .await
            .map_err(guard::internal)?;
    }
    guard::set_cookie(crate::server::auth::clear_session_cookie(guard::cookie_secure()));
    Ok(())
}

/// Returns the signed-in user, or `Err("not authenticated")`.
#[server]
pub async fn get_session_user() -> Result<UserInfo, ServerFnError> {
    guard::current_user().await.map(|(user, _)| user)
}

/// Changes the signed-in user's password. Other sessions of the user are
/// signed out; this one stays valid.
#[server]
pub async fn change_password(current: String, new: String) -> Result<(), ServerFnError> {
    let (user, token) = guard::current_user().await?;
    crate::server::auth::change_password(
        crate::server::db::global_pool(),
        &user.id,
        &current,
        &new,
        &token,
    )
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))
}

// ── User management (admin) ───────────────────────────────────────────────────

#[server]
pub async fn list_users() -> Result<Vec<UserSummary>, ServerFnError> {
    guard::require_admin().await?;
    crate::server::auth::list_users(crate::server::db::global_pool())
        .await
        .map_err(guard::internal)
}

/// Creates a user. Creating an admin needs a step-up (when the acting admin
/// has a second factor).
#[server]
pub async fn create_user(email: String, password: String, admin: bool) -> Result<UserInfo, ServerFnError> {
    use crate::models::Role;
    let pool = crate::server::db::global_pool();
    let (acting, token) = guard::require_admin_session().await?;
    if admin {
        // A typo is refused before it spends the step-up.
        crate::server::auth::check_new_user(pool, &email, &password)
            .await
            .map_err(guard::input_error)?;
        guard::step_up_if_enrolled(&acting.id, &token).await?;
    }
    let role = if admin { Role::Admin } else { Role::User };
    crate::server::auth::create_user(pool, &email, &password, role)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn delete_user(user_id: String) -> Result<(), ServerFnError> {
    let admin = guard::require_admin().await?;
    crate::server::auth::delete_user(crate::server::db::global_pool(), &admin.id, &user_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

/// Sets another user's password. Needs a step-up (when the acting admin has
/// a second factor).
#[server]
pub async fn reset_user_password(user_id: String, new: String) -> Result<(), ServerFnError> {
    let pool = crate::server::db::global_pool();
    let (acting, token) = guard::require_admin_session().await?;
    // A typo or unknown user is refused before it spends the step-up.
    crate::server::auth::check_password_reset(pool, &user_id, &new)
        .await
        .map_err(guard::input_error)?;
    guard::step_up_if_enrolled(&acting.id, &token).await?;
    crate::server::auth::reset_password(pool, &user_id, &new)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

/// Sets a per-user quota: `""` = global default, `"unlimited"`, or a size
/// such as `"5GB"`.
#[server]
pub async fn set_user_quota(user_id: String, quota: String) -> Result<(), ServerFnError> {
    use crate::server::config::{parse_quota_str, QuotaBytes};

    guard::require_admin().await?;
    let bytes = if quota.trim().is_empty() {
        None
    } else {
        match parse_quota_str(&quota).map_err(ServerFnError::new)? {
            QuotaBytes::Unlimited => Some(0),
            QuotaBytes::Bytes(b) => Some(i64::try_from(b).map_err(|_| ServerFnError::new("quota too large"))?),
        }
    };
    crate::server::auth::set_user_quota(crate::server::db::global_pool(), &user_id, bytes)
        .await
        .map_err(guard::internal)
}

// ── File info ─────────────────────────────────────────────────────────────────

/// Returns lightweight metadata for a file by ID: the uploader or an admin
/// only (anyone else gets the same "not found" as for a missing file).
#[server]
pub async fn get_file_info(file_id: String) -> Result<FileInfo, ServerFnError> {
    use chrono::Utc;

    let (user, _) = guard::current_user().await?;

    let pool = crate::server::db::global_pool();
    let now = Utc::now().to_rfc3339();

    let row = sqlx::query_as::<_, (String, i64, String, String, Option<String>)>(
        "SELECT filename, size, mime_type, expires_at, user_id
         FROM files WHERE id = ? AND expires_at > ?",
    )
    .bind(&file_id)
    .bind(&now)
    .fetch_optional(pool)
    .await
    .map_err(guard::internal)?
    .filter(|row| crate::server::download::may_access(&user, row.4.as_deref()))
    .ok_or_else(|| ServerFnError::new("file not found or expired"))?;

    let expires_at = row
        .3
        .parse::<chrono::DateTime<Utc>>()
        .unwrap_or_else(|_| Utc::now());

    Ok(FileInfo {
        filename: row.0,
        size: row.1,
        mime_type: row.2,
        expires_at,
    })
}

// ── Share links ───────────────────────────────────────────────────────────────

/// Generates a 10-minute public link that downloads `file_id` directly,
/// without revealing the file ID. Only the uploader or an admin may do this.
#[server]
pub async fn generate_share_link(file_id: String) -> Result<ShareLinkResponse, ServerFnError> {
    use chrono::Utc;

    let (user, _) = guard::current_user().await?;
    let pool = crate::server::db::global_pool();
    let now = Utc::now();

    let owner: Option<Option<String>> = sqlx::query_scalar(
        "SELECT user_id FROM files WHERE id = ? AND expires_at > ?",
    )
    .bind(&file_id)
    .bind(now.to_rfc3339())
    .fetch_optional(pool)
    .await
    .map_err(guard::internal)?;

    match owner {
        None => return Err(ServerFnError::new("file not found or expired")),
        Some(owner) if user.role != crate::models::Role::Admin && owner.as_deref() != Some(user.id.as_str()) => {
            return Err(ServerFnError::new("file not found or expired"));
        }
        Some(_) => {}
    }

    let token = uuid::Uuid::new_v4().simple().to_string();
    let expires_at = now + chrono::Duration::minutes(10);

    sqlx::query(
        "INSERT INTO share_links (token, file_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&token)
    .bind(&file_id)
    .bind(now.to_rfc3339())
    .bind(expires_at.to_rfc3339())
    .execute(pool)
    .await
    .map_err(guard::internal)?;

    Ok(ShareLinkResponse {
        share_url: format!("/share/{token}"),
        token,
        expires_at,
    })
}

// ── App config (admin) ────────────────────────────────────────────────────────

/// Returns the general `server_config` rows (integrations excluded).
#[server]
pub async fn get_app_config() -> Result<Vec<AppConfigEntry>, ServerFnError> {
    use crate::server::config::keys;

    guard::require_admin().await?;
    let pool = crate::server::db::global_pool();
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT key, value FROM server_config ORDER BY key",
    )
    .fetch_all(pool)
    .await
    .map_err(guard::internal)?;

    // Integration settings (with secrets) are only exposed, masked, by
    // `get_integrations`.
    Ok(rows
        .into_iter()
        .filter(|(key, _)| !keys::INTEGRATION.contains(&key.as_str()))
        .map(|(key, value)| AppConfigEntry { key, value })
        .collect())
}

/// Updates one runtime-editable config key (default quota or local ratio).
#[server]
pub async fn set_app_config(key: String, value: String) -> Result<(), ServerFnError> {
    use crate::server::config::{self, keys};

    guard::require_admin().await?;
    if !keys::EDITABLE.contains(&key.as_str()) {
        return Err(ServerFnError::new(format!("config key is read-only: {key}")));
    }

    let value = value.trim().to_owned();
    match key.as_str() {
        keys::STORAGE_DEFAULT_QUOTA => {
            config::parse_quota_str(&value).map_err(ServerFnError::new)?;
        }
        keys::STORAGE_DEFAULT_LOCAL_RATIO => {
            value
                .parse::<u8>()
                .ok()
                .filter(|r| *r <= 100)
                .ok_or_else(|| ServerFnError::new("ratio must be a number between 0 and 100"))?;
        }
        _ => {}
    }

    config::db_set(crate::server::db::global_pool(), &key, &value)
        .await
        .map_err(guard::internal)
}

// ── Integrations (admin) ─────────────────────────────────────────────────────

/// Cloudflare R2 and TURN status. Never returns secrets.
#[server]
pub async fn get_integrations() -> Result<IntegrationStatus, ServerFnError> {
    guard::require_admin().await?;
    let i = crate::server::integrations::global().map_err(guard::internal)?;
    i.status(crate::server::db::global_pool()).await.map_err(guard::internal)
}

/// Tests and saves R2 credentials; applied immediately. An empty
/// `secret_access_key` keeps the stored one.
#[server]
pub async fn save_r2(
    account_or_endpoint: String,
    bucket: String,
    access_key_id: String,
    secret_access_key: String,
) -> Result<(), ServerFnError> {
    guard::require_admin().await?;
    let i = crate::server::integrations::global().map_err(guard::internal)?;
    i.save_r2(
        crate::server::db::global_pool(),
        &account_or_endpoint,
        &bucket,
        &access_key_id,
        &secret_access_key,
    )
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn clear_r2() -> Result<(), ServerFnError> {
    guard::require_admin().await?;
    let i = crate::server::integrations::global().map_err(guard::internal)?;
    i.clear_r2(crate::server::db::global_pool())
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

/// Tests and saves Cloudflare TURN credentials; applied immediately. An
/// empty `api_token` keeps the stored one.
#[server]
pub async fn save_turn(key_id: String, api_token: String) -> Result<(), ServerFnError> {
    guard::require_admin().await?;
    let i = crate::server::integrations::global().map_err(guard::internal)?;
    i.save_turn(crate::server::db::global_pool(), &key_id, &api_token)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn clear_turn() -> Result<(), ServerFnError> {
    guard::require_admin().await?;
    let i = crate::server::integrations::global().map_err(guard::internal)?;
    i.clear_turn(crate::server::db::global_pool())
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

// ── P2P sessions ──────────────────────────────────────────────────────────────

/// Creates a new P2P signaling session (signed-in users only).
#[server]
pub async fn create_p2p_session() -> Result<CreateSessionResponse, ServerFnError> {
    guard::current_user().await?;
    let base_url = &crate::server::config::global().server.base_url;
    crate::server::sessions::create_session(crate::server::db::global_pool(), base_url)
        .await
        .map_err(guard::internal)
}
