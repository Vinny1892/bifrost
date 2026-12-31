//! Passkeys (WebAuthn): registration, discoverable login and the passkey as a
//! second factor on a pending `Mfa` / `StepUp` challenge.
//!
//! The relying party is the host of `server.base_url` (rp name `Bifrost`); a
//! [`Webauthn`] is built per call from it, and a base URL without a domain
//! name (an IP) has no passkeys at all. Every ceremony state lives in
//! `auth_challenges.state_json` and is used up once; every WebAuthn failure is
//! reported as [`VERIFICATION_FAILED`].

use anyhow::{anyhow, Result};
use chrono::Utc;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use sqlx::SqlitePool;
use webauthn_rs::prelude::*;

use super::challenges::{self, Challenge, ChallengeKind};
use super::mfa_policy;
use crate::models::{PasskeyInfo, Role, UserInfo};

/// Error for any failed passkey ceremony (bad JSON, signature, origin, user
/// verification, unknown credential, used-up challenge).
pub const VERIFICATION_FAILED: &str = "passkey verification failed";
/// Error when `base_url` has no domain name, e.g. an IP address.
pub const UNAVAILABLE: &str = "passkeys unavailable on this host";
/// Error of [`factor_start`] for a user without passkeys.
pub const NO_PASSKEYS: &str = "no passkeys";
/// Error of [`login_start`] when [`MAX_PENDING_LOGINS`] are pending.
pub const TOO_MANY_LOGINS: &str = "too many pending passkey logins";
/// Error of [`remove`] for a passkey the user does not have.
pub const PASSKEY_NOT_FOUND: &str = "passkey not found";
/// Error of [`clean_name`].
pub const NAME_TOO_LONG: &str = "passkey name is too long (max 60 characters)";
/// Ceiling on live `PasskeyLogin` challenges: a start needs no account, so
/// this bounds the rows anonymous clients can make, whatever their IPs.
pub const MAX_PENDING_LOGINS: i64 = 1000;

const RP_NAME: &str = "Bifrost";
const DEFAULT_NAME: &str = "Passkey";
const MAX_NAME_CHARS: usize = 60;
/// Key of a registration state inside a challenge's `state_json`.
const REG_KEY: &str = "passkey_reg";
/// Key of an authentication state inside a challenge's `state_json`.
const AUTH_KEY: &str = "passkey_auth";
/// Key of the session hash a Settings registration is bound to.
const SESSION_KEY: &str = "session";

fn failed() -> anyhow::Error {
    anyhow!(VERIFICATION_FAILED)
}

fn now() -> String {
    Utc::now().to_rfc3339()
}

/// The relying-party id (host of `base_url`) and origin (`base_url` without
/// a trailing slash). Fails with [`UNAVAILABLE`] without a domain name.
pub fn relying_party(base_url: &str) -> Result<(String, Url)> {
    let origin =
        Url::parse(base_url.trim().trim_end_matches('/')).map_err(|_| anyhow!(UNAVAILABLE))?;
    let rp_id = origin
        .domain()
        .ok_or_else(|| anyhow!(UNAVAILABLE))?
        .to_owned();
    Ok((rp_id, origin))
}

/// The WebAuthn relying party for `base_url` (rp name `Bifrost`).
pub fn webauthn(base_url: &str) -> Result<Webauthn> {
    let (rp_id, origin) = relying_party(base_url)?;
    WebauthnBuilder::new(&rp_id, &origin)
        .and_then(|b| b.rp_name(RP_NAME).build())
        .map_err(|_| anyhow!(UNAVAILABLE))
}

/// Makes registration options ask for a discoverable credential (resident
/// key) with user verification, so 1Password can offer it at the e-mail field.
/// webauthn-rs leaves `residentKey` unset for passkeys.
pub fn require_discoverable(ccr: &mut CreationChallengeResponse) -> Result<()> {
    let mut v = serde_json::to_value(&*ccr)?;
    let sel = &mut v["publicKey"]["authenticatorSelection"];
    sel["residentKey"] = "required".into();
    sel["requireResidentKey"] = true.into();
    sel["userVerification"] = "required".into();
    *ccr = serde_json::from_value(v)?;
    Ok(())
}

// ── Registration ──────────────────────────────────────────────────────────────

/// Starts adding a passkey for a signed-in user: a `PasskeyRegister`
/// challenge bound to the user and to their session (`session_hash`, the
/// SHA-256 of its token). Returns its id and the options JSON.
pub async fn register_start(
    pool: &SqlitePool,
    wa: &Webauthn,
    user: &UserInfo,
    session_hash: &str,
) -> Result<(String, String)> {
    start_registration(pool, wa, user, session_hash, true).await
}

/// Like [`register_start`], but keeps the state in an existing challenge
/// (the `Enroll` challenge of a login that must enrol). Returns the options.
pub async fn register_start_in(
    pool: &SqlitePool,
    wa: &Webauthn,
    user: &UserInfo,
    parent: &Challenge,
) -> Result<String> {
    let (options, state) = registration_options(pool, wa, user, true).await?;
    let mut parent_state = state_map(&parent.state_json)?;
    parent_state.insert(REG_KEY.to_owned(), state);
    challenges::update_state(pool, &parent.id, &Value::Object(parent_state).to_string()).await?;
    Ok(options)
}

/// Finishes [`register_start`]: uses up the challenge, checks it belongs to
/// `user_id` and the same session, verifies the credential and stores the
/// passkey. `name` is trimmed, at most 60 characters, `"Passkey"` when empty.
pub async fn register_finish(
    pool: &SqlitePool,
    wa: &Webauthn,
    user_id: &str,
    session_hash: &str,
    challenge_id: &str,
    name: &str,
    credential_json: &str,
) -> Result<PasskeyInfo> {
    let name = clean_name(name)?;
    let challenge = challenges::take(pool, challenge_id, ChallengeKind::PasskeyRegister)
        .await
        .map_err(|_| failed())?;
    if challenge.user_id.as_deref() != Some(user_id)
        || state_field::<String>(&challenge.state_json, SESSION_KEY)? != session_hash
    {
        return Err(failed());
    }
    let passkey = verify_registration(wa, &challenge.state_json, credential_json)?;
    store(pool, user_id, &name, &passkey).await
}

/// Verifies a registration response against the state kept in
/// `state_json` (by [`register_start`] or [`register_start_in`]).
pub fn verify_registration(
    wa: &Webauthn,
    state_json: &str,
    credential_json: &str,
) -> Result<Passkey> {
    let state: PasskeyRegistration = state_field(state_json, REG_KEY)?;
    let reg: RegisterPublicKeyCredential =
        serde_json::from_str(credential_json).map_err(|_| failed())?;
    wa.finish_passkey_registration(&reg, &state)
        .map_err(|_| failed())
}

/// Saves a verified passkey. A credential id that is already registered
/// (to anyone) is a verification failure. Any unconfirmed TOTP secret of the
/// user is dropped with it: a secret begun before the user had a factor must
/// not be confirmable once they have one.
pub async fn store(
    pool: &SqlitePool,
    user_id: &str,
    name: &str,
    passkey: &Passkey,
) -> Result<PasskeyInfo> {
    let info = PasskeyInfo {
        id: b64(passkey.cred_id().as_ref())?,
        name: name.to_owned(),
        created_at: now(),
        last_used_at: None,
    };
    let mut tx = pool.begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO passkeys (id, user_id, name, passkey_json, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&info.id)
    .bind(user_id)
    .bind(&info.name)
    .bind(serde_json::to_string(passkey)?)
    .bind(&info.created_at)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {
            sqlx::query("DELETE FROM user_totp WHERE user_id = ? AND confirmed_at IS NULL")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(info)
        }
        // Duplicate credential id, or the user is gone.
        Err(sqlx::Error::Database(db))
            if db.is_unique_violation() || db.is_foreign_key_violation() =>
        {
            Err(failed())
        }
        Err(e) => Err(e.into()),
    }
}

/// Trimmed name, `"Passkey"` when empty; more than 60 characters is an error.
pub fn clean_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        return Ok(DEFAULT_NAME.to_owned());
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(anyhow!(NAME_TOO_LONG));
    }
    Ok(name.to_owned())
}

async fn start_registration(
    pool: &SqlitePool,
    wa: &Webauthn,
    user: &UserInfo,
    session_hash: &str,
    discoverable: bool,
) -> Result<(String, String)> {
    let (options, state) = registration_options(pool, wa, user, discoverable).await?;
    let state = serde_json::json!({ REG_KEY: state, SESSION_KEY: session_hash }).to_string();
    let id =
        challenges::create(pool, ChallengeKind::PasskeyRegister, Some(&user.id), &state).await?;
    Ok((id, options))
}

/// Options JSON and state for a new passkey of `user`: the user handle is
/// the user id (a UUID), name and display name are the e-mail, and the
/// user's passkeys are excluded.
async fn registration_options(
    pool: &SqlitePool,
    wa: &Webauthn,
    user: &UserInfo,
    discoverable: bool,
) -> Result<(String, Value)> {
    let handle = Uuid::parse_str(&user.id)?;
    let exclude = load(pool, &user.id)
        .await?
        .iter()
        .map(|p| p.cred_id().clone())
        .collect();
    let (mut ccr, state) = wa
        .start_passkey_registration(handle, &user.email, &user.email, Some(exclude))
        .map_err(|e| anyhow!("passkey registration: {e}"))?;
    if discoverable {
        require_discoverable(&mut ccr)?;
    }
    Ok((serde_json::to_string(&ccr)?, serde_json::to_value(&state)?))
}

// ── Discoverable login ────────────────────────────────────────────────────────

/// Starts a passwordless login: a discoverable authentication (empty
/// `allowCredentials`, user verification required, `mediation:
/// "conditional"`) kept in a `PasskeyLogin` challenge. Returns its id and
/// the options JSON.
pub async fn login_start(pool: &SqlitePool, wa: &Webauthn) -> Result<(String, String)> {
    challenges::purge_expired_kind(pool, ChallengeKind::PasskeyLogin).await?;
    if challenges::count_live(pool, ChallengeKind::PasskeyLogin).await? >= MAX_PENDING_LOGINS {
        return Err(anyhow!(TOO_MANY_LOGINS));
    }
    let (rcr, state) = wa
        .start_discoverable_authentication()
        .map_err(|e| anyhow!("passkey login: {e}"))?;
    let state = serde_json::json!({ AUTH_KEY: state }).to_string();
    let id = challenges::create(pool, ChallengeKind::PasskeyLogin, None, &state).await?;
    Ok((id, serde_json::to_string(&rcr)?))
}

/// Finishes [`login_start`] (the challenge is used up either way) and returns
/// the user id. The passkey is looked up now, so one removed meanwhile (admin
/// reset) cannot log in; its counter and `last_used_at` are updated.
pub async fn login_finish(
    pool: &SqlitePool,
    wa: &Webauthn,
    challenge_id: &str,
    credential_json: &str,
) -> Result<String> {
    let challenge = challenges::take(pool, challenge_id, ChallengeKind::PasskeyLogin)
        .await
        .map_err(|_| failed())?;
    let state: DiscoverableAuthentication = state_field(&challenge.state_json, AUTH_KEY)?;
    let credential: PublicKeyCredential =
        serde_json::from_str(credential_json).map_err(|_| failed())?;
    let (handle, cred_id) = wa
        .identify_discoverable_authentication(&credential)
        .map_err(|_| failed())?;
    let id = b64(cred_id)?;
    let (user_id, json): (String, String) =
        sqlx::query_as("SELECT user_id, passkey_json FROM passkeys WHERE id = ?")
            .bind(&id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(failed)?;
    if Uuid::parse_str(&user_id).ok() != Some(handle) {
        return Err(failed());
    }
    let mut passkey: Passkey = serde_json::from_str(&json)?;
    let result = wa
        .finish_discoverable_authentication(&credential, state, &[DiscoverableKey::from(&passkey)])
        .map_err(|_| failed())?;
    record_use(pool, &user_id, &id, &mut passkey, &result).await?;
    Ok(user_id)
}

// ── Second factor ─────────────────────────────────────────────────────────────

/// Starts a passkey assertion for `user_id` on their pending `Mfa` or
/// `StepUp` challenge: `allowCredentials` holds only their passkeys and the
/// state is added to that challenge. Returns the options JSON.
pub async fn factor_start(
    pool: &SqlitePool,
    wa: &Webauthn,
    user_id: &str,
    parent_challenge_id: &str,
) -> Result<String> {
    let parent = parent(pool, user_id, parent_challenge_id).await?;
    let passkeys = load(pool, user_id).await?;
    if passkeys.is_empty() {
        return Err(anyhow!(NO_PASSKEYS));
    }
    let (rcr, state) = wa
        .start_passkey_authentication(&passkeys)
        .map_err(|e| anyhow!("passkey assertion: {e}"))?;
    let mut parent_state = state_map(&parent.state_json)?;
    parent_state.insert(AUTH_KEY.to_owned(), serde_json::to_value(&state)?);
    challenges::update_state(pool, &parent.id, &Value::Object(parent_state).to_string()).await?;
    Ok(serde_json::to_string(&rcr)?)
}

/// Verifies the assertion started by [`factor_start`]. The assertion state is
/// removed from the challenge first (one finisher wins), so it verifies at
/// most once; the caller then uses up or marks the parent challenge.
pub async fn factor_finish(
    pool: &SqlitePool,
    wa: &Webauthn,
    user_id: &str,
    parent_challenge_id: &str,
    credential_json: &str,
) -> Result<()> {
    let parent = parent(pool, user_id, parent_challenge_id)
        .await
        .map_err(|_| failed())?;
    let mut parent_state = state_map(&parent.state_json)?;
    let state = parent_state.remove(AUTH_KEY).ok_or_else(failed)?;
    let state: PasskeyAuthentication = serde_json::from_value(state).map_err(|_| failed())?;
    let claimed =
        sqlx::query("UPDATE auth_challenges SET state_json = ? WHERE id = ? AND state_json = ?")
            .bind(Value::Object(parent_state).to_string())
            .bind(&parent.id)
            .bind(&parent.state_json)
            .execute(pool)
            .await?;
    if claimed.rows_affected() != 1 {
        return Err(failed());
    }

    let credential: PublicKeyCredential =
        serde_json::from_str(credential_json).map_err(|_| failed())?;
    let result = wa
        .finish_passkey_authentication(&credential, &state)
        .map_err(|_| failed())?;
    let id = b64(result.cred_id().as_ref())?;
    let json: String =
        sqlx::query_scalar("SELECT passkey_json FROM passkeys WHERE id = ? AND user_id = ?")
            .bind(&id)
            .bind(user_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(failed)?;
    let mut passkey: Passkey = serde_json::from_str(&json)?;
    record_use(pool, user_id, &id, &mut passkey, &result).await
}

// ── Listing and removal ───────────────────────────────────────────────────────

/// The user's passkeys, oldest first.
pub async fn list(pool: &SqlitePool, user_id: &str) -> Result<Vec<PasskeyInfo>> {
    let rows = sqlx::query_as::<_, (String, String, String, Option<String>)>(
        "SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_id = ? \
         ORDER BY created_at, id",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, created_at, last_used_at)| PasskeyInfo {
            id,
            name,
            created_at,
            last_used_at,
        })
        .collect())
}

/// Removes one of the user's own passkeys; `"passkey not found"` otherwise.
/// Refused with `"2FA is required; add another method first"` when the
/// user's role requires 2FA and it is their only factor, checked in the
/// DELETE itself so two concurrent removals cannot both pass.
pub async fn remove(pool: &SqlitePool, user_id: &str, role: Role, id: &str) -> Result<()> {
    let removed = sqlx::query(&format!(
        "DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2 AND ( \
           NOT {required} \
           OR EXISTS (SELECT 1 FROM user_totp WHERE user_id = ?2 AND confirmed_at IS NOT NULL) \
           OR EXISTS (SELECT 1 FROM passkeys WHERE user_id = ?2 AND id <> ?1))",
        required = mfa_policy::required_condition(role),
    ))
    .bind(id)
    .bind(user_id)
    .execute(pool)
    .await?;
    if removed.rows_affected() == 0 {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM passkeys WHERE id = ? AND user_id = ?)")
                .bind(id)
                .bind(user_id)
                .fetch_one(pool)
                .await?;
        return Err(if exists {
            anyhow!(mfa_policy::STILL_REQUIRED)
        } else {
            anyhow!(PASSKEY_NOT_FOUND)
        });
    }
    Ok(())
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Base64url without padding, as browsers send credential ids.
fn b64(bytes: &[u8]) -> Result<String> {
    match serde_json::to_value(Base64UrlSafeData::from(bytes))? {
        Value::String(encoded) => Ok(encoded),
        other => Err(anyhow!("credential id did not encode as a string: {other}")),
    }
}

async fn load(pool: &SqlitePool, user_id: &str) -> Result<Vec<Passkey>> {
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT passkey_json FROM passkeys WHERE user_id = ?")
            .bind(user_id)
            .fetch_all(pool)
            .await?;
    rows.iter()
        .map(|json| serde_json::from_str(json).map_err(Into::into))
        .collect()
}

/// The user's live `Mfa` or `StepUp` challenge `id`.
async fn parent(pool: &SqlitePool, user_id: &str, id: &str) -> Result<Challenge> {
    for kind in [ChallengeKind::Mfa, ChallengeKind::StepUp] {
        if let Ok(c) = challenges::get(pool, id, kind).await {
            if c.user_id.as_deref() == Some(user_id) {
                return Ok(c);
            }
            break;
        }
    }
    Err(anyhow!("challenge expired"))
}

fn state_map(state_json: &str) -> Result<Map<String, Value>> {
    match serde_json::from_str(state_json)? {
        Value::Object(map) => Ok(map),
        _ => Err(anyhow!("challenge state is not an object")),
    }
}

/// A ceremony state stored under `key`; a missing one is a failed ceremony.
fn state_field<T: DeserializeOwned>(state_json: &str, key: &str) -> Result<T> {
    let mut map = state_map(state_json).map_err(|_| failed())?;
    let value = map.remove(key).ok_or_else(failed)?;
    serde_json::from_value(value).map_err(|_| failed())
}

/// Saves the new counter / backup flags and `last_used_at`, if the passkey
/// still exists.
async fn record_use(
    pool: &SqlitePool,
    user_id: &str,
    id: &str,
    passkey: &mut Passkey,
    result: &AuthenticationResult,
) -> Result<()> {
    if !result.user_verified() {
        return Err(failed());
    }
    passkey.update_credential(result);
    let updated = sqlx::query(
        "UPDATE passkeys SET passkey_json = ?, last_used_at = ? WHERE id = ? AND user_id = ?",
    )
    .bind(serde_json::to_string(passkey)?)
    .bind(now())
    .bind(id)
    .bind(user_id)
    .execute(pool)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(failed());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{
        challenges::{self, ChallengeKind},
        db::test_pool,
    };
    use serde_json::Value;
    use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

    const BASE: &str = "http://localhost:8080";

    async fn add_user(db: &SqlitePool, email: &str) -> UserInfo {
        let id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, role, created_at, updated_at) \
             VALUES (?, ?, 'x', 'USER', 'now', 'now')",
        )
        .bind(&id)
        .bind(email)
        .execute(db)
        .await
        .unwrap();
        UserInfo {
            id,
            email: email.into(),
            role: Role::User,
        }
    }

    fn origin() -> Url {
        Url::parse(BASE).unwrap()
    }

    fn soft() -> WebauthnAuthenticator<SoftPasskey> {
        // `true` claims user verification, which the options require.
        WebauthnAuthenticator::new(SoftPasskey::new(true))
    }

    /// Registers a software passkey (no resident key: the soft token cannot
    /// do it, so the options are left unpatched).
    async fn soft_register(
        db: &SqlitePool,
        wa: &Webauthn,
        auth: &mut WebauthnAuthenticator<SoftPasskey>,
        user: &UserInfo,
        name: &str,
    ) -> PasskeyInfo {
        let (challenge_id, options) = start_registration(db, wa, user, "s", false).await.unwrap();
        let ccr: CreationChallengeResponse = serde_json::from_str(&options).unwrap();
        let reg = auth.do_registration(origin(), ccr).unwrap();
        let credential = serde_json::to_string(&reg).unwrap();
        register_finish(db, wa, &user.id, "s", &challenge_id, name, &credential)
            .await
            .unwrap()
    }

    async fn mfa_challenge(db: &SqlitePool, user: &UserInfo) -> String {
        let state = serde_json::json!({ "email": user.email }).to_string();
        challenges::create(db, ChallengeKind::Mfa, Some(&user.id), &state)
            .await
            .unwrap()
    }

    fn assert_failed<T: std::fmt::Debug>(result: Result<T>) {
        assert_eq!(result.unwrap_err().to_string(), VERIFICATION_FAILED);
    }

    #[test]
    fn rp_id_from_base_url_with_port_and_slash() {
        let (rp_id, origin) = relying_party("http://localhost:8080/").unwrap();
        assert_eq!(rp_id, "localhost");
        assert_eq!(
            origin.origin().ascii_serialization(),
            "http://localhost:8080"
        );
        assert!(webauthn("http://localhost:8080/").is_ok());

        let (rp_id, _) = relying_party("https://bifrost.example.com").unwrap();
        assert_eq!(rp_id, "bifrost.example.com");
    }

    #[test]
    fn ip_base_url_has_no_passkeys() {
        for url in ["http://192.168.0.10:8080", "http://[::1]:8080/"] {
            assert_eq!(webauthn(url).unwrap_err().to_string(), UNAVAILABLE, "{url}");
        }
    }

    #[test]
    fn require_discoverable_sets_resident_key_and_uv() {
        let wa = webauthn(BASE).unwrap();
        let (mut ccr, _) = wa
            .start_passkey_registration(Uuid::new_v4(), "a@x.com", "a@x.com", None)
            .unwrap();
        require_discoverable(&mut ccr).unwrap();
        let v = serde_json::to_value(&ccr).unwrap();
        let sel = &v["publicKey"]["authenticatorSelection"];
        assert_eq!(sel["residentKey"], "required");
        assert_eq!(sel["requireResidentKey"], true);
        assert_eq!(sel["userVerification"], "required");
        // Everything else survives the patch.
        assert_eq!(v["publicKey"]["user"]["name"], "a@x.com");
    }

    #[tokio::test]
    async fn register_options_require_resident_key_and_uv() {
        let db = test_pool().await;
        let wa = webauthn(BASE).unwrap();
        let user = add_user(&db, "alice@x.com").await;
        let mut auth = soft();
        let existing = soft_register(&db, &wa, &mut auth, &user, "old").await;

        let (challenge_id, options) = register_start(&db, &wa, &user, "s").await.unwrap();
        let c = challenges::get(&db, &challenge_id, ChallengeKind::PasskeyRegister)
            .await
            .unwrap();
        assert_eq!(c.user_id.as_deref(), Some(user.id.as_str()));

        let v: Value = serde_json::from_str(&options).unwrap();
        let pk = &v["publicKey"];
        assert_eq!(pk["authenticatorSelection"]["residentKey"], "required");
        assert_eq!(pk["authenticatorSelection"]["requireResidentKey"], true);
        assert_eq!(pk["authenticatorSelection"]["userVerification"], "required");
        assert_eq!(pk["rp"]["name"], "Bifrost");
        assert_eq!(pk["rp"]["id"], "localhost");
        assert_eq!(pk["user"]["name"], "alice@x.com");
        assert_eq!(pk["user"]["displayName"], "alice@x.com");
        let excluded: Vec<&str> = pk["excludeCredentials"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap())
            .collect();
        assert_eq!(excluded, vec![existing.id.as_str()]);
    }

    #[tokio::test]
    async fn soft_passkey_register_then_second_factor() {
        let db = test_pool().await;
        let wa = webauthn(BASE).unwrap();
        let user = add_user(&db, "bob@x.com").await;
        let mut auth = soft();
        let info = soft_register(&db, &wa, &mut auth, &user, "  Laptop  ").await;
        assert_eq!(info.name, "Laptop");
        assert!(info.last_used_at.is_none());
        assert_eq!(list(&db, &user.id).await.unwrap(), vec![info.clone()]);

        let parent = mfa_challenge(&db, &user).await;
        let options = factor_start(&db, &wa, &user.id, &parent).await.unwrap();
        // The parent challenge keeps what it had.
        let c = challenges::get(&db, &parent, ChallengeKind::Mfa)
            .await
            .unwrap();
        let state: Value = serde_json::from_str(&c.state_json).unwrap();
        assert_eq!(state["email"], "bob@x.com");

        let rcr: RequestChallengeResponse = serde_json::from_str(&options).unwrap();
        let assertion = auth.do_authentication(origin(), rcr).unwrap();
        let credential = serde_json::to_string(&assertion).unwrap();
        factor_finish(&db, &wa, &user.id, &parent, &credential)
            .await
            .unwrap();
        assert!(list(&db, &user.id).await.unwrap()[0].last_used_at.is_some());

        // The ceremony is used up: the same assertion does not verify twice.
        assert_failed(factor_finish(&db, &wa, &user.id, &parent, &credential).await);
    }

    #[tokio::test]
    async fn factor_finish_rejects_garbage_and_other_users() {
        let db = test_pool().await;
        let wa = webauthn(BASE).unwrap();
        let user = add_user(&db, "carol@x.com").await;
        let other = add_user(&db, "dave@x.com").await;
        let mut auth = soft();
        soft_register(&db, &wa, &mut auth, &user, "k").await;

        let parent = mfa_challenge(&db, &user).await;
        factor_start(&db, &wa, &user.id, &parent).await.unwrap();
        assert_failed(factor_finish(&db, &wa, &user.id, &parent, "garbage").await);
        // Another user cannot use this challenge.
        assert!(factor_start(&db, &wa, &other.id, &parent).await.is_err());
        assert_failed(factor_finish(&db, &wa, &other.id, &parent, "{}").await);
        // No passkeys: nothing to start.
        let theirs = mfa_challenge(&db, &other).await;
        assert!(factor_start(&db, &wa, &other.id, &theirs).await.is_err());
    }

    #[tokio::test]
    async fn factor_start_allows_only_own_credentials() {
        let db = test_pool().await;
        let wa = webauthn(BASE).unwrap();
        let a = add_user(&db, "a@x.com").await;
        let b = add_user(&db, "b@x.com").await;
        let mut auth = soft();
        let a1 = soft_register(&db, &wa, &mut auth, &a, "a1").await;
        let a2 = soft_register(&db, &wa, &mut auth, &a, "a2").await;
        soft_register(&db, &wa, &mut auth, &b, "b1").await;

        let parent = mfa_challenge(&db, &a).await;
        let options = factor_start(&db, &wa, &a.id, &parent).await.unwrap();
        let v: Value = serde_json::from_str(&options).unwrap();
        let mut allowed: Vec<String> = v["publicKey"]["allowCredentials"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap().to_owned())
            .collect();
        allowed.sort();
        let mut expected = vec![a1.id, a2.id];
        expected.sort();
        assert_eq!(allowed, expected);
        assert_eq!(v["publicKey"]["userVerification"], "required");
    }

    #[tokio::test]
    async fn register_finish_checks_user_and_challenge() {
        let db = test_pool().await;
        let wa = webauthn(BASE).unwrap();
        let a = add_user(&db, "a@x.com").await;
        let b = add_user(&db, "b@x.com").await;
        let mut auth = soft();
        let (challenge_id, options) = start_registration(&db, &wa, &a, "s", false).await.unwrap();
        let reg = auth
            .do_registration(origin(), serde_json::from_str(&options).unwrap())
            .unwrap();
        let credential = serde_json::to_string(&reg).unwrap();

        // B cannot finish A's ceremony, and the attempt uses it up.
        assert_failed(register_finish(&db, &wa, &b.id, "s", &challenge_id, "", &credential).await);
        assert_failed(register_finish(&db, &wa, &a.id, "s", &challenge_id, "", &credential).await);
        assert!(list(&db, &a.id).await.unwrap().is_empty());
        assert!(list(&db, &b.id).await.unwrap().is_empty());

        // Another session of the same user cannot finish it either.
        let (challenge_id, options) = start_registration(&db, &wa, &a, "s", false).await.unwrap();
        let reg = auth
            .do_registration(origin(), serde_json::from_str(&options).unwrap())
            .unwrap();
        let credential = serde_json::to_string(&reg).unwrap();
        assert_failed(register_finish(&db, &wa, &a.id, "other", &challenge_id, "", &credential).await);
        assert!(list(&db, &a.id).await.unwrap().is_empty());

        // Garbage is a verification failure, not an internal error.
        let (challenge_id, _) = register_start(&db, &wa, &a, "s").await.unwrap();
        assert_failed(register_finish(&db, &wa, &a.id, "s", &challenge_id, "", "garbage").await);
    }

    #[tokio::test]
    async fn login_finish_with_garbage_fails_and_uses_up_challenge() {
        let db = test_pool().await;
        let wa = webauthn(BASE).unwrap();
        let (challenge_id, options) = login_start(&db, &wa).await.unwrap();
        let v: Value = serde_json::from_str(&options).unwrap();
        assert_eq!(v["publicKey"]["allowCredentials"], serde_json::json!([]));
        assert_eq!(v["publicKey"]["userVerification"], "required");
        let c = challenges::get(&db, &challenge_id, ChallengeKind::PasskeyLogin)
            .await
            .unwrap();
        assert!(c.user_id.is_none());

        assert_failed(login_finish(&db, &wa, &challenge_id, "garbage").await);
        assert!(
            challenges::get(&db, &challenge_id, ChallengeKind::PasskeyLogin)
                .await
                .is_err()
        );
        assert_failed(login_finish(&db, &wa, "no-such-challenge", "{}").await);
    }

    #[tokio::test]
    async fn login_start_purges_expired_and_caps_pending_logins() {
        let db = test_pool().await;
        let wa = webauthn(BASE).unwrap();
        let insert = |id: String, expires_at: String| {
            let db = db.clone();
            async move {
                sqlx::query(
                    "INSERT INTO auth_challenges (id, kind, state_json, expires_at) \
                     VALUES (?, 'passkey_login', '{}', ?)",
                )
                .bind(id)
                .bind(expires_at)
                .execute(&db)
                .await
                .unwrap();
            }
        };
        let past = (chrono::Utc::now() - chrono::Duration::seconds(1)).to_rfc3339();
        let future = (chrono::Utc::now() + chrono::Duration::seconds(300)).to_rfc3339();
        insert("old".into(), past).await;
        for n in 0..MAX_PENDING_LOGINS - 1 {
            insert(format!("live{n}"), future.clone()).await;
        }
        // One slot left; the expired row is purged on the way.
        login_start(&db, &wa).await.unwrap();
        let old: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_challenges WHERE id = 'old'")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(old, 0);
        // Full: refused, and nothing is inserted.
        assert_eq!(
            login_start(&db, &wa).await.unwrap_err().to_string(),
            TOO_MANY_LOGINS
        );
        let live: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_challenges")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(live, MAX_PENDING_LOGINS);
    }

    #[tokio::test]
    async fn remove_other_users_passkey_fails() {
        let db = test_pool().await;
        let wa = webauthn(BASE).unwrap();
        let a = add_user(&db, "a@x.com").await;
        let b = add_user(&db, "b@x.com").await;
        let mut auth = soft();
        let key = soft_register(&db, &wa, &mut auth, &a, "a1").await;

        assert!(remove(&db, &b.id, Role::User, &key.id).await.is_err());
        assert_eq!(list(&db, &a.id).await.unwrap().len(), 1);
        remove(&db, &a.id, Role::User, &key.id).await.unwrap();
        assert!(list(&db, &a.id).await.unwrap().is_empty());
        assert_eq!(
            remove(&db, &a.id, Role::User, &key.id).await.unwrap_err().to_string(),
            "passkey not found"
        );
    }

    /// A TOTP secret begun before the first factor must not be confirmable
    /// after a passkey became that factor, not even from the same session.
    #[tokio::test]
    async fn first_passkey_drops_a_pending_totp() {
        let db = test_pool().await;
        let wa = webauthn(BASE).unwrap();
        let a = add_user(&db, "a@x.com").await;
        let secret = super::super::totp::begin(&db, &a.id, &a.email, "s")
            .await
            .unwrap()
            .secret_base32;
        let mut auth = soft();
        soft_register(&db, &wa, &mut auth, &a, "a1").await;

        let code = totp_rs::TOTP::new(
            totp_rs::Algorithm::SHA1,
            6,
            1,
            30,
            totp_rs::Secret::Encoded(secret).to_bytes().unwrap(),
            None,
            String::new(),
        )
        .unwrap()
        .generate_current()
        .unwrap();
        let err = super::super::totp::confirm(&db, &a.id, &code, "s").await.unwrap_err();
        assert_eq!(err.to_string(), "no totp enrollment pending");
        assert!(!super::super::totp::is_enabled(&db, &a.id).await.unwrap());
    }

    #[tokio::test]
    async fn remove_keeps_the_last_required_factor() {
        let db = test_pool().await;
        let a = add_user(&db, "a@x.com").await;
        for id in ["k1", "k2"] {
            sqlx::query(
                "INSERT INTO passkeys (id, user_id, name, passkey_json, created_at) \
                 VALUES (?, ?, 'k', '{}', 'now')",
            )
            .bind(id)
            .bind(&a.id)
            .execute(&db)
            .await
            .unwrap();
        }
        sqlx::query("INSERT INTO server_config (key, value, updated_at) VALUES ('require_2fa', 'true', 'now')")
            .execute(&db)
            .await
            .unwrap();
        remove(&db, &a.id, Role::User, "k1").await.unwrap();
        assert_eq!(
            remove(&db, &a.id, Role::User, "k2").await.unwrap_err().to_string(),
            "2FA is required; add another method first"
        );
        // A confirmed TOTP is another factor.
        sqlx::query("INSERT INTO user_totp (user_id, secret, confirmed_at) VALUES (?, 's', 'now')")
            .bind(&a.id)
            .execute(&db)
            .await
            .unwrap();
        remove(&db, &a.id, Role::User, "k2").await.unwrap();
        assert!(list(&db, &a.id).await.unwrap().is_empty());
    }

    #[test]
    fn passkey_names() {
        assert_eq!(clean_name("").unwrap(), "Passkey");
        assert_eq!(clean_name("   ").unwrap(), "Passkey");
        assert_eq!(clean_name(" 1Password ").unwrap(), "1Password");
        assert_eq!(clean_name(&"é".repeat(60)).unwrap(), "é".repeat(60));
        assert!(clean_name(&"x".repeat(61)).is_err());
    }
}
