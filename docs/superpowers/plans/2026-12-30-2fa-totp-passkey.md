# 2FA (TOTP + passkey) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Second factor for Bifrost login: TOTP and passkeys (passkey alone signs in). It is built to work smoothly with 1Password, and admins can require 2FA per role group.

**Architecture:** There is no half-session. Between password and second factor the only state is a row in `auth_challenges`, referenced by the HttpOnly cookie `bifrost_mfa`, and no guard accepts that cookie.

| Piece | Lives in |
|---|---|
| TOTP and recovery codes | `src/server/totp.rs` |
| WebAuthn | `src/server/passkeys.rs` (webauthn-rs) |
| Requirement flags, admin reset | `src/server/mfa_policy.rs` |
| Step-up for sensitive actions | `src/server/challenges.rs` |
| Browser side | `assets/passkey.js`, loaded like `webrtc.js` |

**Tech Stack:** Rust, Dioxus 0.7 fullstack, Axum 0.8, sqlx 0.8 on SQLCipher, `totp-rs`, `webauthn-rs` 0.5, `sha2`.

**Spec:** `docs/superpowers/specs/2026-12-30-2fa-totp-passkey-design.md` (read it; this plan argues from it).

## Global Constraints

**Build and checks**

- New migration is `migrations/0005_two_factor.sql`. Never edit 0001–0004 (sqlx checksums).
- Windows build: `PERL=C:/Strawberry/perl/bin/perl.exe`.
- Every task ends green on all three:
  - `cargo +1.101.0 clippy --features server --all-targets -- -D warnings`
  - `cargo clippy --target wasm32-unknown-unknown -- -D warnings`
  - `cargo +1.101.0 test --features server`
- Server-only code goes under `src/server/` (already `cfg(not(wasm32))`). The `eval` calls are wasm-only (`#[cfg(target_arch = "wasm32")]`).
- No `GenerationalRef`/`WriteLock` held across `.await` (clippy.toml).
- Tailwind first; regenerate and commit `assets/tailwind.css` via `dx build --platform web --release` (no `--features server`) when new classes are used.

**Security values**

- Challenge cookie: `bifrost_mfa`, HttpOnly, `SameSite=Strict`, `Path=/`, `Max-Age=300`, `Secure` iff `cookie_secure()`. Challenge TTL is 5 min and 5 wrong attempts delete it.
- TOTP: SHA1, 6 digits, 30 s period, skew ±1 step, and the step must be greater than `last_step`. Issuer `Bifrost`, account = user e-mail. URI is `otpauth://totp/Bifrost:{email}?secret=…&issuer=Bifrost&algorithm=SHA1&digits=6&period=30`.
- Recovery codes: 10, single use, stored as SHA-256 hex. Format is `xxxxx-xxxxx`, lowercase base32 alphabet without `0 1 8 9`.
- WebAuthn:
  - `rp_id` = host of `server.base_url`, `rp_origin` = `base_url` without trailing slash, `rp.name = "Bifrost"`;
  - `userVerification: required`, `residentKey: required`;
  - `user.name` = `user.displayName` = e-mail.
- Config keys in `server_config`: `require_2fa` (Admin+User) and `require_2fa_guests` (Guest). Values are `"true"`/`"false"`, missing means false.

**1Password autocomplete**

- Login e-mail: `username webauthn`.
- Password: `current-password`.
- Code field: `one-time-code`, `inputmode=numeric`, `pattern=[0-9]*`, `maxlength=6`, plus a hidden `autocomplete=username` input carrying the e-mail.
- New password: `new-password`.

## Review Focus

1. **Same TOTP code submitted twice concurrently.** Exactly one wins: an atomic `UPDATE user_totp SET last_step=? WHERE user_id=? AND last_step < ?`, checking rows_affected. Test in Task 2.
2. **E-mail case or whitespace differs between the password step and the passkey/TOTP lookup.** All lookups use the user id from the challenge, never the typed e-mail. Test in Task 4.
3. **User deleted or reset by admin while a challenge or step-up is pending.** Finishing fails with 401 and no session. Test in Task 3.
4. **1Password passkeys report sign counter 0 every time.** Login still succeeds; webauthn-rs must not treat 0 as a clone. Test in Task 5.
5. **`base_url` with a port or trailing slash (`http://localhost:8080/`).** The rp_id is `localhost`, the origin has no slash, and the well-known JSON URLs have no double slash. Tests in Tasks 5 and 9.


## Revisions from plan review (BINDING — they override the task text below)

Every implementer reads this whole section plus their own task.

**Task 1**

- `user_totp.last_step` is `INTEGER NOT NULL DEFAULT 0`.
- Add `user_totp.failed INTEGER NOT NULL DEFAULT 0` and `user_totp.locked_until TEXT`.
- Every single-use consume is atomic:
  - `DELETE … WHERE id=? AND kind=? AND expires_at > ? RETURNING …`, and treat 0 rows as `"challenge expired"`;
  - add `take(pool, id, kind) -> Result<Challenge>`, which is get + delete in one statement;
  - `fail` is `UPDATE … SET attempts=attempts+1 … RETURNING attempts`.
- Add `find_step_up(pool, user_id, session_hash) -> Result<Option<Challenge>>`, which returns an unverified one, for the passkey step-up.

**Task 2**

- `confirm` writes `last_step` = the confirming code's step, so the confirmation code can't be replayed at the first login.
- `confirm` returns recovery codes only if the user has none unused; otherwise an empty vec.
- **Per-user TOTP throttle:**
  - `verify` increments `failed` on a miss;
  - at 5 misses it sets `locked_until = now+15 min` and returns `Err("too many attempts")` while locked;
  - a hit resets `failed` to 0.
  - Test `five_misses_lock_totp_for_user`.
- `get_url()` from totp-rs omits default digits/period/algorithm and percent-encodes the label. Test only the `otpauth://totp/` prefix plus `issuer=Bifrost` plus that the secret is present.
- QR: render `qr_png_base64` as a real `<img>`; the 1Password extension scans it.

**Task 3**

- `reset_user_2fa` / `set_mfa_required` when the admin has no factor return `"enable 2FA on your own account first"`, not a step-up error.

**Task 4**

- **Lockout:** `login_from` must NOT call `clear_failures` when it returns `NeedsFactor`/`NeedsEnrollment`; clear only when a session is issued. Make `record_failure`/`clear_failures` `pub(crate)` and key them with the normalized e-mail stored in the challenge.
- **Cookies:** a response can carry only ONE `Set-Cookie` (`add_response_header` uses insert). When a session is issued from a challenge, set only the session cookie and delete the challenge row; the stale `bifrost_mfa` expires by itself.
- **Enroll path:**
  - re-check `!has_any_factor` at confirm/finish (else 401 `"login expired"`);
  - after the first factor is enrolled (either path) revoke the user's OTHER sessions.
- **Session path:** `enroll_totp_begin` requires step-up when `has_any_factor`. `enroll_totp_confirm` keeps the step-up requirement too, by checking it in begin and storing the pending state.
- **Keep the wasm build green in this task:** adapt `src/pages/login.rs` minimally to the new `LoginStep`:
  - `Session` → current behaviour;
  - otherwise → a placeholder message. Task 7 replaces it.
- **Tests:**
  - `tests/auth.rs:209` uses `login_from(..).unwrap().email`; update it.
  - `tests/server_fns.rs` can only call `set_global_pool` once: put the new checks inside the existing single test, or into helper fns called from it.
  - Extend its `call` helper to return response headers so `Set-Cookie` can be asserted.
- `require_2fa` / `require_2fa_guests` must NOT be in `keys::EDITABLE` (`set_app_config` can't touch them).

**Task 5**

- **Passkey login start:**
  - Return `{ challenge_id, options }` in the BODY. Do not set `bifrost_mfa`; it would clobber a pending Mfa/Enroll on reload.
  - `passkey_login_finish(challenge_id, credential)`.
  - Rate-limit start with a separate looser limiter (30/min/IP) and finish with `login_allowed`.
  - The JS re-arms the conditional get about every 4 min.
- `start_discoverable_authentication` forces `mediation: "conditional"`. The button path strips `mediation` from the JSON before `navigator.credentials.get`.
- **Registration:**
  - On the Enroll path, keep the registration state inside the Enroll challenge (cookie id).
  - On the session path, `passkey_register_start` returns `{ challenge_id, options }` and finish takes `challenge_id`. The challenge is bound to the user_id and checked.
- **Making the WebAuthn instance:** build it lazily per call. If `base_url` has no domain (an IP) return `"passkeys unavailable on this host"`; TOTP keeps working.
- **ResidentKey patch:** make it a separate fn `require_discoverable(&mut CreationChallengeResponse)` and unit-test it.
- **softpasskey:**
  - It cannot do resident keys, discoverable login or UV without `falsify_uv`. Use `SoftPasskey::new(true)` only for an integration test of `register_start` (UNPATCHED options) → `register_finish` → `factor_start` → `factor_finish`.
  - Discoverable login is covered by the manual DevTools check in Task 9.
  - Drop the zero-counter test; core accepts counter 0.
- Passkey challenges are consumed atomically via `challenges::take`.

**Task 6**

- `step_up_totp` goes through the per-user TOTP throttle (Task 2). Never unlimited.
- Step-up also gates:
  - `create_user` when the new role is Admin;
  - `reset_user_password`;
  - `enroll_totp_begin` and `passkey_register_start` when `has_any_factor`.
- `take_step_up` is atomic (DELETE … RETURNING).
- UX: if a step-up code equals the one just used at login, the server answers `"code already used, wait for the next one"`.

**Task 7**

- The login e-mail input currently has `autocomplete: "email"` (`login.rs:194`); change it to `"username webauthn"`.
- The secret has a "Copiar" button.
- Do not claim that the `otpauth://` link opens 1Password; it is a convenience link only.

---

### Task 1: Migration and challenge store

**Files:**
- Create: `migrations/0005_two_factor.sql`, `src/server/challenges.rs`
- Modify: `src/server/mod.rs` (add `pub mod challenges;`)
- Test: unit tests in `src/server/challenges.rs`

**Interfaces:**
- Produces:
  - `enum ChallengeKind { Mfa, Enroll, StepUp, PasskeyLogin, PasskeyRegister }`, stored as lowercase snake text.
  - `struct Challenge { id: String, user_id: Option<String>, kind: ChallengeKind, state_json: String, attempts: i64 }`
  - `async fn create(pool, kind, user_id: Option<&str>, state_json: &str) -> Result<String>`: returns id (256-bit hex), TTL 300 s.
  - `async fn get(pool, id, kind) -> Result<Challenge>`: errors `"challenge expired"` when missing, expired or the wrong kind.
  - `async fn update_state(pool, id, state_json) -> Result<()>`
  - `async fn fail(pool, id) -> Result<bool>`: increments attempts, deletes at 5, returns true when deleted.
  - `async fn consume(pool, id) -> Result<()>`: delete.
  - `async fn purge_expired(pool) -> Result<u64>`
  - `const MFA_COOKIE: &str = "bifrost_mfa"`
  - `fn mfa_cookie(id, secure) -> String`, `fn clear_mfa_cookie(secure) -> String`
  - `fn mfa_from_headers(&HeaderMap) -> Option<String>`

**Steps:**
- [ ] Write the SQL for the four tables exactly as in the spec's "Banco" table: `user_totp`, `recovery_codes`, `passkeys`, `auth_challenges`. All user FKs are `ON DELETE CASCADE`. Add indexes `idx_recovery_codes_user`, `idx_passkeys_user` and `idx_auth_challenges_expires`.
- [ ] Write failing tests:
  - `create_then_get_roundtrip`;
  - `get_wrong_kind_is_expired`;
  - `get_after_ttl_is_expired` (insert a row with a past `expires_at` directly);
  - `fail_five_times_deletes`, where the 5th `fail` returns true and `get` errors;
  - `mfa_cookie_attributes`, which asserts the string contains `HttpOnly`, `SameSite=Strict`, `Max-Age=300` and contains `Secure` only when secure=true.
- [ ] Run `cargo +1.101.0 test --features server --lib challenges`. Expected: FAIL (not defined).
- [ ] Implement, following `auth::session_cookie` / `token_from_headers` style. Call `purge_expired` from `src/server/cleanup.rs`'s hourly job.
- [ ] Re-run. Expected: PASS. Commit `feat(2fa): auth_challenges table and challenge store`.

### Task 2: TOTP and recovery codes

**Files:**
- Create: `src/server/totp.rs`
- Modify: `Cargo.toml`, adding server-only deps:
  - `totp-rs = { version = "5", features = ["qr", "otpauth", "gen_secret"] }`
  - `sha2 = "0.10"`
- Modify: `src/server/mod.rs`
- Test: unit tests in `src/server/totp.rs`

**Interfaces:**
- Produces:
  - `struct TotpEnrollment { secret_base32: String, otpauth_url: String, qr_png_base64: String }`
  - `async fn begin(pool, user_id, email) -> Result<TotpEnrollment>`: upserts an unconfirmed row (`confirmed_at NULL`) and replaces any previous unconfirmed one. Errors `"totp already enabled"` if one is confirmed.
  - `async fn confirm(pool, user_id, code) -> Result<Vec<String>>`: sets `confirmed_at` and returns 10 fresh recovery codes, replacing old ones.
  - `async fn verify(pool, user_id, code, now_unix: u64) -> Result<bool>`: confirmed TOTP only, enforces `last_step` atomically.
  - `async fn use_recovery_code(pool, user_id, code) -> Result<bool>`: case- and whitespace-insensitive; marks `used_at`.
  - `async fn regenerate_recovery_codes(pool, user_id) -> Result<Vec<String>>`
  - `async fn disable(pool, user_id) -> Result<()>`: deletes the TOTP row only.
  - `async fn is_enabled(pool, user_id) -> Result<bool>`
  - `async fn has_any_factor(pool, user_id) -> Result<bool>`: true if a confirmed TOTP or ≥1 passkey exists. It queries the `passkeys` table directly.

**Steps:**
- [ ] Write failing tests:
  - `otpauth_url_has_issuer_and_label`: url starts with `otpauth://totp/Bifrost:` and contains `issuer=Bifrost`, `digits=6`, `period=30`.
  - `unconfirmed_totp_does_not_verify`
  - `verify_accepts_current_and_adjacent_steps`: generate codes with totp-rs at `now`, `now-30` and `now+30`, all accepted on fresh rows. A code from `now-90` is rejected.
  - `same_code_twice_is_rejected`: second verify with the same `now` → false.
  - `concurrent_same_code_only_one_wins`: two `verify` calls via `tokio::join!`, exactly one true.
  - `confirm_returns_ten_unique_codes_matching_format`: regex `^[a-km-z2-7]{5}-[a-km-z2-7]{5}$` over the reduced alphabet in Global Constraints.
  - `recovery_code_is_single_use_and_case_insensitive`: `"  ABCDE-FGHIJ "` style works once.
  - `regenerate_invalidates_old_codes`
  - `stored_codes_are_hashed`: no plaintext code in `recovery_codes`.
- [ ] Run and expect FAIL.
- [ ] Implement with `totp_rs::TOTP::new(Algorithm::SHA1, 6, 1, 30, secret, Some("Bifrost".into()), email)`. The step is `now_unix / 30`; the window is checked by comparing against `generate(t)` for t in steps −1..=+1. Use `OsRng` for codes.
- [ ] Run and expect PASS. Commit `feat(2fa): TOTP enrollment, verification and recovery codes`.

### Task 3: Requirement policy, admin reset, CLI

**Files:**
- Create: `src/server/mfa_policy.rs`
- Modify: `src/server/mod.rs`, `src/main.rs` (add the `reset-2fa` subcommand next to `backup`)
- Test: unit tests in `src/server/mfa_policy.rs`

**Interfaces:**
- Consumes: `totp::has_any_factor`.
- Produces:
  - `async fn required_for(pool, role: Role) -> Result<bool>`: Guest reads `require_2fa_guests`; Admin and User read `require_2fa`.
  - `async fn set_required(pool, actor: &UserInfo, guests: bool, on: bool) -> Result<()>`.
    - Refuses with `"enable 2FA on your own account first"` when `on` and the actor has no factor.
    - When turning on, deletes `user_sessions` of users of the affected roles without any factor.
  - `async fn reset_user(pool, actor_id, user_id) -> Result<()>`: deletes TOTP, passkeys, recovery codes, that user's challenges and that user's sessions. Refuses `"cannot reset your own 2FA"` when actor == user.
  - `async fn reset_by_email(pool, email) -> Result<()>`: same without the actor check, for the CLI.
  - `async fn can_remove_factor(pool, user_id, role) -> Result<bool>`: false when required and this is the last factor.
- CLI: `bifrost reset-2fa <email>` prints `2FA reset for <email>; sessions revoked`. It exits 1 with a message on an unknown e-mail.

**Steps:**
- [ ] Write failing tests:
  - `guest_flag_is_independent`: set only `require_2fa_guests`, then `required_for(Guest)` is true and `required_for(User)` is false.
  - `enabling_without_own_factor_is_refused`
  - `enabling_revokes_sessions_of_unenrolled_only`: two users, one with TOTP; only the other's session row is gone.
  - `reset_clears_factors_and_sessions`
  - `reset_self_is_refused`
  - `last_factor_cannot_be_removed_when_required`
  - `pending_challenge_dies_with_reset` (Review Focus 3): a `Mfa` challenge for the user is gone after `reset_user`; user deletion cascades too.
- [ ] Run and expect FAIL. Implement. Wire the CLI by copying the `backup` arm's runtime and pool setup.
- [ ] Run and expect PASS. Commit `feat(2fa): per-role requirement flags, admin reset, reset-2fa CLI`.

### Task 4: Login in steps (password → code, enforced enrollment)

**Files:**
- Modify:
  - `src/server/auth.rs`: `login_from` stops creating the session itself; add `create_session`.
  - `src/models/auth.rs`
  - `src/api.rs`
- Test: `tests/server_fns.rs` (new tests); existing `tests/auth.rs` and `tests/handlers.rs` keep passing via `auth::login` → `Session`.

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - `src/models/auth.rs`: `enum LoginStep { Session(LoginResponse), SecondFactor { email: String, totp: bool, passkey: bool }, Enroll { email: String } }`, serde-tagged, `PartialEq + Clone`.
  - `auth::create_session(pool, user_id) -> Result<LoginResponse>`, the extracted insert.
  - `auth::login_from(...) -> Result<LoginOutcome>`, where `enum LoginOutcome { Session(LoginResponse), NeedsFactor { user_id, email, totp: bool, passkey: bool }, NeedsEnrollment { user_id, email } }`. `auth::login` stays a test helper returning `LoginResponse`: it panics/errors unless `Session`.
  - Server fns:
    - `login_user(email, password) -> Result<LoginStep, ServerFnError>`: sets the session cookie or the `bifrost_mfa` cookie.
    - `verify_second_factor(code: String) -> Result<LoginResponse, ServerFnError>`: TOTP or recovery code. A wrong code → 401 `"invalid code"` and calls `challenges::fail` plus the existing per-(e-mail, IP) failure counter. A missing challenge → 401 `"login expired"`.
    - `enroll_totp_begin() -> Result<TotpEnrollmentView, ServerFnError>`: accepts a session OR an `Enroll` challenge. `TotpEnrollmentView { otpauth_url, secret, qr_png_base64 }` lives in models.
    - `enroll_totp_confirm(code) -> Result<EnrollResult, ServerFnError>`: `EnrollResult { recovery_codes: Vec<String>, signed_in: bool }`. On the `Enroll` path it also creates the session and clears `bifrost_mfa`.
    - `get_security_status() -> Result<SecurityStatus, ServerFnError>`: `SecurityStatus { totp: bool, passkeys: Vec<PasskeyInfo>, recovery_left: u32, required: bool }`. `PasskeyInfo { id, name, created_at, last_used_at: Option<String> }` is defined here and used in Task 5.

**Steps:**
- [ ] Write failing tests in `tests/server_fns.rs`, using its `path_of` helper:
  - `login_without_2fa_returns_session_cookie`
  - `login_with_totp_returns_second_factor_and_only_mfa_cookie`: response sets `bifrost_mfa`, not `bifrost_session`.
  - `mfa_cookie_does_not_authenticate`: calling `get_session_user` with only `bifrost_mfa` → 401. Also add a handlers test: `GET /f/<id>` with only `bifrost_mfa` → 401.
  - `verify_second_factor_with_valid_code_sets_session`
  - `verify_second_factor_wrong_code_five_times_expires_login`: 6th call → `"login expired"`.
  - `recovery_code_completes_login`
  - `enforced_enrollment_flow`: with `require_2fa` on and a user without a factor, login → `Enroll`, then `enroll_totp_begin`, then `enroll_totp_confirm` with a generated code. Afterwards `signed_in` is true and the session cookie works.
  - `enroll_challenge_cannot_call_other_fns`: `list_users`/`get_file_info` with only `bifrost_mfa` → 401.
  - `login_email_case_insensitive_through_factor` (Review Focus 2): log in as `"  Alice@X.com "`, finish with a code, and the session belongs to the original user.
- [ ] Run `cargo +1.101.0 test --features server --test server_fns` and expect FAIL.
- [ ] Implement:
  - The `Enroll`/`Mfa` challenge `state_json` holds `{ "email": … }`.
  - The decision order in `login_from`: has a factor → `NeedsFactor`; else required → `NeedsEnrollment`; else `Session`.
- [ ] Run the full suite and expect PASS. Commit `feat(2fa): two-step login with TOTP and enforced enrollment`.

### Task 5: Passkeys (register, discoverable login, second-factor, list/remove)

**Files:**
- Create: `src/server/passkeys.rs`
- Modify:
  - `Cargo.toml`, server-only: `webauthn-rs = { version = "0.5", features = ["danger-allow-state-serialisation", "conditional-ui"] }`. Dev-dep `webauthn-authenticator-rs = { version = "0.5", features = ["softpasskey"] }` only if it builds on Windows with vendored OpenSSL. If it doesn't, drop it and cover the round trip in Task 9's manual check.
  - `src/server/mod.rs`, `src/api.rs`, `src/models/auth.rs`
- Test: unit tests in `src/server/passkeys.rs`, plus `tests/server_fns.rs`.

**Interfaces:**
- Consumes: `challenges`, `auth::create_session`, `totp::has_any_factor`, `mfa_policy::can_remove_factor`, `PasskeyInfo`.
- Produces in `passkeys`:
  - `fn webauthn(base_url: &str) -> Result<Webauthn>`: rp_id = host, origin = trimmed base_url, name `Bifrost`.
  - `register_start(pool, wa, user: &UserInfo) -> Result<(challenge_id, String /*CreationChallengeResponse JSON*/)>`. Patch `authenticator_selection` to `resident_key = Required`, `require_resident_key = true`, `user_verification = Required`, and fill `excludeCredentials` with existing passkeys.
  - `register_finish(pool, wa, user_id, challenge_id, name, credential_json) -> Result<PasskeyInfo>`: names are 1–60 chars, default `"Passkey"`.
  - `login_start(pool, wa) -> Result<(challenge_id, String)>`: discoverable, `start_discoverable_authentication`.
  - `login_finish(pool, wa, challenge_id, credential_json) -> Result<String /*user_id*/>`: identifies the user via `identify_discoverable_authentication`, updates `passkey_json` counter and `last_used_at`.
  - `factor_start(pool, wa, user_id, parent_challenge_id) -> Result<String>`: `allowCredentials` holds only that user's passkeys; state is stored in the parent `Mfa`/`StepUp` challenge's `state_json`.
  - `factor_finish(pool, wa, user_id, parent_challenge_id, credential_json) -> Result<()>`
  - `list(pool, user_id) -> Result<Vec<PasskeyInfo>>`
  - `remove(pool, user_id, id) -> Result<()>`: own passkeys only.
- Server fns in api.rs:
  - `passkey_login_start() -> Result<String, ServerFnError>`: sets `bifrost_mfa` to the `PasskeyLogin` challenge id, rate-limited by `login_allowed`.
  - `passkey_login_finish(credential: String) -> Result<LoginResponse, ServerFnError>`
  - `passkey_factor_start() -> Result<String, ServerFnError>` and `passkey_factor_finish(credential) -> Result<LoginResponse, ServerFnError>`, used on the `Mfa` challenge.
  - `passkey_register_start() -> Result<String, ServerFnError>` and `passkey_register_finish(name, credential) -> Result<EnrollResult, ServerFnError>`.
    - Accept a session or an `Enroll` challenge.
    - If the account had no factor before, return fresh recovery codes (`totp::regenerate_recovery_codes`); otherwise an empty vec.
    - On the `Enroll` path, sign in.
    - Step-up gating is Task 6.

**Steps:**
- [ ] Write failing tests:
  - `rp_id_from_base_url_with_port_and_slash` (Review Focus 5): `http://localhost:8080/` → rp_id `localhost`, and the origin is `http://localhost:8080`.
  - `register_options_require_resident_key_and_uv`: parse the JSON; `authenticatorSelection.residentKey == "required"`, `userVerification == "required"`, `rp.name == "Bifrost"`, `user.name == email`.
  - `factor_start_allows_only_own_credentials`: insert passkey rows for two users; `allowCredentials` holds only user A's ids.
  - `remove_other_users_passkey_fails`
  - If softpasskey builds:
    - `soft_passkey_register_and_discoverable_login_roundtrip`, which returns the right user_id;
    - `zero_counter_still_logs_in_twice` (Review Focus 4).
  - Server fns: `passkey_login_finish_with_garbage_is_401_not_500`; `passkey_login_start_without_session_is_allowed`.
- [ ] Run and expect FAIL. Implement. Store `Passkey` as serde JSON; store the registration and authentication states as JSON in `state_json`. Map every webauthn error to 401 `"passkey verification failed"`.
- [ ] Run the full suite and expect PASS. Commit `feat(2fa): passkey registration, discoverable login and passkey second factor`.

### Task 6: Step-up for sensitive actions

**Files:**
- Modify: `src/api.rs`, `src/server/challenges.rs`
- Test: `tests/server_fns.rs`

**Interfaces:**
- Produces:
  - `challenges::step_up_begin(pool, user_id, session_token) -> Result<String>`: a `StepUp` challenge with `state_json {"session": sha256(token), "verified": false}`.
  - `challenges::mark_verified(pool, id)`.
  - `challenges::take_step_up(pool, user_id, session_token) -> Result<()>`: finds a verified, unexpired `StepUp` for this user and session, then consumes it. Errors `"step-up required"`.
  - Server fns:
    - `step_up_totp(code) -> Result<(), ServerFnError>`: begins and verifies in one call;
    - `step_up_passkey_start() -> Result<String, _>` and `step_up_passkey_finish(credential) -> Result<(), _>`, via `passkeys::factor_*`.
  - Sensitive fns (each calls `take_step_up` first, 403 `"step-up required"` otherwise):
    - `disable_totp()`, `remove_passkey(id)`, `regenerate_recovery_codes() -> Vec<String>`;
    - `set_mfa_required(guests: bool, on: bool)` (admin);
    - `reset_user_2fa(user_id)` (admin);
    - `passkey_register_start` when `has_any_factor` is already true.
  - `disable_totp` and `remove_passkey` also check `can_remove_factor` → 409 `"2FA is required; add another method first"`.

**Steps:**
- [ ] Write failing tests:
  - `sensitive_fn_without_step_up_is_403`, covering each of the 6 fns;
  - `step_up_totp_then_disable_totp_succeeds`;
  - `step_up_is_single_use`: the second sensitive call → 403;
  - `step_up_bound_to_session`: verified on session A, used on session B of the same user → 403;
  - `first_factor_needs_no_step_up`.
- [ ] Run, expect FAIL, implement, expect PASS. Commit `feat(2fa): step-up confirmation for sensitive security actions`.

### Task 7: Browser side — `assets/passkey.js` and login page

**Files:**
- Create: `assets/passkey.js`
- Modify:
  - `src/app.rs` or wherever `webrtc.js` is included: load `passkey.js` the same way;
  - `src/pages/login.rs`.

**Interfaces:**
- Produces in JS (on `window`):
  - `bifrostPasskeySupported(): Promise<boolean>`: true only if `PublicKeyCredential` exists AND `location.origin` equals the `data-base-url` the page provides (spec: hide passkey on other hosts).
  - `bifrostConditionalAvailable(): Promise<boolean>`
  - `bifrostCreate(optionsJson): Promise<string>`
  - `bifrostGet(optionsJson, conditional: boolean): Promise<string>`. These convert base64url ↔ ArrayBuffer for challenge, user.id, allow/excludeCredentials[].id, and return `JSON.stringify` of the credential with base64url fields.
  - `bifrostAbortConditional()`
  - Rust calls them through `eval` + `dioxus.send`, as `home.rs` does for webrtc.

**Login page behaviour:**
- E-mail `autocomplete="username webauthn"`, password `current-password`.
- On mount (wasm), if conditional is available: `passkey_login_start`, then `bifrostGet(opts, true)`, then `passkey_login_finish`, then navigate to `?next` or `/`. Abort it when the password form submits.
- Button "Entrar com passkey" (only if supported) runs the same with `conditional=false`.
- After `login_user`:
  - `SecondFactor`: show the code step. Code input with the 1Password attributes from Global Constraints, a hidden username input with the e-mail, and a "Usar passkey" button when `passkey`. A link "Usar código de recuperação" switches the input to text with `autocomplete="off"` and maxlength 11.
  - `Enroll`: show "Seu administrador exige 2FA" with two options:
    - "Adicionar passkey" (`passkey_register_start`/`finish`);
    - "Configurar app autenticador" (QR image from `qr_png_base64`, clickable `otpauth_url` link, the secret in monospace, confirm code field).
    - Then show the recovery codes once with "Copiar todos" and "Continuar".
- Errors: `"invalid code"` → "Código inválido"; `"login expired"` → back to step 1 with "Login expirou, entre de novo".

**Steps:**
- [ ] Implement the JS and the page.
- [ ] Run both clippy commands; expect clean.
- [ ] Manual: `dx serve --platform web` with the scratchpad demo `.env`. Log in as a user with TOTP; the code step shows. With 2FA off, login is unchanged.
- [ ] Commit `feat(2fa): login page second-factor, enrollment and passkey sign-in`.

### Task 8: Settings → Segurança and admin controls

**Files:**
- Modify: `src/pages/settings.rs`. Add a `SecuritySection` component visible to all roles, and admin controls inside the existing admin area.

**Behaviour, all through the Task 4–6 server fns:**
- **TOTP:**
  - "Ativar app autenticador": QR, `otpauth` link, secret, confirm code, then show the 10 recovery codes once.
  - "Desativar" opens the step-up dialog.
- **Passkeys:**
  - A list showing name, created date and last-used date (or "nunca"), with "Remover" (step-up).
  - "Adicionar passkey" has a name input (placeholder "1Password") and uses step-up if a factor exists.
- **Recovery:** "Restam N códigos", and "Gerar novos" (step-up).
- **Step-up dialog** (one shared component): a code field with `one-time-code` attributes, or "Confirmar com passkey". On success it runs the pending action.
- **Admin:**
  - two toggles, "Exigir 2FA para usuários e admins" and "Exigir 2FA para convidados" (step-up). They show the server error text when refused.
  - A "Zerar 2FA" button per row in the user list (step-up, confirm dialog), hidden on the admin's own row.
- **Change-password form:** add a hidden `input autocomplete="username"` with the e-mail; current `current-password`, new `new-password`.

**Steps:**
- [ ] Implement.
- [ ] Regenerate `assets/tailwind.css` if new classes are used.
- [ ] Run both clippy commands; expect clean.
- [ ] Commit `feat(2fa): Settings security section and admin 2FA controls`.

### Task 9: Well-known endpoints, docs, full verification

**Files:**
- Modify: `src/main.rs` (routes), `src/server/download.rs` or a small new `src/server/well_known.rs`, `CLAUDE.md`, `docs/DEPLOYMENT.md`
- Test: `tests/handlers.rs`

**Interfaces:**
- `GET /.well-known/change-password` → 302 `Location: /settings`, no auth.
- `GET /.well-known/passkey-endpoints` → 200 `application/json` `{"enroll":"<base>/settings","manage":"<base>/settings"}`, where base is the trimmed base_url and there is no auth.

**Steps:**
- [ ] Write failing handler tests:
  - `well_known_change_password_redirects`;
  - `passkey_endpoints_json_has_no_double_slash`, with base_url `http://localhost:8080/` (Review Focus 5).
- [ ] Implement and route them. Confirm the CSRF and auth layers don't block GETs to `/.well-known/*`.
- [ ] Update docs:
  - `CLAUDE.md`: endpoint table, server fns table, the `totp.rs`/`passkeys.rs`/`mfa_policy.rs`/`challenges.rs` module lines and the login flow.
  - `docs/DEPLOYMENT.md`: a "2FA" section covering the toggles, `bifrost reset-2fa <email>`, and the note that passkeys only work on `base_url`.
- [ ] Run all three checks from Global Constraints; expect all green.
- [ ] Manual browser check with `dx build --platform web --release` and the demo env, using the Chrome DevTools virtual authenticator (resident key + UV on):
  - register a passkey in Settings;
  - log out;
  - conditional UI offers it;
  - sign in with it;
  - enable TOTP via `otpauth` and log in with a code;
  - use a recovery code once (second use fails);
  - turn on the requirement, and a new user goes through enrollment.
- [ ] Commit `feat(2fa): well-known endpoints for password managers, docs`.
