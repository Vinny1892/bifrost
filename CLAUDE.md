# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

**Bifrost** is a P2P + server-cached file sharing application built with [Dioxus 0.7](https://dioxuslabs.com/learn/0.7) fullstack and Rust. Users can share files either by uploading to the server (7-day TTL, shareable links) or via direct WebRTC P2P transfer. Targets web (default), desktop, and mobile from a single codebase.

## Commands

```sh
# Serve with hot-reload (builds WASM frontend + server)
dx serve --platform web

# Build for production
cargo build --features server --release

# Run all tests (server feature required for DB/storage tests)
cargo test --features server

# Run a specific test suite
cargo test --features server --test storage
cargo test --features server --test sessions

# Lint
cargo clippy --features server

# Browser-side passkey helper tests (not run in CI)
node --test tests/js/*.test.mjs

# Post-deploy smoke test (healthz, login, chunked upload + sha256); see docs/DEPLOYMENT.md
SMOKE_BASE_URL=... SMOKE_EMAIL=... SMOKE_PASSWORD=... python3 scripts/smoke.py

# Way back in for a user who lost their second factor (same DB env as the server)
bifrost reset-2fa <email>
```

Install the `dx` CLI: `curl -sSL http://dioxus.dev/install.sh | sh`

Tailwind CSS is compiled automatically by `dx serve` (detects `tailwind.css` in project root).

## Architecture

### Module layout

```
src/
  main.rs          — entry point; server Axum setup OR dioxus::launch(App)
  lib.rs           — re-exports for integration tests
  api.rs           — Dioxus server functions (compiled on client + server)
  app.rs           — Route enum, root App component, Navbar layout
  models/          — shared types: FileRecord, UploadResponse, SignalMessage, …
  components/      — reusable UI: FileUploader, ProgressBar, 2FA pieces (two_factor, step_up, passkey eval bridge)
  pages/           — route components: Home, Download, Receive, Login (+ login_steps), Settings (+ security)
  server/          — server-only modules (cfg(not(target_arch = "wasm32")))
    config.rs      — BifrostConfig: loads bifrost.toml + env-var overrides
    db.rs          — SQLite pool init + global pool accessor
    storage/       — StorageBackend trait (+ UploadWriter for chunks), LocalStorage, S3Storage, StorageRouter
    auth.rs        — Argon2, login lockout, session cookie, users, password change
    challenges.rs  — short-lived 2FA/passkey challenges (bifrost_mfa cookie, step-up), single use
    totp.rs        — TOTP (RFC 6238), recovery codes, per-user lock, "has a factor?"
    passkeys.rs    — WebAuthn (rp = base_url host): register, discoverable login, second factor
    mfa_policy.rs  — who must use 2FA, factor removal rules, admin / CLI reset
    well_known.rs  — /.well-known/change-password and passkey-endpoints
    upload.rs      — POST /api/upload (streaming, auth, size/quota limits)
    chunked.rs     — /api/upload/chunked: in-memory sessions, chunk PUTs, complete/abort
    download.rs    — GET /f/:file_id, GET /share/:token (streaming), GET /healthz
    ice.rs         — GET /api/ice-config (STUN + Cloudflare TURN / coturn)
    integrations.rs — R2/TURN set in Settings: load, test, save (encrypted DB), live reload
    sessions.rs    — P2P session CRUD (create, get, close, purge)
    signaling.rs   — WebRTC relay over WebSocket + SignalingRegistry
    cleanup.rs     — background task: purge expired files & sessions hourly; idle chunked uploads every 5 min
migrations/        — sqlx SQL migrations (applied automatically at startup)
  0005_two_factor.sql, 0006_totp_pending_binding.sql — 2FA (TOTP, recovery codes, passkeys, challenges)
assets/
  webrtc.js        — browser WebRTC + DataChannel file-transfer logic
  passkey.js       — navigator.credentials create/get, conditional UI (tests in tests/js/)
  main.css         — base styles
```

### Route tree

```
/login               → Login     (only public page; honours ?next=<path>; password → 2FA steps, or passkey)
/                    → Home      (signed in: mode selector + FileUploader)
/d/:file_id          → Download  (signed in: file info + download button)
/receive/:session_id → Receive   (signed in: P2P receiver, boots webrtc.js)
/settings            → Settings  (signed in: password, TOTP/passkeys/recovery codes; admins: users, quotas, config, 2FA requirement and reset)
```

**Rule: links never work for whoever merely has them.** Every flow (file link,
10-min share link, P2P receive link) requires a signed-in user; recipients get
an account from an admin.

```
```

### Server HTTP endpoints (custom Axum routes)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/upload` | Signed in. Streaming multipart upload → `{ file_id, download_url: "/d/…" }`; 401/411/413. The UI uses it for files ≤ 32 MiB; open chunked sessions count against the quota |
| `POST` | `/api/upload/chunked` | Signed in. Chunked upload for big files (Cloudflare Free refuses requests > 100 MB). JSON `{filename, size, content_type?}` → `{upload_id, chunk_size}` (32 MiB); size/quota checked on the declared `size` (open sessions reserve theirs); 401/400/413, 429 over 3 open sessions per user |
| `PUT`  | `/api/upload/chunked/{upload_id}/{index}` | Owner only (else 404). One `application/octet-stream` chunk ≤ `chunk_size`, in order from 0 → `{received}`; 409 out of order; 413 over chunk/declared size (aborts); 400 cut-off body (resend the same index); resending the last stored chunk is acknowledged; 408 body idle 30 s / over 10 min (resend); 429 while another chunk PUT of the same user is in flight. At most 6 S3 chunks buffered at once server-wide |
| `POST` | `/api/upload/chunked/{upload_id}/complete` | Owner only. Exactly `size` bytes arrived (else 400); quota re-checked (413 aborts) → records the file → `{ file_id, download_url }` |
| `DELETE` | `/api/upload/chunked/{upload_id}` | Owner only. Aborts (temp file / S3 multipart removed) → 204. Sessions are in memory (lost on restart; local `*.part` swept at boot), aborted after 1 h idle |
| `GET`  | `/f/:file_id` | Signed in. Streams the file (`octet-stream`, attachment, nosniff); browsers without session → `/login?next=` |
| `GET`  | `/share/:token` | Signed in. Streams the file behind a 10-min token (no redirect to the ID) |
| `GET`  | `/api/ice-config?session=` | Signed in; ICE servers for a live P2P session (404 otherwise) |
| `GET`  | `/ws/signal/:session_id` | Signed in; live sessions only, JSON signaling messages ≤ 64 KiB |
| `GET`  | `/healthz` | 200 when the DB answers |
| `GET`  | `/.well-known/change-password` | Public; 302 → `/settings` |
| `GET`  | `/.well-known/passkey-endpoints` | Public; `{ "enroll", "manage" }` → `<base_url>/settings` |

### Dioxus server functions (`src/api.rs`)

Available on both WASM and server. On the client they become HTTP calls; on the server they run directly using the global pool.

| Function | Description |
|----------|-------------|
| `login_user(email, password)` → `LoginStep` | `Session` (cookie set), or `SecondFactor` / `Enroll` (only the `bifrost_mfa` cookie) |
| `logout_user` / `get_session_user` | Session via HttpOnly `bifrost_session` cookie |
| `verify_second_factor(code)` | Pending login; TOTP or recovery code → session |
| `enroll_totp_begin` / `enroll_totp_confirm(code)` | Settings (step-up if a factor exists) or forced enrolment at login |
| `passkey_origin` | Public; origin passkeys work on (`""` without a domain) |
| `passkey_login_start` / `passkey_login_finish(challenge_id, credential)` | Public; passwordless login (button or autofill) |
| `passkey_factor_start` / `passkey_factor_finish(credential)` | Pending login; passkey as the second factor |
| `passkey_register_start` / `passkey_register_finish(challenge_id, name, credential)` | Settings (step-up if a factor exists) or forced enrolment |
| `get_security_status` | Signed in; TOTP on, passkeys, recovery codes left, required |
| `step_up_password(password)` / `step_up_passkey_start` / `step_up_passkey_finish(credential)` | Signed in; confirms the user (password or passkey, never a TOTP code) for the next sensitive action; wrong passwords: 5 per 15 min per user |
| `disable_totp` / `remove_passkey(id)` / `regenerate_recovery_codes` | Signed in + step-up; the last factor can't be removed while required |
| `set_mfa_required(guests, on)` | Admin with 2FA + step-up |
| `reset_user_2fa(user_id)` | Admin with 2FA + step-up; not on oneself |
| `change_password(current, new)` | Signed in; revokes the user's other sessions |
| `list_users` / `create_user` / `delete_user` / `reset_user_password` / `set_user_quota` | Admin |
| `get_app_config` / `set_app_config` | Admin; only quota/ratio are editable (persist across restarts unless set by env); integration keys excluded |
| `get_integrations` / `save_r2` / `clear_r2` / `save_turn` / `clear_turn` | Admin; Cloudflare R2 + TURN saved in the encrypted DB, tested before saving, applied live; secrets write-only |
| `get_file_info(file_id)` | Signed in; returns `FileInfo` for the download page |
| `generate_share_link(file_id)` | Uploader or admin; 10-min share token |
| `create_p2p_session()` | Signed in; creates a signaling session |

### Authentication

Login sets an HttpOnly, `SameSite=Lax` cookie (`Secure` when `cookie_secure`).
Server functions read it via `FullstackContext::extract::<HeaderMap, _>()`
(`api::guard`); Axum handlers via `server::auth::user_from_headers`.
`localStorage` only holds UI hints (`bifrost-auth`, `bifrost-role`) — never the
token. `AuthGuard` is UX only; every protected endpoint checks the cookie.

**2FA login flow.** `login_user` checks the password. With no factor and none
required it starts a session. Otherwise it only sets `bifrost_mfa` (HttpOnly,
`SameSite=Strict`, 5 min, 5 wrong answers) for a challenge row: with a factor →
`verify_second_factor` or `passkey_factor_*`; without one where the role must
have it → `enroll_totp_*` or `passkey_register_*`, which starts the session. A
passkey login (`passkey_login_*`) is complete on its own, no password. A
challenge id is never accepted as a session.

**Step-up rule.** Changing factors (adding when one exists, removing, new
recovery codes), toggling the requirement, resetting another user's 2FA,
creating an admin and resetting a user's password need the account password or
a passkey confirmed in the last 5 minutes by this session, used up by one
action. A TOTP code or a recovery code is never a step-up (TOTP is only a login
factor). Admins without a factor can still create admins and reset passwords,
but not touch the 2FA switches or reset others' 2FA.

The requirement flags `require_2fa` (admins + users) and `require_2fa_guests`
live in `server_config`, off by default, and are not in `set_app_config`'s
editable keys.

### State management

- The SQLite pool is initialised once in `main` via `server::db::init_db()` and stored in a `OnceLock` (`server::db::global_pool()`). Server functions access it through this global.
- Axum handlers receive state via `State<AppState>` (contains pool + `Arc<StorageRouter>`).
- The `SignalingRegistry` (WebRTC relay map) is shared across handlers via Axum `State`.

### WebRTC P2P (`assets/webrtc.js`)

The Rust layer only handles signaling session lifecycle. The actual WebRTC connection and file chunking happens entirely in JavaScript:

- `startP2pSender(signalUrl)` — called from Dioxus `use_effect` on the Home page
- `startP2pReceiver(sessionId)` — called on the Receive page
- Binary 64 KB chunks over the DataChannel with `bufferedAmount` back-pressure; receiver confirms with `file-received`
- ICE servers from `/api/ice-config` (falls back to public STUN); TURN when configured

### Cross-compilation notes

- `#[cfg(target_arch = "wasm32")]` guards client-only code (eval calls, JS upload)
- `#[cfg(not(target_arch = "wasm32"))]` gates the entire `server/` module
- Server functions in `api.rs` are not cfg-gated — the `#[server]` macro splits them

## Styling

**Always use Tailwind CSS first.** Plain CSS in `main.css` is last resort — only for things Tailwind cannot express (e.g. complex `@keyframes`, pseudo-element `content`, third-party overrides).

For `data-theme` variants use the arbitrary variant syntax: `[[data-theme=light]_&]:block`.

## Dioxus 0.7 API Notes

- `cx`, `Scope`, `use_state` are **gone**.
- State: `use_signal(|| init)` — read with `signal()` or `.read()`, write with `.write()`.
- Derived values: `use_memo(move || ...)`.
- Async data: `use_resource(move || async move { ... })` returns `None` while loading.
- For SSR hydration: use `use_server_future` instead of `use_resource`.
- Props: owned types only (`String`, not `&str`), must impl `PartialEq + Clone`.
- `#[component]` on a function with typed args — do NOT also define a separate Props struct.
- Shared state: `use_context_provider(|| val)` (parent) + `use_context::<T>()` (child).
- `eval(script)` is only available on WASM; guard with `#[cfg(target_arch = "wasm32")]` in code that also compiles on the server.
- `use_effect` takes a sync closure; use `spawn(async { … })` inside for async work.

## Clippy Rules

`clippy.toml` forbids holding `GenerationalRef`, `GenerationalRefMut`, or `WriteLock` across `.await` points — this panics at runtime. Always drop signal borrows before awaiting.

## Database

**The whole database is encrypted with SQLCipher** (`libsqlite3-sys` feature
`bundled-sqlcipher-vendored-openssl`). `BIFROST_DB_KEY` (≥ 32 chars) is required to
boot; put it in `.env` for `dx serve`. Legacy plaintext DBs are encrypted in
place at boot. `bifrost backup <dest>` writes an encrypted online copy (the
`sqlite3` CLI can't read the file). Windows builds of the vendored OpenSSL need
a full Perl: `PERL=C:/Strawberry/perl/bin/perl.exe` (Git Bash's perl lacks modules).

SQLite via `sqlx` (no compile-time macros — uses `sqlx::query(...)` to avoid requiring `DATABASE_URL` at build time). Migrations are in `migrations/` and run automatically on startup.

For tests: `server::db::test_pool()` creates an in-memory DB with all migrations applied.

## Configuration

The primary configuration source is **`bifrost.toml`** in the project root (or the path in `BIFROST_CONFIG`). Environment variables always override TOML values. `.env` files are also loaded via `dotenvy`.

### bifrost.toml sections

```toml
[server]    host, port, base_url, log, max_upload_size, cookie_secure
[database]  url
[admin]     email, password (optional; random if absent)
[storage]   default_quota ("1GB" / "unlimited"), default_local_ratio (0–100)
[storage.local]  path          # present = local backend enabled
[storage.s3]     bucket, region, endpoint?, access_key_id, secret_access_key   # R2: region "auto"
[turn]           cloudflare_key_id, cloudflare_api_token | urls, username, credential
```

When both `[storage.local]` and `[storage.s3]` are present the `StorageRouter` distributes uploads according to `default_local_ratio` and per-user overrides in `user_storage_config`.

### Environment variable → TOML mapping

| Env var | TOML field |
|---------|-----------|
| `BIFROST_CONFIG` | — path to config file (default: `bifrost.toml`) |
| `HOST` | `server.host` |
| `PORT` | `server.port` |
| `BASE_URL` | `server.base_url` |
| `RUST_LOG` | `server.log` |
| `MAX_UPLOAD_SIZE` | `server.max_upload_size` |
| `COOKIE_SECURE` | `server.cookie_secure` |
| `CF_TURN_KEY_ID` / `CF_TURN_API_TOKEN` | `turn.cloudflare_key_id` / `turn.cloudflare_api_token` |
| `TURN_URLS` (comma-separated) / `TURN_USERNAME` / `TURN_CREDENTIAL` | `turn.urls` / `turn.username` / `turn.credential` |
| `DATABASE_URL` | `database.url` |
| `BIFROST_DB_KEY` | `database.key` (required; SQLCipher key) |
| `ADMIN_EMAIL` | `admin.email` |
| `ADMIN_PASSWORD` | `admin.password` |
| `STORAGE_DEFAULT_QUOTA` | `storage.default_quota` |
| `STORAGE_DEFAULT_LOCAL_RATIO` | `storage.default_local_ratio` |
| `STORAGE_DIR` | `storage.local.path` |
| `S3_BUCKET` | `storage.s3.bucket` |
| `S3_REGION` | `storage.s3.region` |
| `S3_ENDPOINT` | `storage.s3.endpoint` |
| `AWS_ACCESS_KEY_ID` | `storage.s3.access_key_id` |
| `AWS_SECRET_ACCESS_KEY` | `storage.s3.secret_access_key` |

When using `dx serve`, HOST/PORT are managed by the Dioxus CLI and take precedence automatically.
