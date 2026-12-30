# Hermes deployment guide

One `Dockerfile` with named targets builds every deployment. The build runs
`dx build --platform web --release` (dioxus-cli pinned to 0.7.5, matching
`Cargo.lock`), so the WASM bundle and its `asset!()` references always match
the server binary.

| Target | What it is | Used by |
|---|---|---|
| `runtime` (default) | Hermes alone on port 8080, non-root (UID/GID 999) | `deploy/cloudflare/` (behind Cloudflare Tunnel), any reverse proxy |
| `standalone` | Hermes + nginx + certbot (Let's Encrypt) on 80/443 | `deploy/standalone/` (single VPS) |

All state lives in the `/var/lib/hermes` volume: `hermes.db` (SQLite, created
on first boot, WAL mode) and `uploads/` (local backend). Migrations are
embedded in the binary and run at startup. `GET /healthz` returns `200 ok`
when the database answers; the image's `HEALTHCHECK` uses it.

---

## 1. Configure

Copy `deploy/.env.example` to `.env` next to the compose file you use and fill
it in. Never commit the real `.env`. The essentials:

| Variable | Why |
|---|---|
| `BASE_URL` | Public `https://` URL. |
| `COOKIE_SECURE=true` | The session cookie is `HttpOnly; SameSite=Lax`, and with this also `Secure`. Defaults to true when `BASE_URL` is https. |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | First admin, created only when the database has no users. If the password is unset, a random one is generated and printed **once** in the log (`docker logs`). A password you set is never logged. |
| `MAX_UPLOAD_SIZE` | Per-file cap (default `2GB`; binary units). Behind Cloudflare Free keep `100MB`, Cloudflare's own request limit. |

After the first login, go to **Settings** to change your password, create users
(only admins can), set per-user quotas, and adjust the default quota.

### Storage on Cloudflare R2

R2 is S3-compatible. In the Cloudflare dashboard: **R2 → Create bucket**, then
**Manage R2 API tokens → Create API token** with *Object Read & Write* on that
bucket. Then set:

```env
S3_BUCKET=hermes
S3_REGION=auto
S3_ENDPOINT=https://<account_id>.r2.cloudflarestorage.com
AWS_ACCESS_KEY_ID=<R2 access key id>
AWS_SECRET_ACCESS_KEY=<R2 secret access key>
```

- The region is forced to `auto` whenever the endpoint is R2.
- Uploads stream to R2 as multipart with equal 8 MiB parts, which is what R2 requires. Nothing is buffered whole in memory.
- To store **only** on R2, also set `STORAGE_DEFAULT_LOCAL_RATIO=0`. With both backends configured the ratio splits each user's quota between them, and the local `uploads/` directory is still created.
- Credentials are read only from config/env. They are never written to the database or shown in the UI (older versions stored them; they are deleted on boot).
- Optional: an R2 lifecycle rule deleting objects older than 8 days is a safety net in case the hourly cleanup is ever down.

### P2P relay: Cloudflare Realtime TURN

Direct WebRTC fails behind symmetric NAT / CGNAT (mobile networks, many
corporate networks). A TURN relay fixes that. In the dashboard: **Realtime →
TURN Server → Create**, then set:

```env
CF_TURN_KEY_ID=<TURN key id>
CF_TURN_API_TOKEN=<TURN key API token>
```

Peers call `GET /api/ice-config?session=<id>` and the server generates
4-hour credentials per request. It answers only to signed-in users and only for
live P2P sessions, so the credentials are never public. A self-hosted coturn works too:
`TURN_URLS=turn:turn.example.com:3478`, `TURN_USERNAME`, `TURN_CREDENTIAL`.
With neither, peers use public STUN only.

---

## 2. Run

### Behind Cloudflare Tunnel (recommended)

```sh
cd deploy/cloudflare
cp ../.env.example .env   # fill in, including CLOUDFLARE_TUNNEL_TOKEN
docker compose up -d --build
```

The tunnel container starts only after Hermes is healthy. Point the tunnel's
public hostname at `http://hermes:8080`.

### Standalone VPS (nginx + Let's Encrypt)

```sh
cd deploy/standalone
cp ../.env.example .env   # APP_DOMAIN, LETSENCRYPT_EMAIL, ...
docker compose up -d --build
```

nginx in front of Hermes adds:
- request-rate limits on `/api/` (server functions, including login) and on `/api/upload`;
- `client_max_body_size` derived from `MAX_UPLOAD_SIZE`;
- no request buffering for uploads;
- long timeouts for `/ws/` and downloads.

### Plain container

```sh
docker build -t hermes .
docker run -d -p 8080:8080 -v hermes-data:/var/lib/hermes --env-file .env hermes
```

Put a TLS-terminating proxy in front and set `COOKIE_SECURE=true`.

---

## 3. Security model

- **Uploads, P2P session creation, share-link creation and settings** require a session, and the server checks it on every call. Admin-only calls check the role.
- **A link alone never grants access.** Every link requires a signed-in user, in all three flows:
  - `/d/<id>` (download page) and `/f/<id>` (file), until the file expires (7 days);
  - `/share/<token>`, which downloads the file for 10 minutes without revealing the file ID;
  - `/receive/<session>` (P2P receiver), plus the signaling WebSocket and `/api/ice-config`.
- **Recipients need an account.** An admin creates it under Settings → Users. Opening a link while logged out sends the browser to `/login?next=<link>`, and after signing in it returns to the link. Scripts get `401`.
- **Downloads** are always `application/octet-stream` + `attachment` + `nosniff` + a sandbox CSP, so uploaded HTML/SVG never renders on the Hermes origin.
- **Login:**
  - After 5 failures for the same e-mail, that e-mail is locked for 15 minutes.
  - Argon2 runs at most 4 at a time.
  - An unknown e-mail takes as long to reject as a wrong password.
- **Signaling WebSocket:**
  - Only live sessions are accepted.
  - Only small JSON signaling messages are relayed: 64 KiB max, 500 per connection, 2-hour lifetime.
- No CORS: the API is same-origin only.

---

## 4. Maintenance

### Backups

```sh
sh deploy/backup.sh <container-name> ./backups
```

This takes an online SQLite `.backup` (safe while running) and a tarball of
`uploads/`, using a throwaway Alpine container. Objects in R2 are not
included: back up the bucket separately if needed. The header of
`deploy/backup.sh` explains how to restore.

### Cleanup

A background task runs at startup and then hourly. It deletes:
- expired files, from the storage backend first and from the database only if that worked;
- expired share links, P2P sessions and login sessions.

### Manual TLS renewal (standalone)

```sh
docker compose exec hermes /usr/local/bin/certbot-renew.sh
```
