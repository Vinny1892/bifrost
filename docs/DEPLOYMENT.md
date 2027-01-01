# Bifrost deployment guide

One `Dockerfile` with named targets builds every deployment. The build runs
`dx build --platform web --release` (dioxus-cli pinned to 0.7.10, matching
`Cargo.lock`), so the WASM bundle and its `asset!()` references always match
the server binary.

| Target | What it is | Used by |
|---|---|---|
| `runtime` (default) | Bifrost alone on port 8080, non-root (UID/GID 999) | `deploy/cloudflare/` (behind Cloudflare Tunnel), any reverse proxy |
| `standalone` | Bifrost + nginx + certbot (Let's Encrypt) on 80/443 | `deploy/standalone/` (single VPS) |

All state lives in the `/var/lib/bifrost` volume: `bifrost.db` (SQLite, created
on first boot, WAL mode) and `uploads/` (local backend). Migrations are
embedded in the binary and run at startup. `GET /healthz` returns `200 ok`
when the database answers; the image's `HEALTHCHECK` uses it.

---

## 1. Configure

Copy `deploy/.env.example` to `.env` next to the compose file you use and fill
it in. Never commit the real `.env`. The essentials:

| Variable | Why |
|---|---|
| `BIFROST_DB_KEY` | **Required.** The whole SQLite database is encrypted with it (SQLCipher, AES-256): users, sessions, file metadata and the Cloudflare tokens you save in Settings. Generate once with `openssl rand -hex 32` (at least 32 characters). Keep a copy outside the server: without it the database and its backups cannot be read. Changing it is not supported. |
| `BASE_URL` | Public `https://` URL. |
| `COOKIE_SECURE=true` | The session cookie is `HttpOnly; SameSite=Lax`, and with this also `Secure`. Defaults to true when `BASE_URL` is https. |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | First admin, created only when the database has no users. If the password is unset, a random one is generated and printed **once** in the log (`docker logs`). A password you set is never logged. |
| `MAX_UPLOAD_SIZE` | Per-file cap (default `100MB`, binary units). The UI sends files over 32 MiB in 32 MiB chunks (`/api/upload/chunked`), so no single request passes Cloudflare Free's 100 MB limit: raise this to allow bigger files behind Cloudflare too. A single `POST /api/upload` is still capped by any proxy body limit. |

An existing unencrypted database (from an older version) is encrypted in place
on the first boot with `BIFROST_DB_KEY`.

After the first login, go to **Settings** to change your password, create
users (only admins can), set per-user quotas and the default quota, and
connect Cloudflare (next sections).

### Storage on Cloudflare R2: Settings → Integrations

1. In the Cloudflare dashboard, go to **R2 → Create bucket**.
2. Go to **R2 → Manage API tokens → Create API token**, with *Object Read & Write* on that bucket.
3. In Bifrost, open **Settings → Integrations → Cloudflare R2 storage**. Fill in the account ID (or the full `https://…r2.cloudflarestorage.com` endpoint), the bucket, the access key ID and the secret, then click **Test & save**.

- Bifrost writes, reads back and deletes a tiny object before saving, so wrong credentials are refused and never break uploads.
- Once saved, the R2 backend is active immediately, with no restart.
- The credentials are stored in the encrypted database. The secret is write-only: it is never shown again. Leave the field empty to keep it when changing other fields.
- **Send all to R2** makes every new upload go to R2. Otherwise the local/R2 ratio splits each user's quota, and that choice survives restarts.
- Uploads stream to R2 as multipart with equal 8 MiB parts, which is what R2 requires. Nothing is buffered whole in memory.
- **Remove** is refused while files are still stored on R2; they expire within 7 days.
- Optional: an R2 lifecycle rule deleting objects older than 8 days is a safety net in case the hourly cleanup is ever down.

You can also set it through the environment instead (`S3_BUCKET`, `S3_REGION=auto`,
`S3_ENDPOINT`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`). Environment values
win and show as read-only in Settings, and are never written to the database.

### P2P relay: Cloudflare Realtime TURN in Settings → Integrations

Direct WebRTC fails behind symmetric NAT or CGNAT (mobile networks, many
corporate networks). A TURN relay fixes that.

1. In the dashboard, go to **Realtime → TURN Server → Create**.
2. In Bifrost, open **Settings → Integrations → Cloudflare TURN**. Fill in the key ID and API token, then click **Test & save**.

Bifrost asks Cloudflare for credentials before saving, and the relay is active
immediately.

Peers call `GET /api/ice-config?session=<id>`, and the server generates
4-hour credentials per request. It answers only to signed-in users and only for
live P2P sessions, so the credentials are never public.

Alternatives through the environment (read-only in Settings):
- `CF_TURN_KEY_ID` / `CF_TURN_API_TOKEN`;
- a self-hosted coturn: `TURN_URLS=turn:turn.example.com:3478`, `TURN_USERNAME`, `TURN_CREDENTIAL`.

With none of them, peers use public STUN only.

---

## 2. Run

### Behind Cloudflare Tunnel (recommended)

```sh
cd deploy/cloudflare
cp ../.env.example .env   # fill in, including CLOUDFLARE_TUNNEL_TOKEN
docker compose up -d --build
```

The tunnel container starts only after Bifrost is healthy. Point the tunnel's
public hostname at `http://bifrost:8080`.

### Standalone VPS (nginx + Let's Encrypt)

```sh
cd deploy/standalone
cp ../.env.example .env   # APP_DOMAIN, LETSENCRYPT_EMAIL, ...
docker compose up -d --build
```

nginx in front of Bifrost adds:
- request-rate limits on `/api/` (server functions, including login, and chunked uploads) and on `/api/upload`;
- `client_max_body_size` derived from `MAX_UPLOAD_SIZE` (33m per chunk on `/api/upload/chunked`);
- no request buffering for uploads;
- long timeouts for `/ws/` and downloads.

### Plain container

```sh
docker build -t bifrost .
docker run -d -p 8080:8080 -v bifrost-data:/var/lib/bifrost --env-file .env bifrost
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
- **Downloads** are always `application/octet-stream` + `attachment` + `nosniff` + a sandbox CSP, so uploaded HTML/SVG never renders on the Bifrost origin.
- **Login:**
  - After 5 failures for the same e-mail, that e-mail is locked for 15 minutes.
  - Argon2 runs at most 4 at a time.
  - An unknown e-mail takes as long to reject as a wrong password.
- **Signaling WebSocket:**
  - Only live sessions are accepted.
  - Only small JSON signaling messages are relayed: 64 KiB max, 500 per connection, 2-hour lifetime.
- No CORS: the API is same-origin only.

---

## 4. Two-factor authentication (2FA)

Every user can turn on, under **Settings → Segurança**, an authenticator app
(TOTP; 1Password works) and/or passkeys, and gets 10 single-use recovery codes.

### Requiring it

An admin who already has a second factor on their own account can switch the
requirement on under **Settings**, separately for:
- admins and users (`require_2fa`);
- guests (`require_2fa_guests`).

Both are off by default. Switching one on signs out the affected accounts that
have no factor; they enrol at their next sign-in, before getting a session.

An admin can also use **Zerar 2FA** on another user's row, which removes that
user's factors and recovery codes and signs them out.

### Locked out

If you lose every factor and your recovery codes, run this where the server's
database is, with the same `BIFROST_DB_KEY` / `DATABASE_URL`:

```sh
docker compose exec -u bifrost bifrost /app/bifrost reset-2fa <email>   # outside Docker: bifrost reset-2fa <email>
```

It removes that account's factors, recovery codes and sessions. The password
is not changed.

### Passkeys and `BASE_URL`

Passkeys are bound to the host of `BASE_URL`. They work only when the browser
opens Bifrost on that address over HTTPS (`http://localhost` is the browser's
one exception), and not on an IP address. TOTP works everywhere. Changing the
domain makes the existing passkeys unusable: users sign in with password plus
TOTP or a recovery code and register new ones.

Password managers find the settings page through
`/.well-known/change-password` and `/.well-known/passkey-endpoints`.

### Rate limits and the proxy

Per-IP limits on sign-in and passkey sign-in read `CF-Connecting-IP`, then the
first `X-Forwarded-For` entry. Behind Cloudflare, `CF-Connecting-IP` is set by
Cloudflare. Any other proxy must **overwrite** both headers with the real client
address: one that passes on what the client sent lets the limit be dodged. The
`standalone` nginx templates currently pass them on, so there only nginx's own
request-rate limit and the lockout hold. Without either header only the
per-e-mail password lockout applies (5 failures, 15 minutes).

---

## 5. Maintenance

### Backups

```sh
sh deploy/backup.sh <container-name> ./backups
```

This runs `bifrost backup` inside the container: an online, consistent copy of
the database, still encrypted with the same `BIFROST_DB_KEY`. It also makes a
tarball of `uploads/` (local files are not encrypted by Bifrost). Objects in R2 are not
included: back up the bucket separately if needed. The header of
`deploy/backup.sh` explains how to restore.

### Smoke test after a deploy

`scripts/smoke.py` (Python 3, stdlib only) checks a live deploy end to end:
`/healthz`, `/.well-known/passkey-endpoints`, a password login, a chunked
upload of generated bytes (34 MiB by default, two chunks) and the download of
that file with a matching SHA-256. It exits 1 on the first failure and never
prints the password.

It needs a dedicated account that signs in with the password alone (no second
factor, not covered by the 2FA requirement). Every run leaves one file that
counts against the account's quota until the 7-day TTL purges it, so size the
quota for a week of deploys (`SMOKE_UPLOAD_MB` makes the file smaller).

With Argo CD, run it as a `PostSync` hook. The script goes in a ConfigMap and
the account in a Secret:

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  generateName: bifrost-smoke-
  annotations:
    argocd.argoproj.io/hook: PostSync
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
spec:
  backoffLimit: 1
  activeDeadlineSeconds: 900
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: smoke
          image: python:3.13-alpine
          command: ["python3", "/smoke/smoke.py"]
          env:
            - { name: SMOKE_BASE_URL, value: "https://bifrost.example" }
          envFrom:
            - secretRef: { name: bifrost-smoke }   # SMOKE_EMAIL, SMOKE_PASSWORD
          volumeMounts:
            - { name: smoke, mountPath: /smoke }
      volumes:
        - name: smoke
          configMap: { name: bifrost-smoke-script }
```

A failed hook marks the sync as failed; Argo CD Notifications can alert on
`on-sync-failed`. It does not roll back by itself.

### Automatic deploys from `:edge`

Every push to `master` that passes CI publishes a new multi-arch
`ghcr.io/vinny1892/bifrost:edge` (amd64 + arm64). If the cluster tracks that
tag by digest (for example with Argo CD Image Updater), the new digest rolls
out without a manual bump, and the `PostSync` smoke test above checks it.
Release tags (`v*`) are published as-is and never move `:edge`.

### Upgrading from Hermes (pre-rename)

The project was renamed Hermes → Bifrost and the old names are gone:
rename `HERMES_DB_KEY` → `BIFROST_DB_KEY` (same value) and `HERMES_CONFIG` →
`BIFROST_CONFIG`, mount the data volume at `/var/lib/bifrost` and, to keep the
old file, set `DATABASE_URL=sqlite:/var/lib/bifrost/hermes.db`. The session
cookie is now `bifrost_session`: everyone signs in once more.

### Cleanup

A background task runs at startup and then hourly. It deletes:
- expired files, from the storage backend first and from the database only if that worked;
- expired share links, P2P sessions and login sessions.

### Manual TLS renewal (standalone)

```sh
docker compose exec bifrost /usr/local/bin/certbot-renew.sh
```
