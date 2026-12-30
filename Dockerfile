# syntax=docker/dockerfile:1.7
#
# Bifrost — single Dockerfile, one build, three ways to run it.
#
#   docker build -t bifrost .                          # default target: runtime (app only)
#   docker build -t bifrost-standalone --target standalone .   # app + nginx + certbot
#
# The Cloudflare Tunnel stack (deploy/cloudflare) uses the default `runtime` target.
#
# The build MUST go through `dx build`: a separate `cargo build` of the server
# skips the dx asset pipeline and breaks every `asset!()` reference.

# Must equal `channel` in rust-toolchain.toml (CI enforces it).
ARG RUST_VERSION=1.101.0
ARG DEBIAN_SUITE=bookworm

# ── dx CLI (own layer: rebuilt only when the version changes) ────────────────
FROM rust:${RUST_VERSION}-${DEBIAN_SUITE} AS toolchain

# Must match the `dioxus` version resolved in Cargo.lock.
ARG DIOXUS_CLI_VERSION=0.7.10

RUN apt-get update \
    && apt-get install -y --no-install-recommends clang libsqlite3-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN rustup target add wasm32-unknown-unknown

RUN --mount=type=cache,id=bifrost-cargo-registry,target=/usr/local/cargo/registry \
    cargo install dioxus-cli --version "${DIOXUS_CLI_VERSION}" --locked \
    && dx --version

# ── build ────────────────────────────────────────────────────────────────────
FROM toolchain AS builder

WORKDIR /src

# Dependency download is cached until Cargo.toml / Cargo.lock change.
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,id=bifrost-cargo-registry,target=/usr/local/cargo/registry \
    mkdir -p src tests && echo 'fn main() {}' > src/main.rs && touch src/lib.rs tests/storage.rs tests/sessions.rs \
    && cargo fetch --locked \
    && rm -rf src tests

COPY Dioxus.toml tailwind.css ./
COPY assets ./assets
COPY migrations ./migrations
COPY src ./src
COPY tests ./tests

# One `dx build` produces the server binary and the WASM/public bundle together.
# The target dir is a cache mount (incremental rebuilds), so the bundle is copied
# out to /out inside the same RUN.
#
# The bundle lands in target/dx/<crate>/release/web/. dx 0.7.x names the server
# binary `server`; older versions used the crate name (`bifrost`). We accept both
# and normalise it to /out/app/bifrost. dioxus-server looks for `public/` next to
# the executable, so the whole bundle directory is copied as-is.
RUN --mount=type=cache,id=bifrost-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=bifrost-target,target=/src/target \
    --mount=type=cache,id=bifrost-dx-tools,target=/root/.local/share/dioxus \
    set -eu; \
    rm -rf target/dx/bifrost/release/web; \
    dx build --platform web --release; \
    bundle_dir=target/dx/bifrost/release/web; \
    test -d "$bundle_dir/public" || { echo "dx bundle not found at $bundle_dir"; find target/dx -maxdepth 4 -type d; exit 1; }; \
    mkdir -p /out/app; \
    cp -a "$bundle_dir"/. /out/app/; \
    if [ -f /out/app/server ]; then mv /out/app/server /out/app/bifrost; fi; \
    test -x /out/app/bifrost || { echo "server binary not found in $bundle_dir"; ls -la "$bundle_dir"; exit 1; }; \
    ls -la /out/app

# ── common runtime base ──────────────────────────────────────────────────────
FROM debian:${DEBIAN_SUITE}-slim AS runtime-base

ENV HOST=0.0.0.0 \
    PORT=8080 \
    DATABASE_URL=sqlite:/var/lib/bifrost/bifrost.db \
    STORAGE_DIR=/var/lib/bifrost/uploads \
    RUST_LOG=bifrost=info

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/*

# UID/GID fixed at 999 (what `useradd --system` produced in previous images),
# so existing volumes keep working. Named volumes inherit this ownership on
# first mount; for bind mounts run `chown -R 999:999 <dir>` on the host.
RUN groupadd --system --gid 999 bifrost \
    && useradd --system --uid 999 --gid bifrost --home-dir /app --shell /usr/sbin/nologin bifrost \
    && mkdir -p /app /var/lib/bifrost/uploads \
    && chown -R bifrost:bifrost /var/lib/bifrost

COPY --from=builder /out/app /app

WORKDIR /app

VOLUME ["/var/lib/bifrost"]

# GET /healthz → 200 "ok" (served by the Rust app itself).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null || exit 1

# ── standalone: app + nginx + certbot under supervisord ──────────────────────
# Runs as root (nginx binds 80/443, certbot writes /etc/letsencrypt);
# the Bifrost process itself is dropped to the `bifrost` user by supervisord.
FROM runtime-base AS standalone

# The app listens on loopback only; nginx is the public entry point.
ENV APP_PORT=8080 \
    HOST=127.0.0.1

RUN apt-get update \
    && apt-get install -y --no-install-recommends certbot gettext-base nginx supervisor \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/nginx/templates /etc/supervisor/conf.d /var/www/certbot /var/log/supervisor

COPY deploy/standalone/nginx.http.conf.template deploy/standalone/nginx.tls.conf.template /etc/nginx/templates/
COPY deploy/standalone/supervisord.conf /etc/supervisor/conf.d/bifrost.conf
COPY --chmod=0755 deploy/standalone/docker-entrypoint.sh deploy/standalone/bootstrap-certbot.sh deploy/standalone/certbot-renew.sh /usr/local/bin/

VOLUME ["/var/lib/bifrost", "/etc/letsencrypt", "/var/www/certbot"]

EXPOSE 80 443

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["/usr/bin/supervisord", "-c", "/etc/supervisor/conf.d/bifrost.conf"]

# ── runtime (default target): app only, non-root ─────────────────────────────
FROM runtime-base AS runtime

USER bifrost

EXPOSE 8080

CMD ["/app/bifrost"]
