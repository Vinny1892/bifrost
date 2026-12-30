#!/bin/sh
set -eu

# Variables substituted into the nginx templates (everything else, like
# $host or $remote_addr, is left for nginx).
NGINX_TEMPLATE_VARS='${APP_PORT} ${NGINX_SERVER_NAME} ${NGINX_CLIENT_MAX_BODY_SIZE} ${CERTBOT_CERT_NAME} ${NGINX_API_RATE} ${NGINX_API_BURST} ${NGINX_UPLOAD_RATE} ${NGINX_UPLOAD_BURST}'
export NGINX_TEMPLATE_VARS

# MAX_UPLOAD_SIZE ("2GB", "500MB", "1024", "unlimited") → nginx size in bytes,
# plus 1 MiB of headroom for the multipart envelope. Same units as the app
# (binary: 1 KB = 1024 bytes). "0"/"unlimited" → 0 (nginx: no limit).
to_nginx_body_size() {
    v=$(printf '%s' "$1" | tr -d ' ' | tr '[:lower:]' '[:upper:]')
    case "$v" in
        ""|0|UNLIMITED) echo 0; return ;;
    esac
    v=${v%B}
    case "$v" in
        *K) n=${v%K}; m=1024 ;;
        *M) n=${v%M}; m=1048576 ;;
        *G) n=${v%G}; m=1073741824 ;;
        *T) n=${v%T}; m=1099511627776 ;;
        *)  n=$v; m=1 ;;
    esac
    case "$n" in
        ''|*[!0-9]*) echo "docker-entrypoint: invalid MAX_UPLOAD_SIZE '$1'" >&2; exit 1 ;;
    esac
    echo $((n * m + 1048576))
}

render_nginx_config() {
    if [ -f "/etc/letsencrypt/live/${CERTBOT_CERT_NAME}/fullchain.pem" ] && [ -f "/etc/letsencrypt/live/${CERTBOT_CERT_NAME}/privkey.pem" ]; then
        envsubst "$NGINX_TEMPLATE_VARS" < /etc/nginx/templates/nginx.tls.conf.template > /etc/nginx/nginx.conf
    else
        envsubst "$NGINX_TEMPLATE_VARS" < /etc/nginx/templates/nginx.http.conf.template > /etc/nginx/nginx.conf
    fi
}

export APP_PORT="${APP_PORT:-8080}"
export PORT="${PORT:-$APP_PORT}"
# The app only listens on loopback; nginx is the public entry point.
export HOST="${HOST:-127.0.0.1}"
export MAX_UPLOAD_SIZE="${MAX_UPLOAD_SIZE:-2GB}"
export NGINX_CLIENT_MAX_BODY_SIZE="${NGINX_CLIENT_MAX_BODY_SIZE:-$(to_nginx_body_size "$MAX_UPLOAD_SIZE")}"
export NGINX_API_RATE="${NGINX_API_RATE:-10r/s}"
export NGINX_API_BURST="${NGINX_API_BURST:-40}"
export NGINX_UPLOAD_RATE="${NGINX_UPLOAD_RATE:-30r/m}"
export NGINX_UPLOAD_BURST="${NGINX_UPLOAD_BURST:-10}"
export APP_DOMAIN="${APP_DOMAIN:-}"
export NGINX_SERVER_NAME="${NGINX_SERVER_NAME:-${APP_DOMAIN:-_}}"
export CERTBOT_CERT_NAME="${CERTBOT_CERT_NAME:-${APP_DOMAIN:-default}}"

if [ -z "${BASE_URL:-}" ] && [ -n "${APP_DOMAIN}" ]; then
    export BASE_URL="https://${APP_DOMAIN}"
fi

mkdir -p /var/www/certbot /var/lib/bifrost/uploads /etc/letsencrypt
# Fix ownership only when needed (a recursive chown on every start is slow
# once there are many uploads).
if [ "$(stat -c %U /var/lib/bifrost)" != "bifrost" ]; then
    chown -R bifrost:bifrost /var/lib/bifrost
fi
chown bifrost:bifrost /var/lib/bifrost/uploads

render_nginx_config
nginx -t

/usr/local/bin/bootstrap-certbot.sh &

exec "$@"
