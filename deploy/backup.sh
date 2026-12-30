#!/bin/sh
# Consistent backup of a running Hermes container: SQLite DB + local uploads.
#
#   sh deploy/backup.sh <container> [dest_dir]   # dest_dir defaults to ./backups
#
# The Hermes image has no sqlite3, so a throwaway Alpine container mounts the
# same volume (--volumes-from) and uses SQLite's online `.backup`, which is safe
# while Hermes keeps writing (WAL). Uploads are archived with tar.
# Files stored in S3/R2 are not included — back those up at the bucket.
#
# Restore: stop the container, copy hermes-<ts>.db over /var/lib/hermes/hermes.db
# (delete hermes.db-wal / hermes.db-shm), untar uploads-<ts>.tar.gz into
# /var/lib/hermes, `chown -R 999:999`, start again.
set -eu

container="${1:?usage: $0 <container> [dest_dir]}"
dest="${2:-./backups}"
ts="$(date -u +%Y%m%dT%H%M%SZ)"

mkdir -p "$dest"
dest_abs="$(cd "$dest" && pwd)"

docker run --rm --volumes-from "$container" -v "$dest_abs:/backup" alpine:3 sh -euc "
    apk add --no-cache sqlite >/dev/null
    sqlite3 /var/lib/hermes/hermes.db \".backup '/backup/hermes-$ts.db'\"
    sqlite3 '/backup/hermes-$ts.db' 'PRAGMA integrity_check;' | grep -qx ok
    if [ -d /var/lib/hermes/uploads ]; then
        tar -czf '/backup/uploads-$ts.tar.gz' -C /var/lib/hermes uploads
    fi
"

echo "backup written to $dest_abs (hermes-$ts.db, uploads-$ts.tar.gz)"
