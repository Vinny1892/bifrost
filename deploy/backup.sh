#!/bin/sh
# Consistent backup of a running Hermes container: encrypted database + local uploads.
#
#   sh deploy/backup.sh <container> [dest_dir]   # dest_dir defaults to ./backups
#
# The database is encrypted (SQLCipher). `hermes backup` runs inside the
# container and writes an online, consistent copy encrypted with the same
# HERMES_DB_KEY — keep that key somewhere safe and separate from the backups:
# without it the backup cannot be read. Uploads are archived with tar (they
# are not encrypted by Hermes). Files stored in S3/R2 are not included — back
# those up at the bucket.
#
# Restore: stop the container, copy hermes-<ts>.db over /var/lib/hermes/hermes.db
# (delete hermes.db-wal / hermes.db-shm), untar uploads-<ts>.tar.gz into
# /var/lib/hermes, `chown -R 999:999`, start again with the same HERMES_DB_KEY.
set -eu

container="${1:?usage: $0 <container> [dest_dir]}"
dest="${2:-./backups}"
ts="$(date -u +%Y%m%dT%H%M%SZ)"
inside="/var/lib/hermes/.backup-$ts.db"

mkdir -p "$dest"
dest_abs="$(cd "$dest" && pwd)"

docker exec "$container" /app/hermes backup "$inside"
docker cp "$container:$inside" "$dest_abs/hermes-$ts.db"
docker exec "$container" rm -f "$inside"

docker run --rm --volumes-from "$container" -v "$dest_abs:/backup" alpine:3 sh -euc "
    if [ -d /var/lib/hermes/uploads ]; then
        tar -czf '/backup/uploads-$ts.tar.gz' -C /var/lib/hermes uploads
    fi
"

echo "backup written to $dest_abs (hermes-$ts.db, encrypted; uploads-$ts.tar.gz)"
