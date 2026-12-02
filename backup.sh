#!/bin/sh
# Encrypted backup of Minty Auth: the database, the token-signing keys and the
# secrets (including the per-site ID key). Keep this file next to compose.yaml
# and run it as root from cron, for example daily at 03:30:
#
#   30 3 * * * /opt/minty-auth/backup.sh
#
# Backups are encrypted to an age public key (BACKUP_AGE_RECIPIENT in .env).
# Keep the matching private key off this server, so a stolen server or backup
# drive does not expose the backups. See docs/deployment.md.
set -eu

cd "$(dirname "$0")"

# Read one setting from .env without executing the file.
setting() {
    sed -n "s/^$1=//p" .env 2>/dev/null | tail -n 1
}

BACKUP_DIR=$(setting BACKUP_DIR)
RECIPIENT=$(setting BACKUP_AGE_RECIPIENT)
KEEP_DAYS=$(setting BACKUP_KEEP_DAYS)
KEEP_DAYS=${KEEP_DAYS:-14}

[ -n "$BACKUP_DIR" ] || { echo "backup: set BACKUP_DIR in .env" >&2; exit 1; }
[ -n "$RECIPIENT" ] || { echo "backup: set BACKUP_AGE_RECIPIENT in .env" >&2; exit 1; }
command -v age >/dev/null || { echo "backup: install age first (apt install age)" >&2; exit 1; }

umask 077
mkdir -p "$BACKUP_DIR"
day=$(date +%Y-%m-%d)
db_out="$BACKUP_DIR/minty-auth-db-$day.dump.age"
keys_out="$BACKUP_DIR/minty-auth-keys-$day.tar.age"

# Database, in PostgreSQL's compressed custom format (restore with pg_restore).
docker compose exec -T db pg_dump -U minty -d minty --format=custom \
    | age -r "$RECIPIENT" > "$db_out.tmp"
mv "$db_out.tmp" "$db_out"

# Signing keys and secrets, read through the init service's volumes.
docker compose run --rm --no-deps -T --entrypoint tar init -C / -cf - keys secrets \
    | age -r "$RECIPIENT" > "$keys_out.tmp"
mv "$keys_out.tmp" "$keys_out"

# Drop old backups.
find "$BACKUP_DIR" -name 'minty-auth-*.age' -type f -mtime +"$KEEP_DAYS" -delete

echo "backup: wrote $db_out and $keys_out"
