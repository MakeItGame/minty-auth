#!/bin/sh
# Encrypted backup of Minty Auth: the database, the token-signing keys and the
# per-site-ID (HMAC) key. Run as root from cron, for example daily at 03:30:
#
#   30 3 * * * /opt/minty-auth/deploy/backup.sh
#
# Backups are encrypted to an age public key (BACKUP_AGE_RECIPIENT in .env).
# The matching private key is never stored on this machine, so a stolen Pi or
# backup drive does not expose the backups. See docs/deployment.md.
set -eu

cd "$(dirname "$0")"

# Read one setting from .env without executing the file.
setting() {
    sed -n "s/^$1=//p" .env | tail -n 1
}

DATA_DIR=$(setting MINTY_DATA_DIR)
BACKUP_DIR=$(setting BACKUP_DIR)
RECIPIENT=$(setting BACKUP_AGE_RECIPIENT)
KEEP_DAYS=$(setting BACKUP_KEEP_DAYS)
KEEP_DAYS=${KEEP_DAYS:-14}

for name in DATA_DIR BACKUP_DIR RECIPIENT; do
    eval "value=\${$name}"
    if [ -z "$value" ]; then
        echo "backup: $name is not set in .env" >&2
        exit 1
    fi
done
command -v age >/dev/null || { echo "backup: age is not installed (apt install age)" >&2; exit 1; }
[ -d "$BACKUP_DIR" ] || { echo "backup: $BACKUP_DIR does not exist or is not mounted" >&2; exit 1; }

umask 077
day=$(date +%Y-%m-%d)
db_out="$BACKUP_DIR/minty-auth-db-$day.dump.age"
keys_out="$BACKUP_DIR/minty-auth-keys-$day.tar.age"

# Database, in PostgreSQL's compressed custom format (restore with pg_restore).
docker compose exec -T db pg_dump -U minty -d minty --format=custom \
    | age -r "$RECIPIENT" > "$db_out.tmp"
mv "$db_out.tmp" "$db_out"

# Signing keys and the HMAC key.
tar -C "$DATA_DIR" -cf - keys secrets \
    | age -r "$RECIPIENT" > "$keys_out.tmp"
mv "$keys_out.tmp" "$keys_out"

# Drop old backups.
find "$BACKUP_DIR" -name 'minty-auth-*.age' -type f -mtime +"$KEEP_DAYS" -delete

echo "backup: wrote $db_out and $keys_out"
