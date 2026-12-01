#!/bin/bash
# Encrypted backup of the certbot-api SQLite DB (which holds every
# private key). On-host only: protects against accidental deletion,
# corruption, or a bad container rebuild -- NOT against disk loss.
# An off-host copy is a separate decision.
#
#   DATA_DIR=/mnt/hdd/certbot-api/data   # where certbot.db lives
#   BACKUP_DIR=/mnt/hdd/certbot-api/backup
#   PASSPHRASE_FILE=/home/phishy/certbot-api/.backup-passphrase  # 0600
#
# First run generates the passphrase file (openssl rand, 0600).
# Keep that file safe: without it the backups are unreadable.
# Restore: decrypt, then sqlite3 integrity_check (see README).
# Retention: last 7 backups. Runs daily via cron (see README).
set -euo pipefail

DATA_DIR="${DATA_DIR:-/mnt/hdd/certbot-api/data}"
BACKUP_DIR="${BACKUP_DIR:-/mnt/hdd/certbot-api/backup}"
PASSPHRASE_FILE="${PASSPHRASE_FILE:-/home/phishy/certbot-api/.backup-passphrase}"
DB_FILE="$DATA_DIR/certbot.db"
KEEP="${KEEP:-7}"

mkdir -p "$BACKUP_DIR"
if [ ! -f "$PASSPHRASE_FILE" ]; then
    openssl rand -base64 48 > "$PASSPHRASE_FILE"
    chmod 0600 "$PASSPHRASE_FILE"
    echo "generated passphrase file $PASSPHRASE_FILE (0600) -- back it up somewhere safe"
fi
chmod 0600 "$PASSPHRASE_FILE"

TS=$(date +%Y%m%d-%H%M%S)
TMP_DB=$(mktemp "$BACKUP_DIR/.backup-$TS.db.XXXXXX")
OUT="$BACKUP_DIR/certbot-$TS.db.enc"

# Online backup through the sqlite3 API: WAL-consistent, no
# downtime, works while the service is running. Read-only open.
python3 - "$DB_FILE" "$TMP_DB" <<'PY'
import sqlite3, sys
src, dst = sys.argv[1], sys.argv[2]
s = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
d = sqlite3.connect(dst)
s.backup(d)
d.close(); s.close()
PY

openssl enc -aes-256-cbc -salt -pbkdf2 -in "$TMP_DB" -out "$OUT" -pass "file:$PASSPHRASE_FILE"
chmod 0600 "$OUT"
rm -f "$TMP_DB"

# Verify the backup we just made: decrypt to temp, integrity_check.
VERIFY_DB=$(mktemp "$BACKUP_DIR/.verify-$TS.db.XXXXXX")
openssl enc -d -aes-256-cbc -pbkdf2 -in "$OUT" -out "$VERIFY_DB" -pass "file:$PASSPHRASE_FILE"
CHECK=$(python3 - "$VERIFY_DB" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
print(c.execute("PRAGMA integrity_check").fetchone()[0])
print("certs:", c.execute("SELECT COUNT(*) FROM certs").fetchone()[0])
print("keys:", c.execute("SELECT COUNT(*) FROM api_keys").fetchone()[0])
PY
)
rm -f "$VERIFY_DB"
echo "$CHECK" | grep -qx "ok" || { echo "BACKUP VERIFY FAILED for $OUT"; echo "$CHECK"; exit 1; }

# Retention: keep the newest $KEEP.
ls -1t "$BACKUP_DIR"/certbot-*.db.enc 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f

echo "backup ok: $OUT"
echo "$CHECK"
