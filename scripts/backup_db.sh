#!/usr/bin/env bash
# Atomic online backup of the app's SQLite database, with rotation.
#
# Usage: scripts/backup_db.sh [DB_PATH] [BACKUP_DIR]
#   DB_PATH      database to back up   (default: $DB_PATH or ./data/app.db)
#   BACKUP_DIR   where backups go       (default: $BACKUP_DIR or ./backups)
# Env:
#   BACKUP_KEEP        newest backups to keep (default 7; KEEP is accepted too)
#   BACKUP_COMPRESS    1 = gzip the backup (default), 0 = plain .db
#   BACKUP_TIMEOUT_MS  how long to wait on a locked database (default 30000)
#
# How it stays consistent while the app writes (WAL mode):
#   * The sqlite3 CLI's .backup (online backup API) runs inside a read
#     transaction on the source connection. That pins one WAL snapshot, so the
#     copy is a single point in time and the backup never restarts. Without the
#     pin, every write from the app restarts the backup and a busy database
#     never finishes.
#   * The copy goes to a temp file in BACKUP_DIR, is switched to a
#     self-contained rollback journal, checked with PRAGMA integrity_check,
#     optionally gzipped and tested, then renamed into place:
#     app-YYYYmmdd-HHMMSS.db[.gz] (UTC). A half-written backup never carries
#     the final name.
#   * flock on BACKUP_DIR/.backup.lock: a second run (scheduler overlap, a
#     manual run next to the scheduler, another container on the same volume)
#     exits with code 75 instead of racing on names and rotation.
#
# Exit codes: 0 ok, 1 error, 2 usage, 75 another backup holds the lock.
set -euo pipefail
umask 077
export LC_ALL=C

EX_LOCKED=75

usage() {
  printf 'Usage: %s [DB_PATH] [BACKUP_DIR]\n' "${0##*/}"
  printf '  env: DB_PATH (./data/app.db), BACKUP_DIR (./backups), BACKUP_KEEP (7),\n'
  printf '       BACKUP_COMPRESS (1), BACKUP_TIMEOUT_MS (30000)\n'
}

log() {
  printf 'backup_db: %s\n' "$*"
}

die() {
  printf 'backup_db: error: %s\n' "$*" >&2
  exit 1
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
esac
if [ "$#" -gt 2 ]; then
  usage >&2
  exit 2
fi

DB="${1:-${DB_PATH:-./data/app.db}}"
BACKUP_DIR="${2:-${BACKUP_DIR:-./backups}}"
KEEP="${BACKUP_KEEP:-${KEEP:-7}}"
COMPRESS="${BACKUP_COMPRESS:-1}"
TIMEOUT_MS="${BACKUP_TIMEOUT_MS:-30000}"

[[ "$KEEP" =~ ^[1-9][0-9]*$ ]] || die "BACKUP_KEEP must be a positive integer (got '$KEEP')"
[[ "$COMPRESS" =~ ^[01]$ ]] || die "BACKUP_COMPRESS must be 0 or 1 (got '$COMPRESS')"
[[ "$TIMEOUT_MS" =~ ^[0-9]+$ ]] || die "BACKUP_TIMEOUT_MS must be a non-negative integer (got '$TIMEOUT_MS')"

for bin in sqlite3 flock; do
  command -v "$bin" >/dev/null 2>&1 || die "$bin not found in PATH"
done
if [ "$COMPRESS" = 1 ]; then
  command -v gzip >/dev/null 2>&1 || die "gzip not found in PATH (or set BACKUP_COMPRESS=0)"
fi

# Paths are interpolated into a sqlite3 dot-command inside single quotes.
nl=$'\n'
for p in "$DB" "$BACKUP_DIR"; do
  case "$p" in
    *"'"*) die "path must not contain a single quote: $p" ;;
    *"$nl"*) die "path must not contain a newline" ;;
    "") die "path must not be empty" ;;
  esac
done

[ -f "$DB" ] || die "database not found: $DB"
[ -r "$DB" ] || die "database not readable: $DB"

mkdir -p -- "$BACKUP_DIR" || die "cannot create backup dir: $BACKUP_DIR"
[ -d "$BACKUP_DIR" ] && [ -w "$BACKUP_DIR" ] || die "backup dir not writable: $BACKUP_DIR"

# --- one backup at a time ----------------------------------------------------
exec 9>>"$BACKUP_DIR/.backup.lock" || die "cannot open lock file in $BACKUP_DIR"
if ! flock -n 9; then
  printf 'backup_db: another backup is running (lock %s), skipping\n' "$BACKUP_DIR/.backup.lock" >&2
  exit "$EX_LOCKED"
fi

tmpfile=""
tmpgz=""
cleanup() {
  if [ -n "$tmpfile" ]; then
    rm -f -- "$tmpfile" "$tmpfile-journal" "$tmpfile-wal" "$tmpfile-shm"
  fi
  if [ -n "$tmpgz" ]; then
    rm -f -- "$tmpgz"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Leftovers of a run that was SIGKILLed (its trap never ran). Safe: we hold the
# lock, so no other run owns them.
find "$BACKUP_DIR" -maxdepth 1 -type f -name '.app-backup.*' -delete 2>/dev/null || true

tmpfile="$(mktemp "$BACKUP_DIR/.app-backup.XXXXXXXX")" || die "cannot create temp file in $BACKUP_DIR"

# 1) Online copy of one pinned snapshot (see header). The SELECT starts the read
# transaction; its output is discarded.
sqlite3 -batch -bail "$DB" \
  ".timeout $TIMEOUT_MS" \
  "BEGIN;" \
  "SELECT count(*) FROM sqlite_schema;" \
  ".backup '$tmpfile'" \
  "COMMIT;" >/dev/null \
  || die "sqlite3 .backup failed for $DB"

# 2) Make the copy a single self-contained file (no -wal/-shm next to it).
sqlite3 -batch -bail "$tmpfile" "PRAGMA journal_mode=DELETE;" >/dev/null \
  || die "could not set journal_mode on backup copy"

# 3) Verify.
check="$(sqlite3 -batch -bail "$tmpfile" "PRAGMA integrity_check;")" \
  || die "integrity_check could not run on backup copy"
[ "$check" = "ok" ] || die "integrity_check failed on backup copy: $check"

ext="db"
payload="$tmpfile"
if [ "$COMPRESS" = 1 ]; then
  tmpgz="$tmpfile.gz"
  gzip -c -6 -- "$tmpfile" >"$tmpgz" || die "gzip failed"
  gzip -t -- "$tmpgz" || die "gzip test failed on $tmpgz"
  rm -f -- "$tmpfile"
  tmpfile=""
  payload="$tmpgz"
  ext="db.gz"
fi

chmod 600 -- "$payload"
sync -- "$payload" 2>/dev/null || true

# 4) Atomic rename into place (same directory => same filesystem).
final=""
for _ in 1 2 3 4 5; do
  stamp="$(date -u +%Y%m%d-%H%M%S)"
  if [ ! -e "$BACKUP_DIR/app-$stamp.db" ] && [ ! -e "$BACKUP_DIR/app-$stamp.db.gz" ]; then
    final="$BACKUP_DIR/app-$stamp.$ext"
    break
  fi
  sleep 1
done
[ -n "$final" ] || die "could not pick a unique backup name in $BACKUP_DIR"

mv -f -- "$payload" "$final"
tmpfile=""
tmpgz=""
log "wrote $final ($(wc -c <"$final" | tr -d ' ') bytes)"

# 5) Rotation: keep the newest $KEEP backups, .db and .db.gz counted together.
# The strict pattern means only files this script created are ever deleted; the
# UTC timestamp in the name sorts lexicographically (LC_ALL=C), oldest first.
ts='[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]'
shopt -s nullglob
# shellcheck disable=SC2206 # glob expansion is intended
found=( "$BACKUP_DIR"/app-$ts.db "$BACKUP_DIR"/app-$ts.db.gz )
shopt -u nullglob
backups=()
if [ "${#found[@]}" -gt 0 ]; then
  mapfile -t backups < <(printf '%s\n' "${found[@]}" | sort)
fi
count="${#backups[@]}"
if [ "$count" -gt "$KEEP" ]; then
  remove=$(( count - KEEP ))
  for old in "${backups[@]:0:remove}"; do
    rm -f -- "$old"
    log "rotated out $old"
  done
fi
log "$(( count > KEEP ? KEEP : count )) backup(s) kept in $BACKUP_DIR"
