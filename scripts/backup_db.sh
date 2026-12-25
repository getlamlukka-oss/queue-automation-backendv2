#!/usr/bin/env bash
# Atomic online backup of the app's SQLite database, with rotation.
#
# Usage: scripts/backup_db.sh [DB_PATH] [BACKUP_DIR]
#   DB_PATH     database to back up   (default: $DB_PATH or ./data/app.db)
#   BACKUP_DIR  where backups go       (default: $BACKUP_DIR or ./backups)
#   KEEP        env var, newest backups to keep (default: 7)
#
# Uses the sqlite3 CLI's .backup (SQLite online backup API), so it is safe to
# run while the app is writing (WAL mode). The copy is written to a temp file
# in BACKUP_DIR, switched to a self-contained rollback journal, checked with
# PRAGMA integrity_check, then renamed into place: app-YYYYmmdd-HHMMSS.db (UTC).
set -euo pipefail
umask 077
export LC_ALL=C

usage() {
  printf 'Usage: %s [DB_PATH] [BACKUP_DIR]\n' "${0##*/}"
  printf '  env: DB_PATH (./data/app.db), BACKUP_DIR (./backups), KEEP (7)\n'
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
KEEP="${KEEP:-7}"

[[ "$KEEP" =~ ^[1-9][0-9]*$ ]] || die "KEEP must be a positive integer (got '$KEEP')"

command -v sqlite3 >/dev/null 2>&1 \
  || die "sqlite3 CLI not found in PATH (install the 'sqlite3' package)"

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

tmpfile=""
cleanup() {
  if [ -n "$tmpfile" ]; then
    rm -f -- "$tmpfile" "$tmpfile-journal" "$tmpfile-wal" "$tmpfile-shm"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

tmpfile="$(mktemp "$BACKUP_DIR/.app-backup.XXXXXXXX")" || die "cannot create temp file in $BACKUP_DIR"

# 1) Online, consistent copy (waits up to 5 s on a busy writer lock).
sqlite3 -batch -bail "$DB" ".timeout 5000" ".backup '$tmpfile'" \
  || die "sqlite3 .backup failed for $DB"

# 2) Make the copy a single self-contained file (no -wal/-shm next to it).
sqlite3 -batch -bail "$tmpfile" "PRAGMA journal_mode=DELETE;" >/dev/null \
  || die "could not set journal_mode on backup copy"

# 3) Verify.
check="$(sqlite3 -batch -bail "$tmpfile" "PRAGMA integrity_check;")" \
  || die "integrity_check could not run on backup copy"
[ "$check" = "ok" ] || die "integrity_check failed on backup copy: $check"

chmod 600 -- "$tmpfile"

# 4) Atomic rename into place (same directory => same filesystem).
final=""
for _ in 1 2 3 4 5; do
  candidate="$BACKUP_DIR/app-$(date -u +%Y%m%d-%H%M%S).db"
  if [ ! -e "$candidate" ]; then
    final="$candidate"
    break
  fi
  sleep 1
done
[ -n "$final" ] || die "could not pick a unique backup name in $BACKUP_DIR"

mv -f -- "$tmpfile" "$final"
tmpfile=""
printf 'backup_db: wrote %s\n' "$final"

# 5) Rotation: keep the newest $KEEP backups. The strict pattern means only
# files this script created are ever deleted; the UTC timestamp in the name
# sorts lexicographically (LC_ALL=C), so the glob order is oldest -> newest.
shopt -s nullglob
backups=( "$BACKUP_DIR"/app-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9].db )
shopt -u nullglob
count="${#backups[@]}"
if [ "$count" -gt "$KEEP" ]; then
  remove=$(( count - KEEP ))
  for old in "${backups[@]:0:remove}"; do
    rm -f -- "$old"
    printf 'backup_db: rotated out %s\n' "$old"
  done
fi
printf 'backup_db: %d backup(s) kept in %s\n' "$(( count > KEEP ? KEEP : count ))" "$BACKUP_DIR"
