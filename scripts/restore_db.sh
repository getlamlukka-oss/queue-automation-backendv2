#!/usr/bin/env bash
# Restore the app's SQLite database from a backup made by backup_db.sh.
#
# Usage: scripts/restore_db.sh [--force] BACKUP_FILE [DB_PATH]
#   BACKUP_FILE  app-YYYYmmdd-HHMMSS.db or .db.gz
#   DB_PATH      database to replace (default: $DB_PATH or ./data/app.db)
#
# STOP THE APP FIRST. Replacing the file under a running app corrupts it.
# Guard: if DB_PATH-wal or DB_PATH-shm exists, something (the app, or an app
# that crashed) still has the database open, and the script refuses. After a
# crash, where the app is surely stopped, pass --force.
#
# Steps: decompress/copy the backup to a temp file next to DB_PATH, run
# PRAGMA integrity_check on it, keep the current database as
# DB_PATH.pre-restore-<UTC stamp>, delete stale -wal/-shm (a WAL left from the
# old database replayed onto the restored one would corrupt it), then rename
# the temp file into place.
set -euo pipefail
umask 077
export LC_ALL=C

usage() {
  printf 'Usage: %s [--force] BACKUP_FILE [DB_PATH]\n' "${0##*/}"
}

die() {
  printf 'restore_db: error: %s\n' "$*" >&2
  exit 1
}

log() {
  printf 'restore_db: %s\n' "$*"
}

force=0
case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  --force) force=1; shift ;;
esac
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  usage >&2
  exit 2
fi

SRC="$1"
DB="${2:-${DB_PATH:-./data/app.db}}"

command -v sqlite3 >/dev/null 2>&1 || die "sqlite3 not found in PATH"
[ -f "$SRC" ] && [ -r "$SRC" ] || die "backup not found or not readable: $SRC"
[ -n "$DB" ] || die "DB_PATH must not be empty"

dbdir="$(dirname -- "$DB")"
mkdir -p -- "$dbdir" || die "cannot create $dbdir"
[ -w "$dbdir" ] || die "database directory not writable: $dbdir"

if [ -e "$DB-wal" ] || [ -e "$DB-shm" ]; then
  if [ "$force" -ne 1 ]; then
    die "$DB-wal or $DB-shm exists: the app may still be running. Stop it first; after a crash re-run with --force"
  fi
  log "--force: ignoring $DB-wal / $DB-shm (they will be removed)"
fi

tmp=""
cleanup() {
  if [ -n "$tmp" ]; then
    rm -f -- "$tmp" "$tmp-journal" "$tmp-wal" "$tmp-shm"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

tmp="$(mktemp "$dbdir/.restore.XXXXXXXX")" || die "cannot create temp file in $dbdir"

case "$SRC" in
  *.gz)
    command -v gzip >/dev/null 2>&1 || die "gzip not found in PATH"
    gzip -dc -- "$SRC" >"$tmp" || die "cannot decompress $SRC"
    ;;
  *)
    cat -- "$SRC" >"$tmp" || die "cannot copy $SRC"
    ;;
esac

check="$(sqlite3 -batch -bail "$tmp" "PRAGMA integrity_check;" 2>&1)" \
  || die "backup is not a readable SQLite database: $check"
[ "$check" = "ok" ] || die "integrity_check failed on backup: $check"

if [ -e "$DB" ]; then
  keep="$DB.pre-restore-$(date -u +%Y%m%d-%H%M%S)"
  mv -- "$DB" "$keep" || die "cannot move current database aside"
  # Keep its WAL with it: after a crash the WAL may hold committed rows that
  # are not in the main file yet. Opening "$keep" later replays them.
  if [ -e "$DB-wal" ]; then
    mv -- "$DB-wal" "$keep-wal" || die "cannot move $DB-wal aside"
  fi
  log "previous database kept as $keep"
fi
rm -f -- "$DB-wal" "$DB-shm" "$DB-journal"

mv -f -- "$tmp" "$DB"
tmp=""
log "restored $DB from $SRC"
