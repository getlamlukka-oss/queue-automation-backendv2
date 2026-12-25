#!/usr/bin/env bash
# Runs scripts/backup_db.sh forever, every BACKUP_INTERVAL_SECONDS.
#
# Usage: scripts/backup_scheduler.sh [DB_PATH] [BACKUP_DIR]
# Env:
#   BACKUP_INTERVAL_SECONDS  seconds between backups (default 21600 = 6 h, min 60)
#   BACKUP_FIRST_DELAY       seconds to wait before the first backup (default 60,
#                            so the app has created and migrated the database)
#   plus everything backup_db.sh reads (BACKUP_KEEP, BACKUP_COMPRESS, ...)
#
# A failed backup is logged and the loop goes on; the next run tries again.
# A run that finds another backup holding the lock (exit 75) is a skip, not a
# failure. SIGTERM/SIGINT stop the loop between runs, or abort the current run
# (backup_db.sh then deletes its temp file), so `docker compose stop` is quick.
set -uo pipefail
export LC_ALL=C

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
backup="$here/backup_db.sh"

INTERVAL="${BACKUP_INTERVAL_SECONDS:-21600}"
FIRST_DELAY="${BACKUP_FIRST_DELAY:-60}"

log() {
  printf '%s backup_scheduler: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

[[ "$INTERVAL" =~ ^[0-9]+$ ]] && [ "$INTERVAL" -ge 60 ] \
  || { log "error: BACKUP_INTERVAL_SECONDS must be an integer >= 60 (got '$INTERVAL')"; exit 2; }
[[ "$FIRST_DELAY" =~ ^[0-9]+$ ]] \
  || { log "error: BACKUP_FIRST_DELAY must be a non-negative integer (got '$FIRST_DELAY')"; exit 2; }
[ -r "$backup" ] || { log "error: $backup not found"; exit 1; }

child=""
stop() {
  log "stopping"
  if [ -n "$child" ]; then
    kill -TERM "$child" 2>/dev/null
    wait "$child" 2>/dev/null
  fi
  exit 0
}
trap stop TERM INT

# Interruptible sleep: `wait` returns as soon as a trapped signal arrives.
nap() {
  sleep "$1" &
  child=$!
  wait "$child"
  child=""
}

log "every ${INTERVAL}s, first run in ${FIRST_DELAY}s"
[ "$FIRST_DELAY" -gt 0 ] && nap "$FIRST_DELAY"

while :; do
  started=$(date +%s)
  bash "$backup" "$@" &
  child=$!
  wait "$child"
  rc=$?
  child=""
  case "$rc" in
    0) ;;
    75) log "skipped: another backup is running" ;;
    *) log "backup FAILED (exit $rc), retrying at the next interval" ;;
  esac
  elapsed=$(( $(date +%s) - started ))
  left=$(( INTERVAL - elapsed ))
  [ "$left" -lt 1 ] && left=1
  nap "$left"
done
