# queue-automation-backendv2

Game Companion Platform backend. See the feat/companion-fullstack PR for the implementation.

## Backup and restore

`docker compose up -d` also starts the `backup` service. Every
`BACKUP_INTERVAL_SECONDS` (default 6 h) it runs `scripts/backup_db.sh`, which:

- copies the live database with the `sqlite3` online backup API inside one read
  transaction, so the copy is a single consistent snapshot even while the app
  writes (WAL mode) and the backup never restarts. Never `cp` the `.db` file of
  a running app: committed rows may still be in `app.db-wal`.
- checks the copy with `PRAGMA integrity_check`, gzips it, tests the gzip, and
  only then renames it to `app-YYYYmmdd-HHMMSS.db.gz` (UTC) in the
  `app_backups` volume;
- keeps the newest `BACKUP_KEEP` backups (default 7) and deletes older ones;
- takes a lock, so a manual run next to the scheduler skips (exit 75) instead
  of colliding.

Settings live in `.env` (see `.env.example`): `BACKUP_INTERVAL_SECONDS`,
`BACKUP_KEEP`, `BACKUP_COMPRESS`.

```sh
# Back up now
docker compose run --rm backup bash scripts/backup_db.sh

# List backups
docker compose run --rm --no-deps backup ls -l /app/backups

# Copy one out of the volume
docker compose cp backup:/app/backups/app-20261225-210000.db.gz . # while the service runs
```

Restore (the app **must** be stopped; `restore_db.sh` refuses while
`app.db-wal`/`app.db-shm` exist, i.e. while the database looks open):

```sh
docker compose stop app backup
docker compose run --rm --no-deps backup \
  bash scripts/restore_db.sh /app/backups/app-20261225-210000.db.gz /app/data/app.db
docker compose up -d
```

It checks the backup's integrity before touching anything, keeps the current
database as `app.db.pre-restore-<stamp>` (with its WAL), removes stale
`-wal`/`-shm` files, and swaps the restored file in atomically. Only if the app
crashed and left `-wal`/`-shm` behind, add `--force` after `restore_db.sh`.

Backups live in a Docker volume on the same host. Copy them off the host
(object storage, another machine) to survive losing the disk.
