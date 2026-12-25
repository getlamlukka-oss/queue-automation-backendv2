# syntax=docker/dockerfile:1
# Game Companion Platform — Node 22 LTS (built-in node:sqlite needs >= 22.13).

# ---- Stage 1: dependencies --------------------------------------------------
# The app has zero npm dependencies today; this stage stays so that adding one
# later needs no Dockerfile change. The glob copies package-lock.json only if
# it exists.
FROM node:22-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.jso[n] ./
RUN set -eu; \
    mkdir -p node_modules; \
    if node -e "const p=require('./package.json');process.exit(Object.keys(p.dependencies||{}).length?0:1)"; then \
      if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi; \
      npm cache clean --force; \
    fi

# ---- Stage 2: runtime -------------------------------------------------------
FROM node:22-bookworm-slim AS runtime

# sqlite3 CLI is only for the backup/restore scripts (the app uses node:sqlite).
# flock (util-linux) and gzip are already in the base image; the check fails the
# build if that ever changes.
RUN apt-get update \
 && apt-get install -y --no-install-recommends sqlite3 \
 && rm -rf /var/lib/apt/lists/* \
 && command -v flock && command -v gzip

ENV NODE_ENV=production \
    PORT=3000 \
    DB_PATH=/app/data/app.db \
    BACKUP_DIR=/app/backups

WORKDIR /app

COPY --chown=node:node package.json ./
COPY --from=deps --chown=node:node /app/node_modules ./node_modules
COPY --chown=node:node server.js ./
COPY --chown=node:node src/ ./src/
COPY --chown=node:node public/ ./public/
COPY --chown=node:node json/ ./json/
COPY --chown=node:node scripts/ ./scripts/

# Writable dirs for the non-root user; everything else can be mounted read-only.
RUN mkdir -p /app/data /app/backups \
 && chown node:node /app/data /app/backups \
 && chmod 700 /app/data /app/backups \
 && chmod 755 /app/scripts/backup_db.sh /app/scripts/backup_scheduler.sh /app/scripts/restore_db.sh

USER node

VOLUME ["/app/data"]
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

STOPSIGNAL SIGTERM

# Exec form: node is PID 1 (or a child of tini with `init: true`) and gets SIGTERM.
CMD ["node", "--disable-warning=ExperimentalWarning", "server.js"]
