'use strict';

/**
 * fired_ledger — durable "already sent" record for scheduler notifications.
 *
 * Why: the scheduler's transition state lives in RAM, so every restart (or a
 * second replica) saw active windows as new and re-sent their webhooks.
 *
 *   const { createFiredLedger, dedupeKey } = require('./src/queue/fired_ledger');
 *   const l = createFiredLedger({ dbPath });
 *   l.claim(key, { expiresAtMs }) -> true only for the first caller, ever (atomic INSERT OR IGNORE)
 *   l.release(key)                -> forget a claim (used when delivery definitely failed)
 *   l.prune(nowMs)                -> delete claims whose occurrence ended > PRUNE_GRACE_MS ago; returns count
 *   l.close()
 *
 * Delivery semantics: claim BEFORE send = at-most-once. A crash between claim
 * and the webhook POST loses that one notification instead of duplicating it.
 * A delivery that fails (notifier returns delivered:false) is released so the
 * next restart can retry it.
 *
 * Storage: own table in the app's SQLite file, opened on its own connection so
 * it does not touch sqlite_store.js migrations / PRAGMA user_version.
 * Close this BEFORE store.close(): a second open connection makes the store's
 * shutdown wal_checkpoint(TRUNCATE) return SQLITE_BUSY (server.js does this).
 * The table is not owner data: it holds only window ids and timestamps.
 */

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const PRUNE_GRACE_MS = 60 * 60 * 1000;
const MAX_KEY_LENGTH = 256;

function dedupeKey(windowId, status, occurrenceStartMs) {
  return `${windowId}|${status}|${Math.trunc(Number(occurrenceStartMs))}`;
}

function createFiredLedger({ dbPath } = {}) {
  if (typeof dbPath !== 'string' || dbPath.length === 0) throw new Error('fired_ledger: dbPath is required');
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA busy_timeout = 5000');
  db.exec('PRAGMA journal_mode = WAL');
  // Match sqlite_store's cap so this connection never leaves an oversized -wal behind.
  db.exec('PRAGMA journal_size_limit = 67108864');
  db.exec(`
    CREATE TABLE IF NOT EXISTS scheduler_fired (
      dedupe_key TEXT PRIMARY KEY,
      expires_at INTEGER,
      fired_at   INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS idx_scheduler_fired_expires ON scheduler_fired(expires_at);
  `);

  const stmt = {
    claim: db.prepare('INSERT OR IGNORE INTO scheduler_fired (dedupe_key, expires_at, fired_at) VALUES (?, ?, ?)'),
    release: db.prepare('DELETE FROM scheduler_fired WHERE dedupe_key = ?'),
    prune: db.prepare('DELETE FROM scheduler_fired WHERE expires_at IS NOT NULL AND expires_at < ?'),
  };

  let closed = false;

  function claim(key, { expiresAtMs = null, nowMs = Date.now() } = {}) {
    if (closed) throw new Error('fired_ledger: closed');
    if (typeof key !== 'string' || key.length === 0 || key.length > MAX_KEY_LENGTH) {
      throw new Error('fired_ledger: invalid key');
    }
    const exp = Number.isFinite(Number(expiresAtMs)) && expiresAtMs !== null ? Math.trunc(Number(expiresAtMs)) : null;
    return Number(stmt.claim.run(key, exp, Math.trunc(Number(nowMs))).changes) === 1;
  }

  function release(key) {
    if (closed || typeof key !== 'string') return false; // late callback after shutdown: keep the claim
    return Number(stmt.release.run(key).changes) > 0;
  }

  function prune(nowMs = Date.now()) {
    if (closed) return 0;
    return Number(stmt.prune.run(Math.trunc(Number(nowMs)) - PRUNE_GRACE_MS).changes);
  }

  function close() {
    if (closed) return;
    closed = true;
    db.close();
  }

  return {
    claim,
    release,
    prune,
    close,
    get isOpen() {
      return !closed;
    },
  };
}

module.exports = { createFiredLedger, dedupeKey, PRUNE_GRACE_MS };
