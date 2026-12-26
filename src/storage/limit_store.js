'use strict';

/**
 * limit_store — fixed-window rate-limit counters kept in SQLite.
 *
 * Why: the in-memory limiter forgot every counter on restart (an attacker just
 * waited for a deploy) and each replica counted on its own. These counters live
 * in the app's SQLite file, so they survive restarts and are shared by every
 * process that opens the same file.
 *
 *   const ls = createLimitStore({ dbPath, keySecret });
 *   const rl = ls.limiter({ name: 'login_ip', windowMs, max });
 *   rl.blocked(key) / rl.hit(key) -> count / rl.reset(key) / rl.size   (same API as createRateLimiter)
 *   ls.prune(nowMs)  -> deletes expired rows, then evicts the soonest-expiring rows over maxKeys
 *   ls.close()       -> close BEFORE store.close() (see fired_ledger.js for why)
 *
 * Speed: one prepared UPSERT ... RETURNING per hit (microseconds, no scrypt, no extra round trip).
 * The window reset and the increment happen in that one statement, so two processes can't race it.
 *
 * Privacy: keys are HMAC-SHA256(keySecret, name + NUL + key). Raw IPs and user IDs never reach disk.
 * Pass the session secret so counters stay valid across restarts; without one a random per-process
 * secret is used (counters then reset on restart, which is only acceptable in development).
 *
 * Owner scoping: this table is not owner data. It holds only keyed hashes, counts and timestamps,
 * like scheduler_fired. It is opened on its own connection and does not touch sqlite_store migrations.
 *
 * Bounded: rows expire with their window; prune() runs from the server's purge sweep, and hit()
 * re-checks the row count every CAP_CHECK_EVERY hits so a flood of unique keys can't grow the table
 * past maxKeys between sweeps.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const DEFAULT_MAX_KEYS = 200000;
const CAP_CHECK_EVERY = 1024;
const NAME_RE = /^[a-z0-9_]{1,32}$/;

function createLimitStore({ dbPath, keySecret, maxKeys = DEFAULT_MAX_KEYS, now = Date.now } = {}) {
  if (typeof dbPath !== 'string' || dbPath.length === 0) throw new Error('limit_store: dbPath is required');
  if (!Number.isInteger(maxKeys) || maxKeys < 1) throw new Error('limit_store: maxKeys must be a positive integer');
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  const secret = keySecret ? String(keySecret) : crypto.randomBytes(32).toString('hex');

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA busy_timeout = 5000');
  db.exec('PRAGMA journal_mode = WAL');
  // Match sqlite_store's cap so this connection never leaves an oversized -wal behind.
  db.exec('PRAGMA journal_size_limit = 67108864');
  db.exec(`
    CREATE TABLE IF NOT EXISTS rate_limits (
      k            TEXT PRIMARY KEY,
      count        INTEGER NOT NULL,
      window_start INTEGER NOT NULL,
      expires_at   INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS idx_rate_limits_expires ON rate_limits(expires_at);
  `);

  const stmt = {
    // SQLite evaluates every SET expression against the old row, so all three CASEs see the
    // same pre-update expires_at.
    hit: db.prepare(`
      INSERT INTO rate_limits (k, count, window_start, expires_at) VALUES ($k, 1, $now, $exp)
      ON CONFLICT(k) DO UPDATE SET
        count        = CASE WHEN expires_at <= $now THEN 1    ELSE count + 1   END,
        window_start = CASE WHEN expires_at <= $now THEN $now ELSE window_start END,
        expires_at   = CASE WHEN expires_at <= $now THEN $exp ELSE expires_at   END
      RETURNING count
    `),
    get: db.prepare('SELECT count FROM rate_limits WHERE k = ? AND expires_at > ?'),
    reset: db.prepare('DELETE FROM rate_limits WHERE k = ?'),
    prune: db.prepare('DELETE FROM rate_limits WHERE expires_at <= ?'),
    countAll: db.prepare('SELECT COUNT(*) AS n FROM rate_limits'),
    countName: db.prepare('SELECT COUNT(*) AS n FROM rate_limits WHERE k >= ? AND k < ? AND expires_at > ?'),
    evict: db.prepare(
      'DELETE FROM rate_limits WHERE k IN (SELECT k FROM rate_limits ORDER BY expires_at, k LIMIT ?)'
    ),
  };

  let closed = false;
  let hitsSinceCheck = 0;
  const names = new Set();

  function ensureOpen() {
    if (closed) {
      const err = new Error('limit store is closed');
      err.code = 'STORE_CLOSED';
      throw err;
    }
  }

  function nowMs() {
    return Math.floor(Number(now()));
  }

  function enforceCap() {
    const n = Number(stmt.countAll.get().n);
    if (n > maxKeys) stmt.evict.run(n - maxKeys);
  }

  function prune(atMs = nowMs()) {
    ensureOpen();
    const ms = Number(atMs);
    if (!Number.isFinite(ms)) throw new Error('limit_store: nowMs must be a number');
    const removed = Number(stmt.prune.run(Math.floor(ms)).changes);
    enforceCap();
    hitsSinceCheck = 0;
    return removed;
  }

  function limiter({ name, windowMs, max } = {}) {
    if (typeof name !== 'string' || !NAME_RE.test(name)) throw new Error('limit_store: name must match [a-z0-9_]{1,32}');
    if (names.has(name)) throw new Error(`limit_store: limiter "${name}" already exists`);
    if (!(windowMs > 0) || !(max > 0)) throw new Error('rate limiter: windowMs and max must be > 0');
    names.add(name);
    // Prefix every hashed key with the limiter name so size and isolation are per limiter.
    const prefix = `${name}:`;
    const keyOf = (key) => prefix + crypto.createHmac('sha256', secret).update(`${name}\0${String(key)}`).digest('hex');

    return {
      blocked(key) {
        ensureOpen();
        const row = stmt.get.get(keyOf(key), nowMs());
        return !!row && Number(row.count) >= max;
      },
      hit(key) {
        ensureOpen();
        const t = nowMs();
        const row = stmt.hit.get({ k: keyOf(key), now: t, exp: t + Math.ceil(windowMs) });
        hitsSinceCheck += 1;
        if (hitsSinceCheck >= CAP_CHECK_EVERY) {
          hitsSinceCheck = 0;
          enforceCap();
        }
        return Number(row.count);
      },
      reset(key) {
        ensureOpen();
        stmt.reset.run(keyOf(key));
      },
      get size() {
        ensureOpen();
        // ';' sorts right after ':', so [prefix, name + ';') is exactly this limiter's keys.
        return Number(stmt.countName.get(prefix, `${name};`, nowMs()).n);
      },
    };
  }

  function close() {
    if (closed) return;
    closed = true;
    try {
      db.close();
    } catch (err) {
      if (!/not open/i.test(String(err && err.message))) throw err;
    }
  }

  return {
    limiter,
    prune,
    close,
    get size() {
      ensureOpen();
      return Number(stmt.countAll.get().n);
    },
  };
}

module.exports = { createLimitStore, DEFAULT_MAX_KEYS };
