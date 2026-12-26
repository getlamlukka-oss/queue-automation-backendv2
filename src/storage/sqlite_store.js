'use strict';

/**
 * SQLite storage vault (agent_1).
 *
 * - Built-in node:sqlite (DatabaseSync), zero dependencies.
 * - PRAGMA busy_timeout = 5000, journal_mode = WAL, foreign_keys = ON,
 *   journal_size_limit = 64 MiB (WAL is truncated back to this after a checkpoint).
 * - close() runs wal_checkpoint(TRUNCATE) so a graceful shutdown leaves no WAL backlog.
 * - Idempotent migrations tracked with PRAGMA user_version.
 * - Strict owner isolation: every read/update/delete on owner data binds
 *   `owner = ?`. The only non-owner-scoped statements are the global
 *   purgeExpiredPointers() / purgeExpiredSessions() sweeps (delete by expiry
 *   only, never read or return rows) and session lookup/delete by token hash.
 * - All SQL uses prepared statements with bound parameters only.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const POINTER_PREFIX = 'ref:';
const MAX_POINTER_LENGTH = 512;
const SCHEMA_VERSION = 2;

const SCRYPT_KEYLEN = 64;
const SALT_BYTES = 16;

const ID_RE = /^[A-Za-z0-9_.-]+$/;
const CONSENT_STATUSES = new Set(['granted', 'revoked', 'pending']);
const DEFAULT_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
// Upper bound on the -wal file left on disk after a checkpoint resets it.
const JOURNAL_SIZE_LIMIT_BYTES = 64 * 1024 * 1024;

// scrypt cost params (Node defaults made explicit). Async only: scryptSync would block the event loop.
const SCRYPT_OPTS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function scryptAsync(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, SCRYPT_KEYLEN, SCRYPT_OPTS, (err, key) => (err ? reject(err) : resolve(key)));
  });
}

// Lazily computed dummy hash so verifyUser() on an unknown id still costs one scrypt.
let dummyHashPromise = null;
function dummyHash() {
  if (!dummyHashPromise) dummyHashPromise = hashPassword(crypto.randomBytes(18).toString('hex'));
  return dummyHashPromise;
}

function codedError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function invalid(message) {
  return codedError('INVALID_INPUT', message);
}

// ---------------------------------------------------------------------------
// Password hashing
// ---------------------------------------------------------------------------

/** Async. Resolves "saltHex:hashHex" using scrypt with a 16-byte random salt. */
async function hashPassword(password) {
  if (typeof password !== 'string') throw invalid('password must be a string');
  const salt = crypto.randomBytes(SALT_BYTES);
  const hash = await scryptAsync(password, salt);
  return `${salt.toString('hex')}:${hash.toString('hex')}`;
}

/** Async. Timing-safe comparison of password against a "saltHex:hashHex" string. */
async function verifyPassword(password, stored) {
  if (typeof password !== 'string' || typeof stored !== 'string') return false;
  const parts = stored.split(':');
  if (parts.length !== 2) return false;
  const [saltHex, hashHex] = parts;
  if (!/^[0-9a-f]+$/i.test(saltHex) || !/^[0-9a-f]+$/i.test(hashHex)) return false;
  const salt = Buffer.from(saltHex, 'hex');
  const expected = Buffer.from(hashHex, 'hex');
  if (salt.length === 0 || expected.length !== SCRYPT_KEYLEN) return false;
  const actual = await scryptAsync(password, salt);
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

function validateUserId(id) {
  if (typeof id !== 'string' || id.length < 3 || id.length > 64 || !ID_RE.test(id)) {
    throw invalid('id must be 3-64 chars of A-Z a-z 0-9 _ . -');
  }
}

function validatePassword(password) {
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    throw invalid('password must be 8-128 chars');
  }
}

function requireOwner(owner) {
  if (typeof owner !== 'string' || owner.length === 0) throw invalid('owner is required');
}

/** Parses a date input to a normalized ISO string, or throws INVALID_INPUT. */
function toIso(value, field) {
  if (value instanceof Date || typeof value === 'number' || typeof value === 'string') {
    if (typeof value === 'string' && value.trim() === '') throw invalid(`${field} must be a valid ISO date`);
    const d = new Date(value);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  throw invalid(`${field} must be a valid ISO date`);
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function nowIso(nowMs) {
  return new Date(nowMs).toISOString();
}

function plain(row) {
  // node:sqlite returns null-prototype objects; give callers ordinary objects.
  return row ? { ...row } : null;
}

// ---------------------------------------------------------------------------
// Migrations
// ---------------------------------------------------------------------------

const MIGRATIONS = [
  // v1
  `
  CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    owner      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_owner ON sessions(owner);

  CREATE TABLE IF NOT EXISTS pointers (
    id              TEXT PRIMARY KEY,
    owner           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ref             TEXT NOT NULL,
    state           TEXT,
    consent_status  TEXT NOT NULL CHECK (consent_status IN ('granted','revoked','pending')),
    consent_expires TEXT NOT NULL,
    created_at      TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_pointers_owner ON pointers(owner);
  CREATE INDEX IF NOT EXISTS idx_pointers_expires ON pointers(consent_expires);

  CREATE TABLE IF NOT EXISTS inquiries (
    id               TEXT PRIMARY KEY,
    owner            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    question         TEXT NOT NULL,
    suggested_answer TEXT,
    confidence       REAL,
    status           TEXT NOT NULL,
    created_at       TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_inquiries_owner ON inquiries(owner);

  CREATE TABLE IF NOT EXISTS alerts (
    id            TEXT PRIMARY KEY,
    owner         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title         TEXT NOT NULL,
    window_status TEXT NOT NULL,
    expires_at    TEXT,
    created_at    TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_alerts_owner ON alerts(owner);
  `,
  // v2: the expired-session sweep (DELETE ... WHERE expires_at <= ?) was a full table scan.
  `
  CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
  `,
];

function migrate(db) {
  const current = Number(db.prepare('PRAGMA user_version').get().user_version) || 0;
  for (let v = current; v < MIGRATIONS.length; v += 1) {
    db.exec('BEGIN');
    try {
      db.exec(MIGRATIONS[v]);
      // PRAGMA cannot take bound params; value is an internal integer constant.
      db.exec(`PRAGMA user_version = ${Number(v + 1) | 0}`);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

function createStore({ dbPath } = {}) {
  if (typeof dbPath !== 'string' || dbPath.length === 0) throw invalid('dbPath is required');
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA busy_timeout = 5000');
  db.exec('PRAGMA journal_mode = WAL');
  // PRAGMA cannot take bound params; value is an internal integer constant.
  db.exec(`PRAGMA journal_size_limit = ${Number(JOURNAL_SIZE_LIMIT_BYTES) | 0}`);
  db.exec('PRAGMA foreign_keys = ON');
  migrate(db);
  if (SCHEMA_VERSION !== MIGRATIONS.length) throw new Error('schema version mismatch');

  const stmt = {
    ping: db.prepare('SELECT 1 AS ok'),

    insertUser: db.prepare('INSERT INTO users (id, password_hash, created_at) VALUES (?, ?, ?)'),
    getUserHash: db.prepare('SELECT password_hash FROM users WHERE id = ?'),
    // Compare-and-swap on the old hash, so a concurrent upgrade never overwrites a newer hash.
    updateUserHash: db.prepare('UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?'),

    insertSession: db.prepare(
      'INSERT INTO sessions (token_hash, owner, expires_at, created_at) VALUES (?, ?, ?, ?)'
    ),
    getSession: db.prepare('SELECT owner, expires_at FROM sessions WHERE token_hash = ?'),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
    deleteOwnerSessions: db.prepare('DELETE FROM sessions WHERE owner = ?'),
    // Global sweep by expiry only. No table references sessions, so one DELETE is atomic and complete.
    purgeAllSessions: db.prepare('DELETE FROM sessions WHERE expires_at <= ?'),

    insertPointer: db.prepare(
      `INSERT INTO pointers (id, owner, ref, state, consent_status, consent_expires, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ),
    purgeOwnerPointers: db.prepare('DELETE FROM pointers WHERE owner = ? AND consent_expires <= ?'),
    getPointer: db.prepare(
      `SELECT id, owner, ref, state, consent_status, consent_expires, created_at
       FROM pointers WHERE id = ? AND owner = ?`
    ),
    listPointers: db.prepare(
      `SELECT id, owner, ref, state, consent_status, consent_expires, created_at
       FROM pointers WHERE owner = ? ORDER BY created_at, id`
    ),
    deletePointer: db.prepare('DELETE FROM pointers WHERE id = ? AND owner = ?'),
    // Global sweep: the ONLY non-owner-scoped data query.
    purgeAllPointers: db.prepare('DELETE FROM pointers WHERE consent_expires <= ?'),

    insertInquiry: db.prepare(
      `INSERT INTO inquiries (id, owner, question, suggested_answer, confidence, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ),
    getInquiry: db.prepare(
      `SELECT id, owner, question, suggested_answer, confidence, status, created_at
       FROM inquiries WHERE id = ? AND owner = ?`
    ),
    listInquiries: db.prepare(
      `SELECT id, owner, question, suggested_answer, confidence, status, created_at
       FROM inquiries WHERE owner = ? ORDER BY created_at DESC, id`
    ),

    insertAlert: db.prepare(
      `INSERT INTO alerts (id, owner, title, window_status, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ),
    listAlerts: db.prepare(
      `SELECT id, title, window_status, expires_at
       FROM alerts WHERE owner = ? AND (expires_at IS NULL OR expires_at > ?)
       ORDER BY expires_at, id`
    ),
  };

  let closed = false;
  function ensureOpen() {
    if (closed) throw codedError('STORE_CLOSED', 'store is closed');
  }

  // --- health ---------------------------------------------------------------
  function ping() {
    ensureOpen();
    const row = stmt.ping.get();
    if (!row || row.ok !== 1) throw new Error('db ping failed');
    return true;
  }

  // --- users ----------------------------------------------------------------
  async function createUser(id, password) {
    ensureOpen();
    validateUserId(id);
    validatePassword(password);
    if (stmt.getUserHash.get(id)) throw codedError('USER_EXISTS', 'user already exists'); // skip scrypt on obvious dup
    const hash = await hashPassword(password);
    ensureOpen(); // store may have closed while hashing
    try {
      stmt.insertUser.run(id, hash, nowIso(Date.now()));
    } catch (err) {
      if (/UNIQUE|PRIMARY KEY/i.test(String(err && err.message))) {
        throw codedError('USER_EXISTS', 'user already exists');
      }
      throw err;
    }
    return { owner: id };
  }

  async function verifyUser(id, password) {
    ensureOpen();
    const row = typeof id === 'string' ? stmt.getUserHash.get(id) : undefined;
    if (!row) {
      await verifyPassword(typeof password === 'string' ? password : '', await dummyHash()); // timing equalization
      return null;
    }
    return (await verifyPassword(password, row.password_hash)) ? id : null;
  }

  /**
   * Async. Verifies currentPassword, then stores a fresh hash of newPassword (same hashPassword as
   * createUser, so it follows whatever hash format this module writes) and deletes every session of
   * the owner in the same transaction. Resolves { sessionsRevoked } on success, null if the current
   * password is wrong (or the user is gone). Throws INVALID_INPUT for a bad new password and
   * CONFLICT if the hash changed while this call was hashing.
   */
  async function changePassword(owner, currentPassword, newPassword) {
    ensureOpen();
    requireOwner(owner);
    validatePassword(newPassword);
    const row = stmt.getUserHash.get(owner);
    if (!row) {
      await verifyPassword(typeof currentPassword === 'string' ? currentPassword : '', await dummyHash());
      return null;
    }
    if (!(await verifyPassword(currentPassword, row.password_hash))) return null;
    const hash = await hashPassword(newPassword);
    ensureOpen(); // store may have closed while hashing
    db.exec('BEGIN IMMEDIATE');
    try {
      if (Number(stmt.updateUserHash.run(hash, owner, row.password_hash).changes) !== 1) {
        throw codedError('CONFLICT', 'password changed concurrently');
      }
      const revoked = Number(stmt.deleteOwnerSessions.run(owner).changes);
      db.exec('COMMIT');
      return { sessionsRevoked: revoked };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  // --- sessions -------------------------------------------------------------
  function createSession(owner, ttlMs = DEFAULT_SESSION_TTL_MS) {
    ensureOpen();
    requireOwner(owner);
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) throw invalid('ttlMs must be a positive number');
    const token = crypto.randomBytes(32).toString('hex');
    const now = Date.now();
    stmt.insertSession.run(sha256Hex(token), owner, Math.floor(now + ttlMs), nowIso(now));
    return token;
  }

  function getSessionOwner(token) {
    ensureOpen();
    if (typeof token !== 'string' || token.length === 0 || token.length > 256) return null;
    const tokenHash = sha256Hex(token);
    const row = stmt.getSession.get(tokenHash);
    if (!row) return null;
    if (Number(row.expires_at) <= Date.now()) {
      stmt.deleteSession.run(tokenHash);
      return null;
    }
    return row.owner;
  }

  function deleteSession(token) {
    ensureOpen();
    if (typeof token !== 'string' || token.length === 0) return;
    stmt.deleteSession.run(sha256Hex(token));
  }

  function purgeExpiredSessions(nowMs = Date.now()) {
    ensureOpen();
    const ms = Number(nowMs);
    if (!Number.isFinite(ms)) throw invalid('nowMs must be a number');
    return Number(stmt.purgeAllSessions.run(Math.floor(ms)).changes);
  }

  // --- pointers -------------------------------------------------------------
  function savePointer(owner, { ref, state = null, consentStatus = 'granted', consentExpires } = {}) {
    ensureOpen();
    requireOwner(owner);
    if (
      typeof ref !== 'string' ||
      !ref.startsWith(POINTER_PREFIX) ||
      ref.length <= POINTER_PREFIX.length ||
      ref.length > MAX_POINTER_LENGTH
    ) {
      throw codedError('INVALID_POINTER', `pointer ref must start with "${POINTER_PREFIX}" and be <= ${MAX_POINTER_LENGTH} chars`);
    }
    if (!CONSENT_STATUSES.has(consentStatus)) {
      throw invalid('consentStatus must be granted | revoked | pending');
    }
    if (state !== null && state !== undefined && typeof state !== 'string') {
      throw invalid('state must be a string');
    }
    const expiresIso = toIso(consentExpires, 'consentExpires');
    const id = crypto.randomUUID();
    stmt.insertPointer.run(id, owner, ref, state ?? null, consentStatus, expiresIso, nowIso(Date.now()));
    return { id };
  }

  function purgeOwnerExpired(owner) {
    stmt.purgeOwnerPointers.run(owner, nowIso(Date.now()));
  }

  function getPointer(owner, id) {
    ensureOpen();
    requireOwner(owner);
    purgeOwnerExpired(owner);
    if (typeof id !== 'string') return null;
    return plain(stmt.getPointer.get(id, owner));
  }

  function listPointers(owner) {
    ensureOpen();
    requireOwner(owner);
    purgeOwnerExpired(owner);
    return stmt.listPointers.all(owner).map(plain);
  }

  function deletePointer(owner, id) {
    ensureOpen();
    requireOwner(owner);
    if (typeof id !== 'string') return false;
    return Number(stmt.deletePointer.run(id, owner).changes) > 0;
  }

  function purgeExpiredPointers(nowMs = Date.now()) {
    ensureOpen();
    const ms = Number(nowMs);
    if (!Number.isFinite(ms)) throw invalid('nowMs must be a number');
    return Number(stmt.purgeAllPointers.run(nowIso(ms)).changes);
  }

  // --- inquiries ------------------------------------------------------------
  function createInquiry(owner, { question, suggestedAnswer = null, confidence = null, status = 'open' } = {}) {
    ensureOpen();
    requireOwner(owner);
    if (typeof question !== 'string' || question.trim().length === 0) {
      throw invalid('question is required');
    }
    if (suggestedAnswer !== null && suggestedAnswer !== undefined && typeof suggestedAnswer !== 'string') {
      throw invalid('suggestedAnswer must be a string');
    }
    let conf = null;
    if (confidence !== null && confidence !== undefined) {
      conf = Number(confidence);
      if (!Number.isFinite(conf) || conf < 0 || conf > 1) throw invalid('confidence must be 0..1');
    }
    if (typeof status !== 'string' || status.length === 0) throw invalid('status must be a string');
    const record = {
      id: crypto.randomUUID(),
      owner,
      question,
      suggested_answer: suggestedAnswer ?? null,
      confidence: conf,
      status,
      created_at: nowIso(Date.now()),
    };
    stmt.insertInquiry.run(
      record.id, record.owner, record.question, record.suggested_answer,
      record.confidence, record.status, record.created_at
    );
    return record;
  }

  function getInquiry(owner, id) {
    ensureOpen();
    requireOwner(owner);
    if (typeof id !== 'string') return null;
    return plain(stmt.getInquiry.get(id, owner));
  }

  function listInquiries(owner) {
    ensureOpen();
    requireOwner(owner);
    return stmt.listInquiries.all(owner).map(plain);
  }

  // --- alerts ---------------------------------------------------------------
  function createAlert(owner, { title, windowStatus, expiresAt = null } = {}) {
    ensureOpen();
    requireOwner(owner);
    if (typeof title !== 'string' || title.trim().length === 0) throw invalid('title is required');
    if (typeof windowStatus !== 'string' || windowStatus.length === 0) throw invalid('windowStatus is required');
    const expiresIso = expiresAt === null || expiresAt === undefined ? null : toIso(expiresAt, 'expiresAt');
    const record = {
      id: crypto.randomUUID(),
      owner,
      title,
      window_status: windowStatus,
      expires_at: expiresIso,
      created_at: nowIso(Date.now()),
    };
    stmt.insertAlert.run(
      record.id, record.owner, record.title, record.window_status, record.expires_at, record.created_at
    );
    return record;
  }

  function listAlerts(owner) {
    ensureOpen();
    requireOwner(owner);
    return stmt.listAlerts.all(owner, nowIso(Date.now())).map(plain);
  }

  // --- lifecycle ------------------------------------------------------------
  function walStatus() {
    ensureOpen();
    return {
      journalMode: String(db.prepare('PRAGMA journal_mode').get().journal_mode).toLowerCase(),
      journalSizeLimit: Number(db.prepare('PRAGMA journal_size_limit').get().journal_size_limit),
    };
  }

  function close() {
    if (closed) return;
    closed = true;
    try {
      // Best effort: fold the WAL into the main file and truncate it to 0 bytes.
      // Returns busy=1 (no throw) if a reader blocks it; busy_timeout bounds the wait.
      db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    } catch {
      // never block shutdown on a checkpoint failure
    }
    try {
      db.close();
    } catch (err) {
      if (!/not open/i.test(String(err && err.message))) throw err;
    }
  }

  return {
    ping,
    createUser,
    verifyUser,
    changePassword,
    createSession,
    getSessionOwner,
    deleteSession,
    savePointer,
    getPointer,
    listPointers,
    deletePointer,
    purgeExpiredPointers,
    purgeExpiredSessions,
    createInquiry,
    getInquiry,
    listInquiries,
    createAlert,
    listAlerts,
    walStatus,
    close,
    get isOpen() {
      return !closed;
    },
  };
}

module.exports = { createStore, hashPassword, verifyPassword, POINTER_PREFIX };
