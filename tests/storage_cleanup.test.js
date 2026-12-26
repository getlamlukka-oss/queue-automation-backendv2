'use strict';

// Session cleanup + WAL bounds for src/storage/sqlite_store.js and the
// server's periodic sweep. Each test uses its own temp dir outside the repo.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const ROOT = path.join(__dirname, '..');
const { createStore } = require(path.join(ROOT, 'src/storage/sqlite_store'));
const { createServer } = require(path.join(ROOT, 'server'));

function tempDb() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-clean-'));
  return { dir, dbPath: path.join(dir, 'test.db') };
}

function countSessions(dbPath, where = '1 = 1', params = []) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    return Number(db.prepare(`SELECT COUNT(*) AS n FROM sessions WHERE ${where}`).get(...params).n);
  } finally {
    db.close();
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const silentLogger = { info() {}, warn() {}, error() {}, log() {} };

describe('purgeExpiredSessions()', () => {
  it('deletes only expired sessions, across owners, and returns a count', async () => {
    const { dir, dbPath } = tempDb();
    const store = createStore({ dbPath });
    try {
      await store.createUser('alice', 'password-a1');
      await store.createUser('bob__', 'password-b1');
      const liveA = store.createSession('alice', 60 * 60 * 1000);
      store.createSession('alice', 1000);
      store.createSession('bob__', 1000);
      const liveB = store.createSession('bob__', 60 * 60 * 1000);

      const n = store.purgeExpiredSessions(Date.now() + 5000);
      assert.equal(n, 2);
      assert.equal(countSessions(dbPath), 2, 'expired rows actually removed');
      assert.equal(store.getSessionOwner(liveA), 'alice');
      assert.equal(store.getSessionOwner(liveB), 'bob__');
      assert.equal(store.purgeExpiredSessions(Date.now() + 5000), 0, 'idempotent');
    } finally {
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rejects a non-numeric nowMs', () => {
    const { dir, dbPath } = tempDb();
    const store = createStore({ dbPath });
    try {
      assert.throws(() => store.purgeExpiredSessions('soon'), (e) => e.code === 'INVALID_INPUT');
    } finally {
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('server sweep', () => {
  it('removes expired sessions and rate-limit rows without anyone reading them', async () => {
    const { dir, dbPath } = tempDb();
    const app = createServer({
      dbPath,
      sessionSecret: 'test-secret',
      nodeEnv: 'test',
      schedulerIntervalMs: 60000,
      logger: silentLogger,
    });
    try {
      await app.listen(0);
      await app.store.createUser('carol', 'password-c1');
      app.store.createSession('carol', 1);
      const live = app.store.createSession('carol', 60 * 60 * 1000);
      app.store.hitLimit('test:expired', 1);
      await sleep(5); // > 1 ms ttl; the sweep is called directly, so no timer race
      app.sweep();
      assert.equal(countSessions(dbPath), 1, 'only the live session remains');
      assert.equal(app.store.getSessionOwner(live), 'carol');
      assert.equal(app.store.purgeExpiredLimits(), 0, 'the sweep already removed the expired limit row');
    } finally {
      await app.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('the purge interval calls the sweep', async () => {
    const { dir, dbPath } = tempDb();
    const app = createServer({ dbPath, sessionSecret: 'test-secret', nodeEnv: 'test', purgeIntervalMs: 10, logger: silentLogger });
    try {
      await app.listen(0);
      await app.store.createUser('timer', 'password-t1');
      app.store.createSession('timer', 1);
      // Poll instead of sleeping a fixed time: passes as soon as one tick ran, however slow the machine.
      for (let i = 0; i < 500 && countSessions(dbPath) > 0; i += 1) await sleep(10);
      assert.equal(countSessions(dbPath), 0);
    } finally {
      await app.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('WAL bounds', () => {
  it('sets journal_size_limit and keeps WAL mode', () => {
    const { dir, dbPath } = tempDb();
    const store = createStore({ dbPath });
    try {
      const s = store.walStatus();
      assert.equal(s.journalMode, 'wal');
      assert.ok(s.journalSizeLimit > 0, 'journal_size_limit is set (not -1)');
      assert.ok(s.journalSizeLimit <= 64 * 1024 * 1024);
    } finally {
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('leaves no -wal / -shm files after close()', async () => {
    const { dir, dbPath } = tempDb();
    const store = createStore({ dbPath });
    await store.createUser('dave_', 'password-d1');
    for (let i = 0; i < 50; i += 1) store.createSession('dave_', 1000);
    assert.ok(fs.existsSync(`${dbPath}-wal`), 'WAL exists while open');
    store.close();
    try {
      assert.equal(fs.existsSync(`${dbPath}-wal`), false, 'no -wal left');
      assert.equal(fs.existsSync(`${dbPath}-shm`), false, 'no -shm left');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('close() truncates the WAL even when another connection keeps it open', async () => {
    const { dir, dbPath } = tempDb();
    const store = createStore({ dbPath });
    const other = new DatabaseSync(dbPath, { readOnly: true });
    try {
      await store.createUser('erin_', 'password-e1');
      for (let i = 0; i < 50; i += 1) store.createSession('erin_', 1000);
      other.prepare('SELECT COUNT(*) AS n FROM sessions').get(); // attach the second connection to the WAL
      assert.ok(fs.statSync(`${dbPath}-wal`).size > 0, 'WAL has content before close');
      store.close();
      assert.equal(fs.statSync(`${dbPath}-wal`).size, 0, 'checkpoint(TRUNCATE) emptied the WAL');
    } finally {
      other.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('session expiry index (migration v2)', () => {
  it('a fresh database gets idx_sessions_expires and the sweep uses it', () => {
    const { dir, dbPath } = tempDb();
    const store = createStore({ dbPath });
    store.close();
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      assert.equal(Number(db.prepare('PRAGMA user_version').get().user_version), 2);
      const idx = db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_sessions_expires'").get();
      assert.ok(idx, 'index exists');
      assert.ok(db.prepare("SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = 'rate_limits'").get());
      const plan = db
        .prepare('EXPLAIN QUERY PLAN DELETE FROM sessions WHERE expires_at <= ?')
        .all(0)
        .map((r) => r.detail)
        .join(' | ');
      assert.match(plan, /idx_sessions_expires/, `plan: ${plan}`);
    } finally {
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('upgrades an existing v1 database in place and keeps its sessions', async () => {
    const { dir, dbPath } = tempDb();
    let store = createStore({ dbPath });
    await store.createUser('vone_', 'password-v1');
    const token = store.createSession('vone_', 60 * 60 * 1000);
    store.close();
    // Turn it back into a v1 file: no index, user_version = 1.
    const raw = new DatabaseSync(dbPath);
    raw.exec('DROP INDEX idx_sessions_expires; PRAGMA user_version = 1;');
    raw.close();

    store = createStore({ dbPath });
    try {
      assert.equal(store.getSessionOwner(token), 'vone_', 'old sessions still work');
    } finally {
      store.close();
    }
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      assert.equal(Number(db.prepare('PRAGMA user_version').get().user_version), 2);
      assert.ok(db.prepare("SELECT 1 AS x FROM sqlite_master WHERE name = 'idx_sessions_expires'").get());
    } finally {
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('boot sweep', () => {
  it('deletes sessions that expired while the server was down, at listen()', async () => {
    const { dir, dbPath } = tempDb();
    const store = createStore({ dbPath });
    await store.createUser('downt', 'password-dt');
    store.createSession('downt', 1);
    const live = store.createSession('downt', 60 * 60 * 1000);
    store.close();
    await sleep(5);
    const app = createServer({
      dbPath,
      sessionSecret: 'test-secret-test-secret-test-secret',
      nodeEnv: 'test',
      logger: silentLogger,
      purgeIntervalMs: 60 * 60 * 1000, // the interval alone would not run during this test
    });
    try {
      await app.listen(0);
      assert.equal(countSessions(dbPath), 1, 'expired session gone right after boot');
      assert.equal(app.store.getSessionOwner(live), 'downt');
    } finally {
      await app.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
