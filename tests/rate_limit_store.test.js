'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const { createServer } = require('../server');
const { createLimitStore } = require('../src/storage/limit_store');
const { createSemaphore } = require('../src/security/rate_limiter');

const SECRET = 'test-secret-test-secret-test-secret';
const silent = { info() {}, warn() {}, error() {}, log() {} };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function tempDb() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-rl-'));
  return { dir, dbPath: path.join(dir, 'test.db') };
}

function countRows(dbPath) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    return Number(db.prepare('SELECT COUNT(*) AS n FROM rate_limits').get().n);
  } finally {
    db.close();
  }
}

function post(base, p, body, headers = {}) {
  return fetch(base + p, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
}

describe('limit_store (SQLite counters)', () => {
  it('counts per window, resets after expiry, reset() clears one key', () => {
    const { dir, dbPath } = tempDb();
    let t = 1_000_000;
    const ls = createLimitStore({ dbPath, keySecret: SECRET, now: () => t });
    try {
      const rl = ls.limiter({ name: 'login_ip', windowMs: 100, max: 2 });
      assert.equal(rl.hit('1.2.3.4'), 1);
      assert.equal(rl.blocked('1.2.3.4'), false);
      assert.equal(rl.hit('1.2.3.4'), 2);
      assert.equal(rl.blocked('1.2.3.4'), true);
      assert.equal(rl.hit('5.6.7.8'), 1, 'keys are independent');
      t += 100; // window over
      assert.equal(rl.blocked('1.2.3.4'), false);
      assert.equal(rl.hit('1.2.3.4'), 1, 'new window starts at 1');
      rl.reset('5.6.7.8');
      assert.equal(rl.hit('5.6.7.8'), 1);
    } finally {
      ls.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('limiters with different names do not share counters; size is per limiter', () => {
    const { dir, dbPath } = tempDb();
    const ls = createLimitStore({ dbPath, keySecret: SECRET });
    try {
      const a = ls.limiter({ name: 'login_ip', windowMs: 60000, max: 5 });
      const b = ls.limiter({ name: 'register_ip', windowMs: 60000, max: 5 });
      a.hit('x');
      a.hit('y');
      b.hit('x');
      assert.equal(a.size, 2);
      assert.equal(b.size, 1);
      assert.equal(b.hit('x'), 2);
      assert.equal(a.hit('x'), 2);
      assert.throws(() => ls.limiter({ name: 'login_ip', windowMs: 1, max: 1 }), /already exists/);
      assert.throws(() => ls.limiter({ name: 'Bad Name', windowMs: 1, max: 1 }), /name/);
    } finally {
      ls.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('survives a restart and is shared by two connections on the same file', () => {
    const { dir, dbPath } = tempDb();
    try {
      const first = createLimitStore({ dbPath, keySecret: SECRET });
      const second = createLimitStore({ dbPath, keySecret: SECRET }); // a second replica
      const r1 = first.limiter({ name: 'login_id', windowMs: 60000, max: 10 });
      const r2 = second.limiter({ name: 'login_id', windowMs: 60000, max: 10 });
      r1.hit('alice');
      r2.hit('alice');
      assert.equal(r1.hit('alice'), 3, 'both processes count into one row');
      first.close();
      second.close();

      const reopened = createLimitStore({ dbPath, keySecret: SECRET });
      assert.equal(reopened.limiter({ name: 'login_id', windowMs: 60000, max: 10 }).hit('alice'), 4, 'restart keeps the count');
      reopened.close();

      const rotated = createLimitStore({ dbPath, keySecret: 'another-secret-another-secret-xx' });
      assert.equal(rotated.limiter({ name: 'login_id', windowMs: 60000, max: 10 }).hit('alice'), 1, 'new secret = new keys');
      rotated.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('never writes the raw IP or user ID to disk', () => {
    const { dir, dbPath } = tempDb();
    const ls = createLimitStore({ dbPath, keySecret: SECRET });
    try {
      ls.limiter({ name: 'login_ip', windowMs: 60000, max: 5 }).hit('203.0.113.77');
      ls.limiter({ name: 'login_id', windowMs: 60000, max: 5 }).hit('victim_user');
      const db = new DatabaseSync(dbPath, { readOnly: true });
      const keys = db.prepare('SELECT k FROM rate_limits').all().map((r) => r.k);
      db.close();
      assert.equal(keys.length, 2);
      for (const k of keys) {
        assert.match(k, /^[a-z_]+:[0-9a-f]{64}$/);
        assert.ok(!k.includes('203.0.113.77') && !k.includes('victim_user'));
      }
    } finally {
      ls.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('prune() drops expired rows and caps the table at maxKeys', () => {
    const { dir, dbPath } = tempDb();
    let t = 5_000_000;
    const ls = createLimitStore({ dbPath, keySecret: SECRET, maxKeys: 3, now: () => t });
    try {
      const rl = ls.limiter({ name: 'login_ip', windowMs: 1000, max: 5 });
      rl.hit('old');
      t += 2000;
      for (const k of ['a', 'b', 'c', 'd', 'e']) {
        rl.hit(k);
        t += 1;
      }
      assert.equal(ls.size, 6);
      assert.equal(ls.prune(t), 1, 'one expired row removed');
      assert.equal(ls.size, 3, 'capped at maxKeys');
      // The soonest-expiring rows go first, so the newest keys keep their counts.
      assert.equal(rl.hit('e'), 2);
      assert.equal(rl.hit('a'), 1, 'a was evicted');
      assert.throws(() => ls.prune('nope'), /nowMs/);
    } finally {
      ls.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('stays fast: 2000 hits well under a second', () => {
    const { dir, dbPath } = tempDb();
    const ls = createLimitStore({ dbPath, keySecret: SECRET });
    try {
      const rl = ls.limiter({ name: 'login_ip', windowMs: 60000, max: 1e9 });
      const t0 = process.hrtime.bigint();
      for (let i = 0; i < 2000; i += 1) rl.hit(`10.0.${i % 250}.${i % 7}`);
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      assert.ok(ms < 1000, `2000 hits took ${ms.toFixed(1)}ms`);
    } finally {
      ls.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('semaphore per-client cap', () => {
  it('rejects BUSY_KEY for a client over maxPerKey while other clients still run', async () => {
    const sem = createSemaphore({ concurrency: 1, maxQueue: 100, maxPerKey: 2 });
    let release;
    const gate = new Promise((r) => (release = r));
    const a1 = sem.run(() => gate, 'A');
    const a2 = sem.run(() => 'a2', 'A');
    await assert.rejects(sem.run(() => 'a3', 'A'), (e) => e.code === 'BUSY_KEY');
    const b1 = sem.run(() => 'b1', 'B');
    release('a1');
    assert.deepEqual(await Promise.all([a1, a2, b1]), ['a1', 'a2', 'b1']);
    assert.equal(sem.keys, 0, 'per-key counts drop back to zero');
    assert.equal(await sem.run(() => 'a4', 'A'), 'a4');
  });
});

describe('server: SQLite-backed login limits', () => {
  it('a restart does not reset the per-ID lockout', async () => {
    const { dir, dbPath } = tempDb();
    const opts = { dbPath, sessionSecret: SECRET, nodeEnv: 'test', logger: silent, limits: { loginPerId: 2, loginPerIp: 100 } };
    try {
      let app = createServer(opts);
      let { port } = await app.listen(0);
      let base = `http://127.0.0.1:${port}`;
      assert.equal((await post(base, '/auth/register', { id: 'restart_u', password: 'Restart-Pass-1' })).status, 201);
      assert.equal((await post(base, '/auth/login', { id: 'restart_u', password: 'wrong-pass-1' })).status, 401);
      assert.equal((await post(base, '/auth/login', { id: 'restart_u', password: 'wrong-pass-2' })).status, 401);
      await app.close();

      app = createServer(opts);
      ({ port } = await app.listen(0));
      base = `http://127.0.0.1:${port}`;
      const r = await post(base, '/auth/login', { id: 'restart_u', password: 'Restart-Pass-1' });
      assert.equal(r.status, 429, 'still locked after restart');
      assert.ok(r.headers.get('retry-after'));
      await app.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('one client flooding logins gets 429 and cannot turn other clients into 503', async () => {
    const { dir, dbPath } = tempDb();
    const app = createServer({
      dbPath,
      sessionSecret: SECRET,
      nodeEnv: 'test',
      logger: silent,
      trustProxy: 1,
      limits: { loginPerIp: 1000, loginPerId: 1000, hashConcurrency: 1, hashMaxQueue: 8, hashMaxPerClient: 2 },
    });
    try {
      const { port } = await app.listen(0);
      const base = `http://127.0.0.1:${port}`;
      const flood = Array.from({ length: 12 }, (_, i) =>
        post(base, '/auth/login', { id: `nobody${i}`, password: 'whatever-123' }, { 'X-Forwarded-For': '198.51.100.9' }).then(
          (r) => r.status
        )
      );
      await sleep(5);
      const other = await post(base, '/auth/login', { id: 'someone', password: 'whatever-123' }, { 'X-Forwarded-For': '203.0.113.5' });
      const statuses = await Promise.all(flood);
      assert.equal(other.status, 401, 'another client still gets a real answer');
      assert.ok(statuses.includes(429), `flood statuses: ${statuses}`);
      assert.ok(!statuses.includes(503), `flood never fills the shared queue: ${statuses}`);
      assert.ok(statuses.every((s) => s === 401 || s === 429));
    } finally {
      await app.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('the purge sweep removes expired limiter rows', async () => {
    const { dir, dbPath } = tempDb();
    const app = createServer({
      dbPath,
      sessionSecret: SECRET,
      nodeEnv: 'test',
      logger: silent,
      purgeIntervalMs: 50,
      limits: { windowMs: 100, registerWindowMs: 100 },
    });
    try {
      const { port } = await app.listen(0);
      const base = `http://127.0.0.1:${port}`;
      assert.equal((await post(base, '/auth/login', { id: 'ghost_user', password: 'whatever-123' })).status, 401);
      // Raw row count (expired rows included): the window may already be over after a slow scrypt.
      assert.ok(countRows(dbPath) >= 2, 'ip + id rows written');
      const deadline = Date.now() + 3000;
      while (countRows(dbPath) > 0 && Date.now() < deadline) await sleep(25);
      assert.equal(countRows(dbPath), 0, 'sweep deleted the expired rows');
    } finally {
      await app.close();
      assert.equal(countRows(dbPath), 0);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
