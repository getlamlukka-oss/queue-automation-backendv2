'use strict';

// Login limits are counted in SQLite: a restart must not reset them, raw IPs/IDs must not reach
// disk, and one client must not be able to fill the shared scrypt queue.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const { createServer } = require('../server');
const { createSemaphore } = require('../src/security/rate_limiter');

const silent = { info() {}, warn() {}, error() {}, log() {} };
const SECRET = 'test-secret-test-secret-test-secret';

function boot(dbPath, limits) {
  return createServer({ dbPath, sessionSecret: SECRET, nodeEnv: 'test', logger: silent, trustProxy: 1, limits });
}

async function login(base, id, ip) {
  const r = await fetch(`${base}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': ip },
    body: JSON.stringify({ id, password: 'wrong-pass-123' }),
  });
  await r.text();
  return r.status;
}

describe('SQLite-backed login limits', () => {
  it('a restart does not reset the per-ID lockout, and no raw IP or ID is stored', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-rl-'));
    const dbPath = path.join(dir, 'test.db');
    const limits = { loginPerIp: 100, loginPerId: 2 };
    let app = boot(dbPath, limits);
    try {
      let { port } = await app.listen(0);
      assert.deepEqual([await login(`http://127.0.0.1:${port}`, 'target_id', '203.0.113.1'),
        await login(`http://127.0.0.1:${port}`, 'target_id', '203.0.113.2')], [401, 401]);
      await app.close();

      app = boot(dbPath, limits);
      ({ port } = await app.listen(0));
      assert.equal(await login(`http://127.0.0.1:${port}`, 'target_id', '203.0.113.3'), 429, 'still locked after restart');
      await app.close();

      const db = new DatabaseSync(dbPath, { readOnly: true });
      try {
        const keys = db.prepare('SELECT k FROM rate_limits').all().map((r) => r.k).join('\n');
        assert.ok(keys.length > 0);
        assert.ok(!keys.includes('target_id') && !keys.includes('203.0.113'), keys);
      } finally {
        db.close();
      }
    } finally {
      await app.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('semaphore per-client cap', () => {
  it('rejects BUSY_KEY for a client over maxPerKey while another client still gets a slot', async () => {
    const sem = createSemaphore({ concurrency: 1, maxQueue: 10, maxPerKey: 2 });
    let release;
    const gate = new Promise((r) => (release = r));
    const job = (key) => sem.run(() => gate, key);
    const runs = [job('a'), job('a'), job('a'), job('b')];
    release();
    const results = await Promise.allSettled(runs);
    assert.deepEqual(
      results.map((r) => (r.status === 'fulfilled' ? 'ok' : r.reason.code)),
      ['ok', 'ok', 'BUSY_KEY', 'ok']
    );
    assert.equal(sem.active + sem.pending, 0);
  });
});
