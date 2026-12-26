'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { createServer } = require('../server');
const { createStore, hashPassword, verifyPassword } = require('../src/storage/sqlite_store');
const { createRateLimiter, clientIp, createSemaphore } = require('../src/security/rate_limiter');

const silent = { info() {}, warn() {}, error() {}, log() {} };

async function startApp(extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-sec-'));
  const app = createServer({
    dbPath: path.join(dir, 'test.db'),
    sessionSecret: 'test-secret-test-secret-test-secret',
    nodeEnv: 'test',
    logger: silent,
    ...extra,
  });
  const { port } = await app.listen(0);
  return {
    app,
    base: `http://127.0.0.1:${port}`,
    async stop() {
      try {
        await app.close();
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  };
}

function post(base, p, body, headers = {}) {
  return fetch(base + p, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
}

describe('Risk 1: async scrypt does not block the event loop', () => {
  it('hashPassword/verifyPassword return Promises and still verify correctly', async () => {
    const p = hashPassword('Correct-Horse-1');
    assert.ok(p instanceof Promise);
    const stored = await p;
    assert.match(stored, /^scrypt\$16384\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
    assert.equal(await verifyPassword('Correct-Horse-1', stored), true);
    assert.equal(await verifyPassword('wrong-password', stored), false);
  });

  it('timers keep firing while 4 hashes run', async () => {
    let ticks = 0;
    const iv = setInterval(() => ticks++, 1);
    const t0 = Date.now();
    await Promise.all([1, 2, 3, 4].map((i) => hashPassword(`pw-${i}-padding`)));
    const elapsed = Date.now() - t0;
    clearInterval(iv);
    // With scryptSync the loop is frozen for the whole run and ticks stay ~0.
    assert.ok(ticks >= 3, `expected the event loop to tick during hashing (ticks=${ticks}, ${elapsed}ms)`);
  });

  it('/health answers while many logins are hashing', async () => {
    const ctx = await startApp({ limits: { loginPerIp: 1000, loginPerId: 1000, hashMaxPerClient: 1000 } });
    try {
      assert.equal((await post(ctx.base, '/auth/register', { id: 'loop_user', password: 'Loop-Pass-123' })).status, 201);
      const logins = Array.from({ length: 12 }, () =>
        post(ctx.base, '/auth/login', { id: 'loop_user', password: 'bad-password-x' }).then((r) => r.status)
      );
      const h0 = Date.now();
      const health = await fetch(ctx.base + '/health');
      const healthMs = Date.now() - h0;
      const statuses = await Promise.all(logins);
      assert.equal(health.status, 200);
      assert.ok(statuses.every((s) => s === 401), `statuses: ${statuses}`);
      assert.ok(healthMs < 200, `/health took ${healthMs}ms while hashing`);
    } finally {
      await ctx.stop();
    }
  });

  it('returns 503 + Retry-After when the hash queue is full', async () => {
    const ctx = await startApp({ limits: { hashConcurrency: 1, hashMaxQueue: 1, hashMaxPerClient: 1000, loginPerIp: 1000, loginPerId: 1000 } });
    try {
      const statuses = await Promise.all(
        Array.from({ length: 8 }, (_, i) =>
          post(ctx.base, '/auth/login', { id: `nobody${i}`, password: 'whatever-123' }).then((r) => ({
            s: r.status,
            ra: r.headers.get('retry-after'),
          }))
        )
      );
      const busy = statuses.filter((x) => x.s === 503);
      assert.ok(busy.length >= 1, JSON.stringify(statuses));
      assert.ok(busy.every((x) => x.ra === '1'));
      assert.ok(statuses.every((x) => x.s === 503 || x.s === 401));
    } finally {
      await ctx.stop();
    }
  });
});

describe('Risk 2: login limiter by IP and by ID, proxy-aware', () => {
  it('per-IP limit blocks rotating IDs from one IP', async () => {
    const ctx = await startApp({ limits: { loginPerIp: 3, loginPerId: 100 } });
    try {
      const codes = [];
      for (let i = 0; i < 5; i++) {
        codes.push((await post(ctx.base, '/auth/login', { id: `rot_${i}`, password: 'guess-123456' })).status);
      }
      assert.deepEqual(codes, [401, 401, 401, 429, 429]);
      const r = await post(ctx.base, '/auth/login', { id: 'fresh_id', password: 'guess-123456' });
      assert.equal(r.status, 429);
      assert.ok(Number(r.headers.get('retry-after')) > 0);
    } finally {
      await ctx.stop();
    }
  });

  it('per-ID limit blocks one ID attacked from many IPs (trustProxy=1)', async () => {
    const ctx = await startApp({ trustProxy: 1, limits: { loginPerIp: 100, loginPerId: 2 } });
    try {
      await post(ctx.base, '/auth/register', { id: 'victim', password: 'Victim-Pass-1' });
      const codes = [];
      for (let i = 1; i <= 4; i++) {
        codes.push(
          (await post(ctx.base, '/auth/login', { id: 'victim', password: 'wrong-pass-1' }, { 'X-Forwarded-For': `203.0.113.${i}` }))
            .status
        );
      }
      assert.deepEqual(codes, [401, 401, 429, 429]);
      // IDs are case-sensitive: "VICTIM" is another (unknown) ID with its own counter.
      const r = await post(ctx.base, '/auth/login', { id: 'VICTIM', password: 'wrong-pass-1' }, { 'X-Forwarded-For': '203.0.113.9' });
      assert.equal(r.status, 401);
    } finally {
      await ctx.stop();
    }
  });

  it('without trustProxy a forged X-Forwarded-For does not bypass the per-IP limit', async () => {
    const ctx = await startApp({ trustProxy: 0, limits: { loginPerIp: 2, loginPerId: 100 } });
    try {
      const codes = [];
      for (let i = 1; i <= 4; i++) {
        codes.push(
          (await post(ctx.base, '/auth/login', { id: `x${i}_user`, password: 'guess-123456' }, { 'X-Forwarded-For': `198.51.100.${i}` }))
            .status
        );
      }
      assert.deepEqual(codes, [401, 401, 429, 429]);
    } finally {
      await ctx.stop();
    }
  });

  it('a successful login resets the ID counter but not the IP counter', async () => {
    const ctx = await startApp({ limits: { loginPerIp: 6, loginPerId: 2 } });
    try {
      await post(ctx.base, '/auth/register', { id: 'reset_me', password: 'Reset-Pass-1' });
      assert.equal((await post(ctx.base, '/auth/login', { id: 'reset_me', password: 'nope-nope-1' })).status, 401);
      assert.equal((await post(ctx.base, '/auth/login', { id: 'reset_me', password: 'Reset-Pass-1' })).status, 200);
      assert.equal((await post(ctx.base, '/auth/login', { id: 'reset_me', password: 'nope-nope-1' })).status, 401);
      assert.equal((await post(ctx.base, '/auth/login', { id: 'reset_me', password: 'Reset-Pass-1' })).status, 200);
    } finally {
      await ctx.stop();
    }
  });

  it('register is rate limited per IP', async () => {
    const ctx = await startApp({ limits: { registerPerIp: 2 } });
    try {
      const codes = [];
      for (let i = 0; i < 3; i++) {
        codes.push((await post(ctx.base, '/auth/register', { id: `reg_${i}`, password: 'Reg-Pass-123' })).status);
      }
      assert.deepEqual(codes, [201, 201, 429]);
    } finally {
      await ctx.stop();
    }
  });
});

describe('rate_limiter unit', () => {
  it('clientIp honours trusted hops only', () => {
    const req = (xff, remote = '10.0.0.5') => ({ headers: xff ? { 'x-forwarded-for': xff } : {}, socket: { remoteAddress: remote } });
    assert.equal(clientIp(req('1.1.1.1'), 0), '10.0.0.5');
    assert.equal(clientIp(req('6.6.6.6, 1.1.1.1'), 1), '1.1.1.1'); // spoofed left entry ignored
    assert.equal(clientIp(req('6.6.6.6, 1.1.1.1, 172.16.0.2'), 2), '1.1.1.1');
    assert.equal(clientIp(req('not-an-ip'), 1), '10.0.0.5');
    assert.equal(clientIp(req(null, '::ffff:127.0.0.1'), 0), '127.0.0.1');
  });

  it('fixed window in SQLite: counts, expires, resets, survives reopen, is purged', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-rl-'));
    const dbPath = path.join(dir, 'test.db');
    let store = createStore({ dbPath });
    try {
      assert.deepEqual([1, 2, 3].map(() => store.hitLimit('k', 100, 0)), [1, 2, 3]);
      assert.equal(store.hitLimit('other', 100, 0), 1, 'keys are independent');
      assert.equal(store.hitLimit('k', 100, 100), 1, 'a new window starts at 1');
      store.resetLimit('k');
      assert.equal(store.hitLimit('k', 100, 150), 1);
      store.close();
      store = createStore({ dbPath });
      assert.equal(store.hitLimit('k', 100, 160), 2, 'a restart keeps the count');
      assert.equal(store.purgeExpiredLimits(10_000), 2, 'sweep drops both expired rows');

      const rl = createRateLimiter({ store, name: 'unit', windowMs: 60_000, max: 2, keyOf: (k) => `h(${k})` });
      assert.deepEqual([1, 2, 3].map(() => rl.exceeded('ip')), [false, false, true]);
      rl.reset('ip');
      assert.equal(rl.exceeded('ip'), false);
      assert.throws(() => createRateLimiter({ store, name: 'Bad Name', windowMs: 1, max: 1 }));
    } finally {
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('semaphore caps concurrency and rejects when the queue is full', async () => {
    const sem = createSemaphore({ concurrency: 1, maxQueue: 1 });
    let peak = 0;
    let running = 0;
    const job = () =>
      sem.run(async () => {
        running++;
        peak = Math.max(peak, running);
        await new Promise((r) => setTimeout(r, 10));
        running--;
        return 'ok';
      });
    const results = await Promise.allSettled([job(), job(), job()]);
    assert.equal(peak, 1);
    assert.equal(results.filter((r) => r.status === 'rejected' && r.reason.code === 'BUSY').length, 1);
  });
});
