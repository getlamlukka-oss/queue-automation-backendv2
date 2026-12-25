'use strict';

// Full-stack tests for the Game Companion Platform.
// Written against docs/CONTRACTS.md. Each suite gets its own temporary
// SQLite database outside the repo, removed in after().

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const req = (rel) => require(path.join(ROOT, rel));

// ---------------------------------------------------------------- helpers

function makeLogger() {
  const lines = [];
  const record = (level) => (...args) => {
    lines.push(
      `${level} ` +
        args
          .map((a) => {
            if (typeof a === 'string') return a;
            if (a instanceof Error) return `${a.message} ${a.stack || ''}`;
            try {
              return JSON.stringify(a);
            } catch {
              return String(a);
            }
          })
          .join(' ')
    );
  };
  return {
    lines,
    info: record('info'),
    warn: record('warn'),
    error: record('error'),
    debug: record('debug'),
    log: record('log'),
  };
}

async function startApp(extra = {}) {
  const { createServer } = req('server');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-'));
  const dbPath = path.join(dir, 'test.db');
  const logger = makeLogger();
  const app = createServer({
    dbPath,
    sessionSecret: 'test-secret',
    nodeEnv: 'test',
    schedulerIntervalMs: 60000,
    webhookUrl: undefined,
    logger,
    ...extra,
  });
  const { port } = await app.listen(0);
  const base = `http://127.0.0.1:${port}`;
  return {
    app,
    dir,
    dbPath,
    logger,
    base,
    async stop() {
      try {
        await app.close();
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  };
}

function sidCookie(res) {
  const list = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  for (const c of list) {
    const first = c.split(';')[0].trim();
    if (first.startsWith('sid=') && first.length > 'sid='.length) return first;
  }
  return null;
}

function setCookieLines(res) {
  return typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
}

async function postJson(base, pathname, body, cookie) {
  const headers = { 'Content-Type': 'application/json' };
  if (cookie) headers.Cookie = cookie;
  return fetch(base + pathname, {
    method: 'POST',
    headers,
    body: JSON.stringify(body === undefined ? {} : body),
    redirect: 'manual',
  });
}

async function getWith(base, pathname, cookie) {
  const headers = {};
  if (cookie) headers.Cookie = cookie;
  return fetch(base + pathname, { headers, redirect: 'manual' });
}

async function registerAndLogin(base, id, password) {
  const r = await postJson(base, '/auth/register', { id, password });
  assert.equal(r.status, 201, `register ${id}`);
  await r.text();
  const l = await postJson(base, '/auth/login', { id, password });
  assert.equal(l.status, 200, `login ${id}`);
  const body = await l.json();
  const cookie = sidCookie(l);
  assert.ok(cookie, 'login must set sid cookie');
  return { owner: body.owner, cookie };
}

function openDbReadOnly(dbPath) {
  const { DatabaseSync } = require('node:sqlite');
  return new DatabaseSync(dbPath, { readOnly: true });
}

const isoIn = (ms) => new Date(Date.now() + ms).toISOString();

// ---------------------------------------------------------------- Test 1

describe('Test 1: ID + password auth, session cookie, logout', () => {
  let ctx;
  const id = 'player_one';
  const password = 'S3cret-Passw0rd!';
  let cookie;

  before(async () => {
    ctx = await startApp();
  });
  after(async () => {
    if (ctx) await ctx.stop();
  });

  it('registers a new user -> 201 {status:"OK", owner}', async () => {
    const res = await postJson(ctx.base, '/auth/register', { id, password });
    assert.equal(res.status, 201);
    const body = await res.json();
    assert.equal(body.status, 'OK');
    assert.equal(body.owner, id);
  });

  it('rejects duplicate registration -> 409', async () => {
    const res = await postJson(ctx.base, '/auth/register', { id, password });
    assert.equal(res.status, 409);
    await res.text();
  });

  it('rejects non-JSON content-type -> 415', async () => {
    const res = await fetch(ctx.base + '/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: `id=${id}&password=${password}`,
    });
    assert.equal(res.status, 415);
    await res.text();
  });

  it('never stores the plaintext password (salt:hash)', () => {
    const db = openDbReadOnly(ctx.dbPath);
    try {
      const rows = db.prepare('SELECT * FROM users').all();
      const row = rows.find((r) => Object.values(r).includes(id));
      assert.ok(row, 'user row exists');
      assert.equal(typeof row.password_hash, 'string');
      assert.match(row.password_hash, /^[0-9a-f]{32}:[0-9a-f]+$/);
      assert.ok(!row.password_hash.includes(password));
      for (const v of Object.values(row)) {
        if (typeof v === 'string') assert.ok(!v.includes(password), 'no column holds plaintext');
      }
    } finally {
      db.close();
    }
  });

  it('logs in -> 200 + HttpOnly SameSite=Lax Path=/ cookie, no Secure in test', async () => {
    const res = await postJson(ctx.base, '/auth/login', { id, password });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'OK');
    assert.equal(body.owner, id);
    const line = setCookieLines(res).find((c) => c.startsWith('sid='));
    assert.ok(line, 'Set-Cookie sid present');
    assert.match(line, /;\s*HttpOnly/i);
    assert.match(line, /;\s*SameSite=Lax/i);
    assert.match(line, /;\s*Path=\//i);
    assert.doesNotMatch(line, /;\s*Secure/i);
    cookie = sidCookie(res);
    assert.ok(cookie);
  });

  it('rejects wrong password -> 401 without a session cookie', async () => {
    const res = await postJson(ctx.base, '/auth/login', { id, password: 'wrong-password' });
    assert.equal(res.status, 401);
    await res.text();
    assert.equal(sidCookie(res), null);
  });

  it('authenticated GET /api/alerts -> 200 {alerts:[]}', async () => {
    const res = await getWith(ctx.base, '/api/alerts', cookie);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body.alerts));
  });

  it('logout -> 200 {status:"OK"}, cookie cleared, session revoked server-side', async () => {
    const res = await postJson(ctx.base, '/auth/logout', {}, cookie);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'OK');
    const line = setCookieLines(res).find((c) => c.startsWith('sid='));
    assert.ok(line, 'logout sends Set-Cookie sid');
    assert.match(line, /Max-Age=0/i);

    const after = await getWith(ctx.base, '/api/alerts', cookie);
    assert.equal(after.status, 401);
    await after.text();
  });
});

// ---------------------------------------------------------------- Test 2

describe('Test 2: /auth/callback token handling', () => {
  let ctx;
  let user;

  before(async () => {
    ctx = await startApp();
    user = await registerAndLogin(ctx.base, 'cb_user', 'Callback-Pass-123');
  });
  after(async () => {
    if (ctx) await ctx.stop();
  });

  it('rejects ?access_token= in the query string -> 400 (no cookie)', async () => {
    const res = await postJson(ctx.base, '/auth/callback?access_token=SECRET123', {});
    assert.equal(res.status, 400);
    await res.text();
  });

  it('rejects ?access_token= in the query string -> 400 (with cookie)', async () => {
    const res = await postJson(
      ctx.base,
      '/auth/callback?state=s1&access_token=SECRET123',
      { access_token: 'tok-abc', state: 's1' },
      user.cookie
    );
    assert.equal(res.status, 400);
    await res.text();
  });

  it('never logs the raw query token or URL', () => {
    const all = ctx.logger.lines.join('\n');
    assert.ok(!all.includes('SECRET123'), 'token leaked to logs');
    assert.ok(!all.includes('access_token='), 'raw query URL leaked to logs');
  });

  it('stores JSON {access_token,state} as a "ref:" pointer -> 200 {status, pointer_id}', async () => {
    const res = await postJson(ctx.base, '/auth/callback', { access_token: 'tok-abc', state: 's1' }, user.cookie);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'OK');
    assert.ok(body.pointer_id, 'pointer_id returned');
    assert.ok(!JSON.stringify(body).includes('tok-abc'));

    const row = ctx.app.store.getPointer(user.owner, body.pointer_id);
    assert.ok(row, 'pointer stored for owner');
    assert.ok(row.ref.startsWith('ref:'));
    assert.ok(!row.ref.includes('tok-abc'));
    assert.ok(!JSON.stringify(row).includes('tok-abc'));
  });

  it('JSON callback without a session -> 401', async () => {
    const res = await postJson(ctx.base, '/auth/callback', { access_token: 'tok-abc', state: 's1' });
    assert.equal(res.status, 401);
    await res.text();
  });
});

// ---------------------------------------------------------------- Test 3

describe('Test 3: cross-owner isolation and pointer purging', () => {
  let ctx;
  let A;
  let B;

  before(async () => {
    ctx = await startApp();
    A = await registerAndLogin(ctx.base, 'owner_a', 'Owner-A-Pass-1');
    B = await registerAndLogin(ctx.base, 'owner_b', 'Owner-B-Pass-1');
  });
  after(async () => {
    if (ctx) await ctx.stop();
  });

  it('unauthenticated POST /api/inquiries -> 401', async () => {
    const res = await postJson(ctx.base, '/api/inquiries', { question: 'anything' });
    assert.equal(res.status, 401);
    const body = await res.json();
    assert.equal(body.error, 'unauthorized');
  });

  it('owner B cannot read owner A inquiry (404); A can (200)', async () => {
    const question = 'Owner A private question about the boss raid';
    const created = await postJson(ctx.base, '/api/inquiries', { question }, A.cookie);
    assert.equal(created.status, 200);
    const rec = await created.json();
    assert.ok(rec.id);
    assert.equal(rec.question, question);
    for (const k of ['suggested_answer', 'confidence', 'status']) assert.ok(k in rec, `has ${k}`);

    const asB = await getWith(ctx.base, `/api/inquiries/${encodeURIComponent(rec.id)}`, B.cookie);
    assert.equal(asB.status, 404);
    await asB.text();

    const asA = await getWith(ctx.base, `/api/inquiries/${encodeURIComponent(rec.id)}`, A.cookie);
    assert.equal(asA.status, 200);
    const got = await asA.json();
    assert.equal(got.id, rec.id);
    assert.equal(got.question, question);
  });

  it('owner B cannot see owner A pointers', () => {
    const { id } = ctx.app.store.savePointer(A.owner, {
      ref: 'ref:aaa',
      state: 'x',
      consentExpires: isoIn(60 * 60 * 1000),
    });
    assert.ok(id);
    assert.ok(ctx.app.store.getPointer(A.owner, id), 'A sees own pointer');
    assert.equal(ctx.app.store.getPointer(B.owner, id), null);
    const listB = ctx.app.store.listPointers(B.owner);
    assert.ok(Array.isArray(listB));
    assert.ok(!listB.some((p) => p.id === id || p.owner === A.owner));
  });

  it('expired pointers are purged on read', () => {
    const { id } = ctx.app.store.savePointer(A.owner, {
      ref: 'ref:old',
      state: 'y',
      consentExpires: isoIn(-60 * 1000),
    });
    const listA = ctx.app.store.listPointers(A.owner);
    assert.ok(!listA.some((p) => p.id === id), 'expired pointer not listed');
    assert.equal(ctx.app.store.getPointer(A.owner, id), null);

    const db = openDbReadOnly(ctx.dbPath);
    try {
      const row = db.prepare('SELECT id FROM pointers WHERE id = ?').get(id);
      assert.equal(row, undefined, 'expired row deleted from table');
    } finally {
      db.close();
    }
  });

  it('purgeExpiredPointers() sweeps and returns a count', () => {
    ctx.app.store.savePointer(B.owner, { ref: 'ref:stale', state: 'z', consentExpires: isoIn(-1000) });
    const n = ctx.app.store.purgeExpiredPointers();
    assert.equal(typeof n, 'number');
    assert.ok(n >= 1);
    assert.equal(ctx.app.store.purgeExpiredPointers(), 0);
  });

  it('savePointer rejects a non-"ref:" value with code INVALID_POINTER', () => {
    assert.throws(
      () => ctx.app.store.savePointer(A.owner, { ref: 'raw-token', state: 'x', consentExpires: isoIn(60000) }),
      (err) => err && err.code === 'INVALID_POINTER'
    );
  });
});

// ---------------------------------------------------------------- Test 4

describe('Test 4: trivia cache, scheduler, webhook notifier, HUD', () => {
  describe('quiz answer cache', () => {
    let cache;
    let FALLBACK_MESSAGE;
    before(() => {
      const mod = req('src/workers/quiz_answer_cache');
      FALLBACK_MESSAGE = mod.FALLBACK_MESSAGE;
      cache = mod.createQuizCache({
        entries: [{ question: 'What is the max level?', answer: '30', aliases: ['max level'] }],
      });
    });

    it('exact match -> confidence 1', () => {
      const r = cache.lookup('What is the max level?');
      assert.equal(r.matched, true);
      assert.equal(r.match_type, 'exact');
      assert.equal(r.confidence, 1);
      assert.equal(r.answer, '30');
    });

    it('fuzzy match -> 0 < confidence < 1', () => {
      const r = cache.lookup('what is max level in game');
      assert.equal(r.matched, true);
      assert.equal(r.match_type, 'fuzzy');
      assert.ok(r.confidence > 0 && r.confidence < 1, `confidence ${r.confidence}`);
      assert.equal(r.answer, '30');
    });

    it('miss -> match_type none with FALLBACK_MESSAGE', () => {
      const r = cache.lookup('completely unrelated words xyz');
      assert.equal(r.matched, false);
      assert.equal(r.match_type, 'none');
      assert.equal(typeof FALLBACK_MESSAGE, 'string');
      assert.equal(r.answer, FALLBACK_MESSAGE);
    });
  });

  describe('time window scheduler', () => {
    const fixedNow = Date.parse('2026-12-25T12:00:00.000Z');
    const iso = (ms) => new Date(fixedNow + ms).toISOString();
    let scheduler;
    const alerts = [];

    before(() => {
      const { createScheduler } = req('src/queue/time_window_scheduler');
      scheduler = createScheduler({
        windows: [
          { id: 'w1', title: 'Quiz', type: 'quiz', start: iso(-60 * 1000), end: iso(10 * 60 * 1000) },
          { id: 'w2', title: 'Reward', type: 'reward', start: iso(5 * 60 * 1000), end: iso(20 * 60 * 1000) },
        ],
        intervalMs: 60000,
        now: () => fixedNow,
        onAlert: (a) => alerts.push(a),
      });
    });
    after(() => {
      if (scheduler) scheduler.stop();
    });

    it('check() marks active and upcoming windows', () => {
      const out = scheduler.check();
      assert.ok(Array.isArray(out));
      const w1 = out.find((a) => a.id === 'w1');
      const w2 = out.find((a) => a.id === 'w2');
      assert.ok(w1 && w2);
      assert.equal(w1.window_status, 'active');
      assert.equal(w2.window_status, 'upcoming');
      for (const a of out) {
        for (const k of ['id', 'title', 'window_status', 'expires_at']) assert.ok(k in a, `alert has ${k}`);
        assert.ok(!Number.isNaN(Date.parse(a.expires_at)), 'expires_at is ISO');
      }
      assert.equal(alerts.length, 2);
      assert.deepEqual(scheduler.getAlerts().map((a) => a.id).sort(), ['w1', 'w2']);
    });

    it('second check() with no transition emits no new alerts', () => {
      scheduler.check();
      assert.equal(alerts.length, 2);
    });

    it('start()/stop() are idempotent and toggle isRunning()', () => {
      assert.equal(scheduler.isRunning(), false);
      scheduler.start();
      scheduler.start();
      assert.equal(scheduler.isRunning(), true);
      scheduler.stop();
      scheduler.stop();
      assert.equal(scheduler.isRunning(), false);
      assert.equal(alerts.length, 2, 'no duplicate alerts from start()');
    });
  });

  describe('webhook notifier', () => {
    let createWebhookNotifier;
    let redact;
    const quiet = { info() {}, warn() {}, error() {}, debug() {}, log() {} };
    const resp = (status) => ({
      status,
      ok: status >= 200 && status < 300,
      text: async () => '',
      json: async () => ({}),
    });

    before(() => {
      ({ createWebhookNotifier, redact } = req('src/workers/webhook_notifier'));
    });

    it('retries 5xx then delivers (attempts 3)', async () => {
      const seq = [503, 503, 200];
      let calls = 0;
      const n = createWebhookNotifier({
        url: 'https://hooks.example.test/x',
        fetchImpl: async () => resp(seq[calls++]),
        logger: quiet,
        sleep: async () => {},
      });
      const r = await n.notify({ type: 'test' });
      assert.equal(r.delivered, true);
      assert.equal(r.attempts, 3);
      assert.equal(calls, 3);
    });

    it('gives up after 3 attempts on persistent 500', async () => {
      let calls = 0;
      const n = createWebhookNotifier({
        url: 'https://hooks.example.test/x',
        fetchImpl: async () => {
          calls++;
          return resp(500);
        },
        logger: quiet,
        sleep: async () => {},
      });
      const r = await n.notify({ type: 'test' });
      assert.equal(r.delivered, false);
      assert.equal(r.attempts, 3);
      assert.equal(calls, 3);
    });

    it('skips without a url and never throws', async () => {
      const n = createWebhookNotifier({ url: undefined, logger: quiet, sleep: async () => {} });
      const r = await n.notify({ type: 'test' });
      assert.equal(r.skipped, true);
      assert.equal(r.delivered, false);
    });

    it('redact() removes token / pointer / bearer values', () => {
      const input = { access_token: 'x', nested: { pointer: 'ref:abc' }, note: 'Bearer abc' };
      const out = redact(input);
      const s = JSON.stringify(out);
      assert.ok(!s.includes('"x"'));
      assert.ok(!s.includes('ref:abc'));
      assert.ok(!s.includes('Bearer abc'));
      assert.equal(input.access_token, 'x', 'input not mutated');
    });
  });

  describe('HTTP: trivia answers, alerts, HUD, health', () => {
    let ctx;
    let user;
    const fixedNow = Date.now();

    before(async () => {
      ctx = await startApp({
        now: () => fixedNow,
        windows: [
          {
            id: 'hw1',
            title: 'Live Quiz',
            type: 'quiz',
            start: new Date(fixedNow - 60000).toISOString(),
            end: new Date(fixedNow + 600000).toISOString(),
          },
        ],
      });
      user = await registerAndLogin(ctx.base, 'trivia_user', 'Trivia-Pass-123');
    });
    after(async () => {
      if (ctx) await ctx.stop();
    });

    it('POST /api/inquiries with a cached question -> confidence 1', async () => {
      const entries = JSON.parse(fs.readFileSync(path.join(ROOT, 'json', 'quiz_cache.json'), 'utf8'));
      assert.ok(Array.isArray(entries) && entries.length > 0);
      const question = entries[0].question;
      const res = await postJson(ctx.base, '/api/inquiries', { question }, user.cookie);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.ok(body.id);
      assert.equal(body.question, question);
      assert.equal(body.confidence, 1);
      assert.equal(body.suggested_answer, entries[0].answer);
      assert.equal(body.status, 'answered');
    });

    it('POST /api/inquiries with a fuzzy-only match -> pending_review, never answered', async () => {
      const res = await postJson(ctx.base, '/api/inquiries', { question: 'what is max level in game' }, user.cookie);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.ok(body.confidence > 0 && body.confidence < 1, `confidence ${body.confidence}`);
      assert.equal(body.status, 'pending_review');
    });

    it('POST /api/inquiries with an opposite-word question -> pending_review, not the wrong answer', async () => {
      const res = await postJson(ctx.base, '/api/inquiries', { question: 'first boss of the dragon cave' }, user.cookie);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.status, 'pending_review');
      assert.ok(!String(body.suggested_answer).includes('Inferno Drake'), 'must not suggest the last boss');
    });

    it('GET /api/alerts returns well-formed alerts', async () => {
      const res = await getWith(ctx.base, '/api/alerts', user.cookie);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.ok(Array.isArray(body.alerts));
      for (const a of body.alerts) {
        for (const k of ['id', 'title', 'window_status', 'expires_at']) assert.ok(k in a, `alert has ${k}`);
        assert.ok(['active', 'upcoming'].includes(a.window_status));
      }
    });

    it('GET / serves the HUD with all component markers', async () => {
      const res = await fetch(ctx.base + '/');
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type') || '', /text\/html/);
      const html = await res.text();
      assert.ok(html.includes('คู่มือการใช้งาน • 4 ขั้นตอน'));
      assert.ok(html.includes('ไปใช้งานเลย →'));
      for (const c of ['onboarding', 'auth', 'trivia', 'alerts', 'checklist']) {
        assert.ok(html.includes(`data-component="${c}"`), `marker ${c}`);
      }
    });

    it('HUD keeps trivia search disabled until login and never sends it unauthenticated', async () => {
      const html = await (await fetch(ctx.base + '/')).text();
      const input = /<input[^>]*id="triviaInput"[^>]*>/.exec(html);
      assert.ok(input, 'trivia input present');
      assert.match(input[0], /\sdisabled(\s|>|=)/, 'trivia input disabled by default');
      const btn = /<button[^>]*id="triviaSubmit"[^>]*>/.exec(html);
      assert.ok(btn, 'trivia submit present');
      assert.match(btn[0], /\sdisabled(\s|>|=)/, 'trivia submit disabled by default');
      // ask() must bail out before calling /api/inquiries when not logged in.
      const askFn = /function ask\(question\) \{([\s\S]*?)\n  \}\n/.exec(html);
      assert.ok(askFn, 'ask() found');
      const guardAt = askFn[1].indexOf('if (!state.loggedIn)');
      const fetchAt = askFn[1].indexOf("'/api/inquiries'");
      assert.ok(guardAt !== -1 && fetchAt !== -1 && guardAt < fetchAt, 'auth guard precedes inquiry request');
      assert.ok(html.includes('setTriviaEnabled(true)') && html.includes('setTriviaEnabled(false)'));
    });

    it('HUD maps every inquiry status the server can return to a Thai label', async () => {
      const html = await (await fetch(ctx.base + '/')).text();
      const m = /var INQUIRY_STATUS_LABELS = (\{[^}]*\});/.exec(html);
      assert.ok(m, 'status label map present');
      const labels = JSON.parse(m[1]);
      const src = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
      const used = /status:[^,\n]*\?\s*'([a-z_]+)'\s*:\s*'([a-z_]+)'/.exec(src);
      assert.ok(used, 'server status values found');
      for (const s of [used[1], used[2], 'open']) {
        assert.equal(typeof labels[s], 'string', `label for ${s}`);
        assert.match(labels[s], /[\u0E00-\u0E7F]/, `Thai label for ${s}`);
      }
      assert.ok(!html.includes("'badge badge-status', String(rec.status)"), 'no raw status badge');
    });

    it('GET /health -> 200 {status:"healthy", db:"connected"}', async () => {
      const res = await fetch(ctx.base + '/health');
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.status, 'healthy');
      assert.equal(body.db, 'connected');
    });
  });
});

// ---------------------------------------------------------------- Test 5

// Paths in server.js that Tests 1-4 never hit: body parsing errors, unknown
// routes, bad sessions, callback input validation, response headers.

function rawRequest(base, { method = 'GET', path: p = '/', headers = {}, chunks = [] } = {}) {
  const http = require('node:http');
  const { hostname, port } = new URL(base);
  return new Promise((resolve, reject) => {
    const r = http.request({ hostname, port, method, path: p, headers }, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    r.on('error', reject);
    for (const c of chunks) r.write(c);
    r.end();
  });
}

describe('Test 5: uncovered HTTP paths', () => {
  let ctx;
  let user;

  before(async () => {
    ctx = await startApp();
    user = await registerAndLogin(ctx.base, 'cov_user', 'Cov3rage-Pass!');
  });
  after(async () => {
    if (ctx) await ctx.stop();
  });

  describe('request body parsing', () => {
    it('malformed JSON -> 400 invalid_json', async () => {
      const res = await fetch(ctx.base + '/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{"id":',
      });
      assert.equal(res.status, 400);
      assert.deepEqual(await res.json(), { error: 'invalid_json' });
    });

    it('JSON array or primitive body -> 400 invalid_json', async () => {
      for (const body of ['[1,2]', '"text"', 'null']) {
        const res = await fetch(ctx.base + '/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body,
        });
        assert.equal(res.status, 400, `body ${body}`);
        assert.equal((await res.json()).error, 'invalid_json');
      }
    });

    it('body over 16 KB with Content-Length -> 413', async () => {
      const res = await postJson(ctx.base, '/auth/login', { id: 'x', password: 'y'.repeat(17 * 1024) });
      assert.equal(res.status, 413);
      assert.equal((await res.json()).error, 'payload_too_large');
    });

    it('chunked body over 16 KB (no Content-Length) -> 413', async () => {
      const res = await rawRequest(ctx.base, {
        method: 'POST',
        path: '/auth/login',
        headers: { 'Content-Type': 'application/json', 'Transfer-Encoding': 'chunked' },
        chunks: ['{"id":"x","password":"', 'y'.repeat(17 * 1024), '"}'],
      });
      assert.equal(res.status, 413);
      assert.equal(JSON.parse(res.body).error, 'payload_too_large');
    });

    it('unparseable request target -> 400 bad_request', async () => {
      const res = await rawRequest(ctx.base, { path: '//' });
      assert.equal(res.status, 400);
      assert.equal(JSON.parse(res.body).error, 'bad_request');
    });
  });

  describe('auth input and sessions', () => {
    it('register with invalid id or short password -> 400 invalid_input', async () => {
      for (const body of [{ id: 'ab', password: 'LongEnough1' }, { id: 'ok_id', password: 'short' }, {}]) {
        const res = await postJson(ctx.base, '/auth/register', body);
        assert.equal(res.status, 400, JSON.stringify(body));
        assert.equal((await res.json()).error, 'invalid_input');
      }
    });

    it('login with missing or non-string fields -> 400 invalid_input', async () => {
      for (const body of [{}, { id: 'cov_user' }, { id: 1, password: 'x' }]) {
        const res = await postJson(ctx.base, '/auth/login', body);
        assert.equal(res.status, 400, JSON.stringify(body));
        assert.equal((await res.json()).error, 'invalid_input');
      }
    });

    it('login for an unknown user -> 401 invalid_credentials, no cookie', async () => {
      const res = await postJson(ctx.base, '/auth/login', { id: 'nobody_here', password: 'Whatever-123' });
      assert.equal(res.status, 401);
      assert.equal((await res.json()).error, 'invalid_credentials');
      assert.equal(sidCookie(res), null);
    });

    it('forged session cookie -> 401 unauthorized', async () => {
      const res = await getWith(ctx.base, '/api/alerts', 'sid=' + 'a'.repeat(64));
      assert.equal(res.status, 401);
      assert.deepEqual(await res.json(), { error: 'unauthorized' });
    });

    it('expired session -> 401 unauthorized', async () => {
      const token = ctx.app.store.createSession(user.owner, 1);
      await new Promise((r) => setTimeout(r, 10));
      const res = await getWith(ctx.base, '/api/alerts', `sid=${token}`);
      assert.equal(res.status, 401);
      await res.text();
    });

    it('duplicate sid cookies: the first one wins', async () => {
      const bad = await getWith(ctx.base, '/api/alerts', `sid=bogus; ${user.cookie}`);
      assert.equal(bad.status, 401);
      await bad.text();
      const good = await getWith(ctx.base, '/api/alerts', `${user.cookie}; sid=bogus`);
      assert.equal(good.status, 200);
      await good.text();
    });

    it('logout without a cookie -> 200 and clears the cookie', async () => {
      const res = await postJson(ctx.base, '/auth/logout', {});
      assert.equal(res.status, 200);
      assert.equal((await res.json()).status, 'OK');
      const line = setCookieLines(res).find((c) => c.startsWith('sid='));
      assert.ok(line && /Max-Age=0/.test(line), 'sid cleared with Max-Age=0');
    });
  });

  describe('/auth/callback validation', () => {
    it('refresh_token or id_token in the query string -> 400 before auth', async () => {
      for (const k of ['refresh_token', 'id_token']) {
        const res = await postJson(ctx.base, `/auth/callback?${k}=leak-me`, {});
        assert.equal(res.status, 400, k);
        assert.equal((await res.json()).error, 'token_in_query_string_forbidden');
      }
      assert.ok(!ctx.logger.lines.some((l) => l.includes('leak-me')), 'query value never logged');
    });

    it('missing, empty or oversized access_token -> 400 invalid_access_token', async () => {
      for (const body of [{}, { access_token: '' }, { access_token: 'x'.repeat(4097) }, { access_token: 7 }]) {
        const res = await postJson(ctx.base, '/auth/callback', body, user.cookie);
        assert.equal(res.status, 400);
        assert.equal((await res.json()).error, 'invalid_access_token');
      }
    });

    it('non-string or oversized state -> 400 invalid_state', async () => {
      for (const state of [123, 'x'.repeat(257)]) {
        const res = await postJson(ctx.base, '/auth/callback', { access_token: 'tok', state }, user.cookie);
        assert.equal(res.status, 400);
        assert.equal((await res.json()).error, 'invalid_state');
      }
    });

    it('the same token always maps to the same HMAC pointer', async () => {
      const ids = [];
      for (let i = 0; i < 2; i++) {
        const res = await postJson(ctx.base, '/auth/callback', { access_token: 'same-token' }, user.cookie);
        assert.equal(res.status, 200);
        ids.push((await res.json()).pointer_id);
      }
      const refs = ids.map((id) => ctx.app.store.getPointer(user.owner, id).ref);
      assert.equal(refs[0], refs[1]);
      assert.match(refs[0], /^ref:[0-9a-f]{64}$/);
    });

    it(
      'an access_token that starts with "ref:" is still HMACed, never stored raw',
      { todo: 'BUG: pointerFromToken() stores tokens starting with "ref:" as-is (server.js)' },
      async () => {
        const raw = 'ref:client-supplied-value';
        const res = await postJson(ctx.base, '/auth/callback', { access_token: raw }, user.cookie);
        assert.equal(res.status, 200);
        const { pointer_id: id } = await res.json();
        assert.notEqual(ctx.app.store.getPointer(user.owner, id).ref, raw);
      }
    );
  });

  describe('inquiries and alerts edge cases', () => {
    it('invalid question -> 400 invalid_question', async () => {
      for (const question of ['', '   ', 'q'.repeat(501), 42, undefined]) {
        const res = await postJson(ctx.base, '/api/inquiries', { question }, user.cookie);
        assert.equal(res.status, 400, `question ${JSON.stringify(question)}`);
        assert.equal((await res.json()).error, 'invalid_question');
      }
    });

    it('cache miss -> pending_review with the fallback message, readable via GET', async () => {
      const { FALLBACK_MESSAGE } = req('src/workers/quiz_answer_cache');
      const res = await postJson(ctx.base, '/api/inquiries', { question: '  zzqx unknown thing  ' }, user.cookie);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.status, 'pending_review');
      assert.equal(body.question, 'zzqx unknown thing', 'question is trimmed');
      assert.equal(body.suggested_answer, FALLBACK_MESSAGE);
      const get = await getWith(ctx.base, `/api/inquiries/${body.id}`, user.cookie);
      assert.equal(get.status, 200);
      const rec = await get.json();
      assert.equal(rec.id, body.id);
      assert.equal(rec.owner, user.owner);
      assert.equal(rec.status, 'pending_review');
    });

    it('GET /api/inquiries/:id unauthenticated -> 401, unknown id -> 404', async () => {
      const unauth = await getWith(ctx.base, '/api/inquiries/00000000-0000-0000-0000-000000000000');
      assert.equal(unauth.status, 401);
      await unauth.text();
      const missing = await getWith(ctx.base, '/api/inquiries/00000000-0000-0000-0000-000000000000', user.cookie);
      assert.equal(missing.status, 404);
      assert.equal((await missing.json()).error, 'not_found');
    });

    it('GET /api/alerts unauthenticated -> 401', async () => {
      const res = await getWith(ctx.base, '/api/alerts');
      assert.equal(res.status, 401);
      await res.text();
    });

    it('user alerts from the store are merged into GET /api/alerts', async () => {
      ctx.app.store.createAlert(user.owner, {
        title: 'my reminder',
        windowStatus: 'upcoming',
        expiresAt: isoIn(60 * 60 * 1000),
      });
      const res = await getWith(ctx.base, '/api/alerts', user.cookie);
      const { alerts } = await res.json();
      assert.ok(alerts.some((a) => a.title === 'my reminder' && a.window_status === 'upcoming'));
    });
  });

  describe('routing and headers', () => {
    it('unknown path, wrong method and bad id shape -> 404 not_found', async () => {
      const cases = [
        ['GET', '/nope'],
        ['GET', '/auth/login'],
        ['PUT', '/api/inquiries'],
        ['DELETE', '/health'],
        ['GET', '/api/inquiries/bad$id'],
      ];
      for (const [method, p] of cases) {
        const res = await fetch(ctx.base + p, { method, headers: { Cookie: user.cookie } });
        assert.equal(res.status, 404, `${method} ${p}`);
        assert.equal((await res.json()).error, 'not_found');
      }
    });

    it('JSON responses carry security headers and Cache-Control: no-store', async () => {
      const res = await fetch(ctx.base + '/health');
      await res.text();
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
      assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(res.headers.get('cache-control'), 'no-store');
      assert.match(res.headers.get('content-type') || '', /application\/json/);
    });

    it('GET /index.html serves the HUD with a strict CSP', async () => {
      const res = await fetch(ctx.base + '/index.html');
      assert.equal(res.status, 200);
      const html = await res.text();
      assert.ok(html.includes('data-component="trivia"'));
      const csp = res.headers.get('content-security-policy') || '';
      assert.match(csp, /default-src 'none'/);
      assert.match(csp, /frame-ancestors 'none'/);
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
    });

    it('429 responses carry Retry-After', async () => {
      const app = await startApp({ limits: { loginPerIp: 1 } });
      try {
        const body = { id: 'nobody_x', password: 'Whatever-123' };
        await (await postJson(app.base, '/auth/login', body)).text();
        const res = await postJson(app.base, '/auth/login', body);
        assert.equal(res.status, 429);
        assert.equal((await res.json()).error, 'too_many_attempts');
        assert.match(res.headers.get('retry-after') || '', /^\d+$/);
      } finally {
        await app.stop();
      }
    });
  });

  describe('health', () => {
    it('GET /health -> 503 when the database ping fails', async () => {
      const app = await startApp();
      const orig = app.app.store.ping;
      app.app.store.ping = () => {
        throw new Error('db down');
      };
      try {
        const res = await fetch(app.base + '/health');
        assert.equal(res.status, 503);
        assert.deepEqual(await res.json(), { status: 'unhealthy', db: 'disconnected' });
      } finally {
        app.app.store.ping = orig;
        await app.stop();
      }
    });
  });
});
