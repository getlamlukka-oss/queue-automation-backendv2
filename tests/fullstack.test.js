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
      assert.match(row.password_hash, /^scrypt\$16384\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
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

describe('Test 5: auth limit bypasses and unread-body handling', () => {
  it("a case-variant ID has its own counter, so its login can't reset the victim's", async () => {
    const ctx = await startApp({ limits: { loginPerIp: 100, loginPerId: 2 } });
    try {
      assert.equal((await postJson(ctx.base, '/auth/register', { id: 'alice_v', password: 'Victim-Pass-1' })).status, 201);
      assert.equal((await postJson(ctx.base, '/auth/register', { id: 'ALICE_V', password: 'Attacker-Pass-1' })).status, 201);
      const codes = [];
      for (let i = 0; i < 2; i++) codes.push((await postJson(ctx.base, '/auth/login', { id: 'alice_v', password: 'wrong-pass-1' })).status);
      codes.push((await postJson(ctx.base, '/auth/login', { id: 'ALICE_V', password: 'Attacker-Pass-1' })).status);
      codes.push((await postJson(ctx.base, '/auth/login', { id: 'alice_v', password: 'wrong-pass-1' })).status);
      assert.deepEqual(codes, [401, 401, 200, 429]);
    } finally {
      await ctx.stop();
    }
  });

  it('buckets IPv6 clients by /64 for the per-IP login limit', async () => {
    const { ipBucket } = req('src/security/rate_limiter');
    assert.equal(ipBucket('2001:db8:1:2::5'), ipBucket('2001:DB8:1:2:ffff::9'));
    assert.notEqual(ipBucket('2001:db8:1:2::5'), ipBucket('2001:db8:1:3::5'));
    assert.equal(ipBucket('203.0.113.7'), '203.0.113.7');
    const ctx = await startApp({ trustProxy: 1, limits: { loginPerIp: 2, loginPerId: 100 } });
    try {
      const codes = [];
      for (let i = 1; i <= 3; i++) {
        const r = await fetch(ctx.base + '/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': `2001:db8:1:2::${i}` },
          body: JSON.stringify({ id: `v6_${i}`, password: 'guess-123456' }),
        });
        codes.push(r.status);
      }
      assert.deepEqual(codes, [401, 401, 429]);
    } finally {
      await ctx.stop();
    }
  });

  it('always HMACs the callback token, even when it already starts with "ref:"', async () => {
    const ctx = await startApp();
    try {
      const { owner, cookie } = await registerAndLogin(ctx.base, 'ref_user', 'Ref-User-Pass-1');
      assert.equal((await postJson(ctx.base, '/auth/callback', { access_token: 'ref:RAW-TOKEN' }, cookie)).status, 200);
      // Previously a long "ref:" value skipped the HMAC and hit the 512-char cap -> 500.
      assert.equal((await postJson(ctx.base, '/auth/callback', { access_token: 'ref:' + 'x'.repeat(600) }, cookie)).status, 200);
      const refs = ctx.app.store.listPointers(owner).map((p) => p.ref);
      assert.equal(refs.length, 2);
      for (const r of refs) assert.match(r, /^ref:[0-9a-f]{64}$/);
    } finally {
      await ctx.stop();
    }
  });

  it('closes the connection instead of draining a body it rejected', async () => {
    const net = require('node:net');
    const ctx = await startApp();
    try {
      const port = new URL(ctx.base).port;
      const { head, closed } = await new Promise((resolve, reject) => {
        const s = net.connect(Number(port), '127.0.0.1');
        let buf = '';
        s.on('data', (d) => (buf += d));
        s.on('error', () => {});
        s.on('close', () => resolve({ head: buf, closed: true }));
        s.write('POST /api/inquiries HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 10000000\r\n\r\n{"question":');
        setTimeout(() => { s.destroy(); reject(new Error('server kept the connection open')); }, 3000).unref();
      });
      assert.ok(closed);
      assert.match(head, /^HTTP\/1\.1 401 /);
      assert.match(head, /\r\nconnection: close\r\n/i);
    } finally {
      await ctx.stop();
    }
  });
});
