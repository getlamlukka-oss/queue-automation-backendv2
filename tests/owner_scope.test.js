'use strict';

// Owner-scope guard: owner A must never read, change or delete owner B's data.
// 1) Static check: every prepared SQL statement on an owner table binds `owner = ?`
//    (explicit allowlist only), no interpolated SQL, no DB access outside src/storage.
// 2) Behavioral checks: cross-owner read / list / delete are refused, via store and HTTP.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const STORE_FILE = path.join(ROOT, 'src', 'storage', 'sqlite_store.js');
const { createServer } = require('../server');

const silent = { info() {}, warn() {}, error() {}, log() {}, debug() {} };

const OWNER_TABLES = ['pointers', 'inquiries', 'alerts', 'sessions'];

// Statements allowed to skip `owner = ?`, with the reason. Adding one here is a review decision.
const UNSCOPED_ALLOWLIST = new Map([
  ['SELECT owner, expires_at FROM sessions WHERE token_hash = ?', 'session lookup by secret token hash'],
  ['DELETE FROM sessions WHERE token_hash = ?', 'logout / expiry by secret token hash'],
  ['DELETE FROM pointers WHERE consent_expires <= ?', 'global expiry sweep (purgeExpiredPointers)'],
  ['DELETE FROM sessions WHERE expires_at <= ?', 'global expiry sweep (purgeExpiredSessions)'],
]);

// Modules allowed to open the DB besides src/storage, with the reason.
const DB_MODULE_ALLOWLIST = new Map([
  [path.join('src', 'queue', 'fired_ledger.js'), 'scheduler_fired: global dedupe ledger, holds no owner data'],
]);

const norm = (sql) => sql.replace(/\s+/g, ' ').trim();

function preparedStatements(source) {
  const out = [];
  const re = /\.prepare\(\s*(['"`])([\s\S]*?)\1\s*\)/g;
  let m;
  while ((m = re.exec(source)) !== null) out.push({ quote: m[1], sql: m[2] });
  return out;
}

function listJs(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...listJs(full));
    else if (e.name.endsWith('.js')) out.push(full);
  }
  return out;
}

async function startApp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-own-'));
  const app = createServer({
    dbPath: path.join(dir, 'test.db'),
    sessionSecret: 'test-secret-test-secret-test-secret',
    nodeEnv: 'test',
    schedulerIntervalMs: 60000,
    logger: silent,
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

function post(base, p, body, cookie) {
  const headers = { 'Content-Type': 'application/json' };
  if (cookie) headers.Cookie = cookie;
  return fetch(base + p, { method: 'POST', headers, body: JSON.stringify(body) });
}

function get(base, p, cookie) {
  return fetch(base + p, { headers: cookie ? { Cookie: cookie } : {} });
}

async function registerAndLogin(base, id, password) {
  const r = await post(base, '/auth/register', { id, password });
  assert.equal(r.status, 201);
  await r.text();
  const l = await post(base, '/auth/login', { id, password });
  assert.equal(l.status, 200);
  const { owner } = await l.json();
  const sid = l.headers.getSetCookie().map((c) => c.split(';')[0].trim()).find((c) => c.startsWith('sid='));
  assert.ok(sid);
  return { owner, cookie: sid };
}

const isoIn = (ms) => new Date(Date.now() + ms).toISOString();

// ---------------------------------------------------------------- static guard

describe('owner scope: static SQL guard', () => {
  const source = fs.readFileSync(STORE_FILE, 'utf8');
  const stmts = preparedStatements(source);

  it('finds the prepared statements (guard is not vacuous)', () => {
    assert.ok(stmts.length >= 15, `expected >= 15 prepared statements, got ${stmts.length}`);
  });

  it('no interpolated SQL inside prepare()', () => {
    for (const { quote, sql } of stmts) {
      assert.ok(!(quote === '`' && sql.includes('${')), `interpolated SQL: ${norm(sql)}`);
    }
  });

  it('every SELECT/UPDATE/DELETE on an owner table binds owner = ? or is allowlisted', () => {
    for (const { sql } of stmts) {
      const s = norm(sql);
      if (!/^(SELECT|UPDATE|DELETE)\b/i.test(s)) continue;
      const table = OWNER_TABLES.find((t) => new RegExp(`\\b(FROM|UPDATE|JOIN)\\s+${t}\\b`, 'i').test(s));
      if (!table) continue;
      if (UNSCOPED_ALLOWLIST.has(s)) continue;
      assert.match(s, /\bWHERE\b[\s\S]*\bowner\s*=\s*\?/i, `missing owner = ? : ${s}`);
      assert.ok(!/\bOR\b/i.test(s.replace(/\(expires_at IS NULL OR expires_at > \?\)/i, '')),
        `top-level OR can bypass owner scope: ${s}`);
    }
  });

  it('no JOIN or subquery on owner tables (owner would have to be checked on both sides)', () => {
    for (const { sql } of stmts) {
      const s = norm(sql);
      assert.ok(!/\bJOIN\b/i.test(s), `JOIN needs owner on both sides: ${s}`);
      assert.ok(!/\(\s*SELECT\b/i.test(s), `subquery needs its own owner scope: ${s}`);
    }
  });

  it('every INSERT into an owner table writes the owner column', () => {
    for (const { sql } of stmts) {
      const s = norm(sql);
      const m = /^INSERT INTO (\w+)\s*\(([^)]*)\)/i.exec(s);
      if (!m || !OWNER_TABLES.includes(m[1])) continue;
      assert.ok(m[2].split(',').map((c) => c.trim()).includes('owner'), `INSERT without owner: ${s}`);
    }
  });

  it('allowlist entries still exist (stale entries fail loudly)', () => {
    const all = new Set(stmts.map(({ sql }) => norm(sql)));
    for (const s of UNSCOPED_ALLOWLIST.keys()) assert.ok(all.has(s), `stale allowlist entry: ${s}`);
  });

  it('no direct DB access outside src/storage (except allowlisted non-owner modules)', () => {
    const files = [path.join(ROOT, 'server.js'), ...listJs(path.join(ROOT, 'src'))]
      .filter((f) => !f.startsWith(path.join(ROOT, 'src', 'storage') + path.sep))
      .filter((f) => !DB_MODULE_ALLOWLIST.has(path.relative(ROOT, f)));
    for (const f of files) {
      const src = fs.readFileSync(f, 'utf8');
      assert.ok(!/node:sqlite|DatabaseSync|\.prepare\(/.test(src), `direct DB access in ${path.relative(ROOT, f)}`);
    }
  });
});

// ---------------------------------------------------------------- behavior

describe('owner scope: A cannot read, change or delete B data', () => {
  let ctx;
  let A;
  let B;

  before(async () => {
    ctx = await startApp();
    A = await registerAndLogin(ctx.base, 'scope_a', 'Scope-A-Pass-1');
    B = await registerAndLogin(ctx.base, 'scope_b', 'Scope-B-Pass-1');
  });
  after(async () => {
    if (ctx) await ctx.stop();
  });

  it('HTTP: B gets the same 404 for A inquiry as for a missing id (no existence oracle)', async () => {
    const created = await post(ctx.base, '/api/inquiries', { question: 'A secret raid plan' }, A.cookie);
    assert.equal(created.status, 200);
    const { id } = await created.json();

    const asB = await get(ctx.base, `/api/inquiries/${id}`, B.cookie);
    const missing = await get(ctx.base, '/api/inquiries/00000000-0000-0000-0000-000000000000', B.cookie);
    assert.equal(asB.status, 404);
    assert.equal(missing.status, 404);
    assert.deepEqual(await asB.json(), await missing.json());
  });

  it('store: listInquiries(B) never returns A rows', () => {
    const rec = ctx.app.store.createInquiry(A.owner, { question: 'A only' });
    const listB = ctx.app.store.listInquiries(B.owner);
    assert.ok(!listB.some((r) => r.id === rec.id || r.owner === A.owner));
    assert.ok(ctx.app.store.listInquiries(A.owner).some((r) => r.id === rec.id));
    assert.equal(ctx.app.store.getInquiry(B.owner, rec.id), null);
  });

  it('store: B cannot delete A pointer; A row survives', () => {
    const { id } = ctx.app.store.savePointer(A.owner, { ref: 'ref:a-keep', consentExpires: isoIn(3600e3) });
    assert.equal(ctx.app.store.deletePointer(B.owner, id), false);
    assert.ok(ctx.app.store.getPointer(A.owner, id), 'A pointer still there');
    assert.equal(ctx.app.store.deletePointer(A.owner, id), true);
    assert.equal(ctx.app.store.getPointer(A.owner, id), null);
  });

  it('store: B read does not purge A expired pointers (purge is owner-scoped)', () => {
    const { id } = ctx.app.store.savePointer(A.owner, { ref: 'ref:a-old', consentExpires: isoIn(-1000) });
    ctx.app.store.listPointers(B.owner);
    ctx.app.store.getPointer(B.owner, id);
    // Row still physically present until A reads or the global sweep runs.
    assert.ok(ctx.app.store.purgeExpiredPointers() >= 1, 'A expired row was untouched by B reads');
  });

  it('store + HTTP: B never sees A user alerts', async () => {
    const alert = ctx.app.store.createAlert(A.owner, { title: 'A private alert', windowStatus: 'open', expiresAt: isoIn(3600e3) });
    assert.ok(!ctx.app.store.listAlerts(B.owner).some((x) => x.id === alert.id));

    const asB = await get(ctx.base, '/api/alerts', B.cookie);
    assert.equal(asB.status, 200);
    const { alerts } = await asB.json();
    assert.ok(!alerts.some((x) => x.id === alert.id || x.title === 'A private alert'));

    const asA = await get(ctx.base, '/api/alerts', A.cookie);
    assert.ok((await asA.json()).alerts.some((x) => x.id === alert.id));
  });

  it('owner is taken from the session only: body owner field is ignored', async () => {
    const r = await post(ctx.base, '/api/inquiries', { question: 'spoof attempt', owner: A.owner }, B.cookie);
    assert.equal(r.status, 200);
    const { id } = await r.json();
    assert.equal(ctx.app.store.getInquiry(A.owner, id), null, 'not written under A');
    assert.ok(ctx.app.store.getInquiry(B.owner, id), 'written under B');
  });
});
