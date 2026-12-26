'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const { createServer } = require('../server');
const { createStore, verifyPassword } = require('../src/storage/sqlite_store');

const silent = { info() {}, warn() {}, error() {}, log() {} };

async function startApp(extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-pw-'));
  const dbPath = path.join(dir, 'test.db');
  const app = createServer({
    dbPath,
    sessionSecret: 'test-secret-test-secret-test-secret',
    nodeEnv: 'test',
    logger: silent,
    ...extra,
  });
  const { port } = await app.listen(0);
  return {
    app,
    dbPath,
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

function sidOf(res) {
  return res.headers
    .getSetCookie()
    .map((c) => c.split(';')[0].trim())
    .find((c) => c.startsWith('sid=') && c.length > 4);
}

async function login(base, id, password) {
  const r = await post(base, '/auth/login', { id, password });
  assert.equal(r.status, 200, `login ${id}`);
  await r.text();
  return sidOf(r);
}

async function authed(base, cookie) {
  const r = await fetch(base + '/api/alerts', { headers: { Cookie: cookie } });
  await r.text();
  return r.status;
}

function storedHash(dbPath, id) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    return db.prepare('SELECT password_hash FROM users WHERE id = ?').get(id).password_hash;
  } finally {
    db.close();
  }
}

describe('POST /auth/password', () => {
  it('changes the hash, kills every old session, and keeps this browser signed in with a new token', async () => {
    const ctx = await startApp();
    try {
      assert.equal((await post(ctx.base, '/auth/register', { id: 'pw_user', password: 'Old-Pass-123' })).status, 201);
      assert.equal((await post(ctx.base, '/auth/register', { id: 'bystander', password: 'Other-Pass-1' })).status, 201);
      const a = await login(ctx.base, 'pw_user', 'Old-Pass-123');
      const b = await login(ctx.base, 'pw_user', 'Old-Pass-123'); // another device
      const other = await login(ctx.base, 'bystander', 'Other-Pass-1');
      const before = storedHash(ctx.dbPath, 'pw_user');

      const r = await post(ctx.base, '/auth/password', { current_password: 'Old-Pass-123', new_password: 'New-Pass-456' }, a);
      assert.equal(r.status, 200);
      const body = await r.json();
      assert.equal(body.status, 'OK');
      assert.equal(body.sessions_revoked, 2);
      const fresh = sidOf(r);
      assert.ok(fresh && fresh !== a, 'a new session token is issued');
      assert.match(r.headers.get('set-cookie'), /HttpOnly/);

      assert.equal(await authed(ctx.base, a), 401, 'the token used for the change is dead');
      assert.equal(await authed(ctx.base, b), 401, 'the other device is signed out');
      assert.equal(await authed(ctx.base, fresh), 200, 'the new token works');
      assert.equal(await authed(ctx.base, other), 200, "another owner's session is untouched");

      const after = storedHash(ctx.dbPath, 'pw_user');
      assert.notEqual(after, before);
      assert.notEqual(after.split('$')[4], before.split('$')[4], 'fresh random salt');
      assert.equal(await verifyPassword('New-Pass-456', after), true);
      assert.equal((await post(ctx.base, '/auth/login', { id: 'pw_user', password: 'Old-Pass-123' })).status, 401);
      assert.equal((await post(ctx.base, '/auth/login', { id: 'pw_user', password: 'New-Pass-456' })).status, 200);
    } finally {
      await ctx.stop();
    }
  });

  it('wrong current password: 403, nothing changes, the session stays valid', async () => {
    const ctx = await startApp();
    try {
      await post(ctx.base, '/auth/register', { id: 'pw_wrong', password: 'Right-Pass-1' });
      const a = await login(ctx.base, 'pw_wrong', 'Right-Pass-1');
      const before = storedHash(ctx.dbPath, 'pw_wrong');
      const r = await post(ctx.base, '/auth/password', { current_password: 'Not-It-999', new_password: 'New-Pass-456' }, a);
      assert.equal(r.status, 403);
      assert.deepEqual(await r.json(), { error: 'invalid_current_password' });
      assert.equal(storedHash(ctx.dbPath, 'pw_wrong'), before);
      assert.equal(await authed(ctx.base, a), 200);
    } finally {
      await ctx.stop();
    }
  });

  it('rejects no session, bad input, a weak new password and an unchanged password', async () => {
    const ctx = await startApp();
    try {
      await post(ctx.base, '/auth/register', { id: 'pw_input', password: 'Right-Pass-1' });
      const a = await login(ctx.base, 'pw_input', 'Right-Pass-1');
      const cases = [
        [undefined, { current_password: 'Right-Pass-1', new_password: 'New-Pass-456' }, 401, 'unauthorized'],
        [a, { current_password: 'Right-Pass-1' }, 400, 'invalid_input'],
        [a, { current_password: 123, new_password: 'New-Pass-456' }, 400, 'invalid_input'],
        [a, { current_password: 'Right-Pass-1', new_password: 'short' }, 400, 'invalid_input'],
        [a, { current_password: 'Right-Pass-1', new_password: 'x'.repeat(129) }, 400, 'invalid_input'],
        [a, { current_password: 'Right-Pass-1', new_password: 'Right-Pass-1' }, 400, 'password_unchanged'],
      ];
      for (const [cookie, body, status, error] of cases) {
        const r = await post(ctx.base, '/auth/password', body, cookie);
        assert.equal(r.status, status, JSON.stringify(body));
        assert.deepEqual(await r.json(), { error });
      }
      assert.equal(await authed(ctx.base, a), 200, 'failed attempts do not sign the user out');
      const q = await fetch(ctx.base + '/auth/password?access_token=abc', { method: 'POST' });
      assert.equal(q.status, 400);
      await q.text();
    } finally {
      await ctx.stop();
    }
  });

  it('a stolen session guessing the current password is revoked; the owner can still log in', async () => {
    const ctx = await startApp({ limits: { passwordChangePerSession: 2, loginPerId: 2, loginPerIp: 100 } });
    try {
      await post(ctx.base, '/auth/register', { id: 'pw_limit', password: 'Right-Pass-1' });
      const thief = await login(ctx.base, 'pw_limit', 'Right-Pass-1');
      const owner = await login(ctx.base, 'pw_limit', 'Right-Pass-1');
      for (let i = 0; i < 2; i += 1) {
        const r = await post(ctx.base, '/auth/password', { current_password: `guess-${i}-xx`, new_password: 'New-Pass-456' }, thief);
        assert.equal(r.status, 403);
        await r.text();
      }
      const over = await post(ctx.base, '/auth/password', { current_password: `guess-2-xx`, new_password: 'New-Pass-456' }, thief);
      assert.equal(over.status, 401);
      assert.deepEqual(await over.json(), { error: 'session_revoked' });
      assert.equal(await authed(ctx.base, thief), 401, 'the guessing session is dead');
      assert.equal(await authed(ctx.base, owner), 200, "the owner's other session is untouched");
      // The guesses never touched the login per-ID bucket (cap 2 here), so the owner logs in.
      await login(ctx.base, 'pw_limit', 'Right-Pass-1');
    } finally {
      await ctx.stop();
    }
  });
});

describe('store.changePassword()', () => {
  it('two concurrent changes from the same old hash: exactly one wins, the other gets CONFLICT', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-pw-'));
    const store = createStore({ dbPath: path.join(dir, 'test.db') });
    try {
      await store.createUser('racer', 'Start-Pass-1');
      store.createSession('racer', 60000);
      const results = await Promise.allSettled([
        store.changePassword('racer', 'Start-Pass-1', 'First-Pass-1'),
        store.changePassword('racer', 'Start-Pass-1', 'Second-Pass-2'),
      ]);
      const ok = results.filter((r) => r.status === 'fulfilled');
      const bad = results.filter((r) => r.status === 'rejected');
      assert.equal(ok.length, 1);
      assert.equal(bad.length, 1);
      assert.equal(bad[0].reason.code, 'CONFLICT');
      assert.deepEqual(ok[0].value, { sessionsRevoked: 1 });
      const winner = results[0].status === 'fulfilled' ? 'First-Pass-1' : 'Second-Pass-2';
      assert.equal(await store.verifyUser('racer', winner), 'racer');
    } finally {
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('unknown owner resolves null (after a dummy hash) instead of throwing', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-pw-'));
    const store = createStore({ dbPath: path.join(dir, 'test.db') });
    try {
      assert.equal(await store.changePassword('ghost', 'whatever-123', 'New-Pass-456'), null);
      await assert.rejects(store.changePassword('ghost', 'whatever-123', 'short'), (e) => e.code === 'INVALID_INPUT');
    } finally {
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
