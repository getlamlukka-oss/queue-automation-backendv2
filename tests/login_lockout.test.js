'use strict';

// Account-lockout DoS: an attacker hammering one ID must not lock its owner out of a known browser.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { createServer } = require('../server');

const silent = { info() {}, warn() {}, error() {}, log() {} };

async function startApp(extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-lock-'));
  const app = createServer({
    dbPath: path.join(dir, 'test.db'),
    sessionSecret: 'test-secret-test-secret-test-secret',
    nodeEnv: 'test',
    logger: silent,
    trustProxy: 1,
    ...extra,
  });
  const { port } = await app.listen(0);
  return {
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

function post(base, p, body, { ip, cookie } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (ip) headers['X-Forwarded-For'] = ip;
  if (cookie) headers.Cookie = cookie;
  return fetch(base + p, { method: 'POST', headers, body: JSON.stringify(body) });
}

function cookieNamed(res, name) {
  for (const c of res.headers.getSetCookie()) {
    const first = c.split(';')[0].trim();
    if (first.startsWith(`${name}=`) && first.length > name.length + 1) return { pair: first, line: c };
  }
  return null;
}

async function status(resPromise) {
  const res = await resPromise;
  await res.text();
  return res.status;
}

/** Bad passwords against `id` from `n` different IPs. */
async function attack(base, id, n, { cookie } = {}) {
  const codes = [];
  for (let i = 0; i < n; i++) {
    codes.push(await status(post(base, '/auth/login', { id, password: `guess-${i}-xyz` }, { ip: `203.0.113.${i + 1}`, cookie })));
  }
  return codes;
}

const LIMITS = { loginPerIp: 100, loginPerId: 3, loginPerDevice: 3 };

describe('login lockout: trusted-device cookie', () => {
  it('owner on a known browser still logs in while the ID is under attack', async () => {
    const ctx = await startApp({ limits: LIMITS });
    try {
      assert.equal(await status(post(ctx.base, '/auth/register', { id: 'victim', password: 'Victim-Pass-1' })), 201);
      const first = await post(ctx.base, '/auth/login', { id: 'victim', password: 'Victim-Pass-1' }, { ip: '198.51.100.7' });
      assert.equal(first.status, 200);
      await first.text();
      const did = cookieNamed(first, 'did');
      assert.ok(did, 'login must issue a trusted-device cookie');
      assert.match(did.line, /;\s*HttpOnly/i);
      assert.match(did.line, /;\s*SameSite=Strict/i);
      assert.match(did.line, /;\s*Path=\/auth/i);
      assert.doesNotMatch(did.line, /;\s*Secure/i);

      const codes = await attack(ctx.base, 'victim', 10);
      assert.deepEqual(codes.slice(0, 3), [401, 401, 401]);
      assert.ok(codes.slice(3).every((c) => c === 429), `attacker must be capped: ${codes}`);

      // New, unknown browser is still capped (documented trade-off: brute force stays bounded).
      assert.equal(
        await status(post(ctx.base, '/auth/login', { id: 'victim', password: 'Victim-Pass-1' }, { ip: '192.0.2.50' })),
        429
      );

      // Known browser: the owner gets in.
      const owner = await post(ctx.base, '/auth/login', { id: 'victim', password: 'Victim-Pass-1' }, { ip: '198.51.100.7', cookie: did.pair });
      assert.equal(owner.status, 200);
      await owner.text();
      assert.ok(cookieNamed(owner, 'sid'), 'owner gets a session');
    } finally {
      await ctx.stop();
    }
  });

  it('a device cookie only works for the ID it was issued to, and a forged one is ignored', async () => {
    const ctx = await startApp({ limits: LIMITS });
    try {
      await status(post(ctx.base, '/auth/register', { id: 'attacker1', password: 'Attacker-Pass-1' }));
      await status(post(ctx.base, '/auth/register', { id: 'target1', password: 'Target-Pass-1' }));
      const own = await post(ctx.base, '/auth/login', { id: 'attacker1', password: 'Attacker-Pass-1' }, { ip: '198.51.100.9' });
      await own.text();
      const attackerDid = cookieNamed(own, 'did').pair;

      await attack(ctx.base, 'target1', 5);
      // Attacker's own device cookie does not unlock someone else's ID.
      assert.equal(await status(post(ctx.base, '/auth/login', { id: 'target1', password: 'guess-x' }, { ip: '198.51.100.9', cookie: attackerDid })), 429);
      // Forged / truncated cookies are treated as untrusted.
      const nonce = attackerDid.slice(4).split('.')[0];
      for (const bad of [`did=${nonce}.AAAA`, `did=${nonce}`, 'did=garbage', `did=${'A'.repeat(200)}`]) {
        assert.equal(await status(post(ctx.base, '/auth/login', { id: 'target1', password: 'Target-Pass-1' }, { ip: '198.51.100.9', cookie: bad })), 429, bad);
      }
    } finally {
      await ctx.stop();
    }
  });

  it('a stolen device cookie still has its own guess limit', async () => {
    const ctx = await startApp({ limits: LIMITS });
    try {
      await status(post(ctx.base, '/auth/register', { id: 'stolen1', password: 'Stolen-Pass-1' }));
      const ok = await post(ctx.base, '/auth/login', { id: 'stolen1', password: 'Stolen-Pass-1' }, { ip: '198.51.100.20' });
      await ok.text();
      const did = cookieNamed(ok, 'did').pair;
      const codes = await attack(ctx.base, 'stolen1', 6, { cookie: did });
      assert.deepEqual(codes, [401, 401, 401, 429, 429, 429]);
    } finally {
      await ctx.stop();
    }
  });

  it('a password change voids every device cookie issued before it', async () => {
    const ctx = await startApp({ limits: LIMITS });
    try {
      await status(post(ctx.base, '/auth/register', { id: 'rotate1', password: 'Rotate-Pass-1' }));
      const old = await post(ctx.base, '/auth/login', { id: 'rotate1', password: 'Rotate-Pass-1' }, { ip: '198.51.100.40' });
      await old.text();
      const oldDid = cookieNamed(old, 'did').pair;
      const changed = await post(
        ctx.base,
        '/auth/password',
        { current_password: 'Rotate-Pass-1', new_password: 'Rotate-Pass-2' },
        { ip: '198.51.100.40', cookie: cookieNamed(old, 'sid').pair }
      );
      assert.equal(changed.status, 200);
      await changed.text();
      const newDid = cookieNamed(changed, 'did');
      assert.ok(newDid, 'the change issues a fresh device cookie to this browser');

      await attack(ctx.base, 'rotate1', 5);
      // The cookie from before the change no longer skips the per-ID cap...
      assert.equal(await status(post(ctx.base, '/auth/login', { id: 'rotate1', password: 'Rotate-Pass-2' }, { ip: '198.51.100.41', cookie: oldDid })), 429);
      // ...while the one issued with the change still does.
      assert.equal(await status(post(ctx.base, '/auth/login', { id: 'rotate1', password: 'Rotate-Pass-2' }, { ip: '198.51.100.40', cookie: newDid.pair })), 200);
    } finally {
      await ctx.stop();
    }
  });

  it('logout clears the session but keeps the device cookie', async () => {
    const ctx = await startApp({ limits: LIMITS });
    try {
      await status(post(ctx.base, '/auth/register', { id: 'keep1', password: 'Keep-Pass-1' }));
      const res = await post(ctx.base, '/auth/login', { id: 'keep1', password: 'Keep-Pass-1' }, { ip: '198.51.100.30' });
      await res.text();
      const out = await post(ctx.base, '/auth/logout', {}, { cookie: cookieNamed(res, 'sid').pair });
      await out.text();
      const lines = out.headers.getSetCookie();
      assert.ok(lines.some((c) => c.startsWith('sid=')));
      assert.ok(!lines.some((c) => c.startsWith('did=')), 'logout must not drop the trusted-device cookie');
    } finally {
      await ctx.stop();
    }
  });
});
