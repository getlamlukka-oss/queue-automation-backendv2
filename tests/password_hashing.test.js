'use strict';

// Password hashing: versioned scrypt format, legacy upgrade on login, NFC, tamper bounds, no leaks.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const { createServer } = require('../server');
const { createStore, hashPassword, verifyPassword, needsRehash } = require('../src/storage/sqlite_store');

const FORMAT_RE = /^scrypt\$16384\$8\$1\$([0-9a-f]{32})\$([0-9a-f]{128})$/;

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'qab-pw-'));
}

/** Builds a hash exactly the way the old code did: "saltHex:hashHex", raw password, N=16384 r=8 p=1. */
function legacyHash(password) {
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return `${salt.toString('hex')}:${key.toString('hex')}`;
}

function post(base, p, body) {
  return fetch(base + p, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

describe('hash format', () => {
  it('writes scrypt$N$r$p$salt$hash with a fresh 16-byte salt every time', async () => {
    const a = await hashPassword('Same-Password-1');
    const b = await hashPassword('Same-Password-1');
    const ma = a.match(FORMAT_RE);
    const mb = b.match(FORMAT_RE);
    assert.ok(ma && mb, `unexpected format: ${a}`);
    assert.notEqual(ma[1], mb[1], 'salt must differ per hash');
    assert.notEqual(ma[2], mb[2], 'hash must differ per salt');
    assert.ok(!a.includes('Same-Password-1'));
    assert.equal(await verifyPassword('Same-Password-1', a), true);
    assert.equal(await verifyPassword('Same-Password-2', a), false);
    assert.equal(needsRehash(a), false);
  });

  it('still verifies legacy salt:hash rows and flags them for rehash', async () => {
    const old = legacyHash('Legacy-Pass-1');
    assert.equal(await verifyPassword('Legacy-Pass-1', old), true);
    assert.equal(await verifyPassword('legacy-pass-1', old), false);
    assert.equal(needsRehash(old), true);
  });

  it('normalizes to NFC: composed and decomposed forms match', async () => {
    const composed = 'caf\u00e9-Pass-1';
    const decomposed = 'cafe\u0301-Pass-1';
    assert.notEqual(composed, decomposed);
    const h = await hashPassword(composed);
    assert.equal(await verifyPassword(decomposed, h), true);
  });

  it('normalizes Thai combining marks typed in a different order', async () => {
    // U+0E39 (sara uu, ccc 103) and U+0E48 (mai ek, ccc 107): NFC puts them in canonical order.
    const typedA = '\u0e1b\u0e39\u0e48-pass-123';
    const typedB = '\u0e1b\u0e48\u0e39-pass-123';
    assert.notEqual(typedA, typedB);
    const h = await hashPassword(typedB);
    assert.equal(await verifyPassword(typedA, h), true);
  });

  it('rejects tampered or out-of-bounds rows without running a huge scrypt', async () => {
    const good = await hashPassword('Bounds-Pass-1');
    const [, , , , salt, hash] = good.split('$');
    const bad = [
      `scrypt$1048576$8$1$${salt}$${hash}`, // N=2^20, over the cap
      `scrypt$16383$8$1$${salt}$${hash}`, // N not a power of two
      `scrypt$1024$8$1$${salt}$${hash}`, // N below the floor
      `scrypt$16384$64$1$${salt}$${hash}`, // r over the cap
      `scrypt$16384$8$99$${salt}$${hash}`, // p over the cap
      `scrypt$16384$8$1$${salt.slice(0, 8)}$${hash}`, // salt too short
      `scrypt$16384$8$1$${salt}$${hash.slice(0, 64)}`, // hash too short
      `scrypt$16384$8$1$${salt}$${hash}$extra`,
      `scrypt$0x4000$8$1$${salt}$${hash}`,
      `${salt}:${hash.slice(2)}`, // odd/short legacy hash
      '',
      null,
    ];
    const started = Date.now();
    for (const s of bad) assert.equal(await verifyPassword('Bounds-Pass-1', s), false, String(s));
    assert.ok(Date.now() - started < 2000, 'bad rows must be rejected before any expensive scrypt');
    assert.equal(await verifyPassword(123, good), false);
  });
});

describe('legacy hash is upgraded on the next successful login', () => {
  let dir;
  let store;
  let dbPath;

  before(() => {
    dir = tmpDir();
    dbPath = path.join(dir, 'test.db');
    store = createStore({ dbPath });
  });
  after(() => {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function readHash(id) {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      return db.prepare('SELECT password_hash FROM users WHERE id = ?').get(id).password_hash;
    } finally {
      db.close();
    }
  }

  it('wrong password leaves the legacy row alone; right password rewrites it', async () => {
    const id = 'legacy_user';
    const old = legacyHash('Legacy-Pass-1');
    const db = new DatabaseSync(dbPath);
    try {
      db.prepare('INSERT INTO users (id, password_hash, created_at) VALUES (?, ?, ?)').run(
        id,
        old,
        new Date().toISOString()
      );
    } finally {
      db.close();
    }

    assert.equal(await store.verifyUser(id, 'Wrong-Pass-1'), null);
    assert.equal(readHash(id), old, 'a failed login must not touch the stored hash');

    assert.equal(await store.verifyUser(id, 'Legacy-Pass-1'), id);
    const upgraded = readHash(id);
    assert.match(upgraded, FORMAT_RE);
    assert.notEqual(upgraded, old);

    // Still logs in after the upgrade, and nothing is upgraded twice.
    assert.equal(await store.verifyUser(id, 'Legacy-Pass-1'), id);
    assert.equal(readHash(id), upgraded);
    assert.equal(await store.verifyUser(id, 'Wrong-Pass-1'), null);
  });

  it('unknown ids and known ids both return null on a bad password', async () => {
    assert.equal(await store.verifyUser('nobody_here', 'Whatever-Pass-1'), null);
    assert.equal(await store.verifyUser(undefined, 'Whatever-Pass-1'), null);
  });
});

describe('HTTP: no raw password in responses or logs, same 401 for unknown id and wrong password', () => {
  let app;
  let base;
  let dir;
  const lines = [];
  const capture = {
    info: (...a) => lines.push(a.join(' ')),
    warn: (...a) => lines.push(a.join(' ')),
    error: (...a) => lines.push(a.join(' ')),
    log: (...a) => lines.push(a.join(' ')),
  };
  const password = 'Leak-Check-Pass-987';

  before(async () => {
    dir = tmpDir();
    app = createServer({
      dbPath: path.join(dir, 'test.db'),
      sessionSecret: 'test-secret-test-secret-test-secret',
      nodeEnv: 'test',
      logger: capture,
    });
    const { port } = await app.listen(0);
    base = `http://127.0.0.1:${port}`;
  });
  after(async () => {
    await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('register, good login, bad login, unknown id', async () => {
    const bodies = [];
    const r1 = await post(base, '/auth/register', { id: 'leak_user', password });
    assert.equal(r1.status, 201);
    bodies.push(await r1.text());

    const r2 = await post(base, '/auth/login', { id: 'leak_user', password });
    assert.equal(r2.status, 200);
    bodies.push(await r2.text());

    const r3 = await post(base, '/auth/login', { id: 'leak_user', password: password + 'x' });
    const r4 = await post(base, '/auth/login', { id: 'ghost_user', password: password + 'x' });
    assert.equal(r3.status, 401);
    assert.equal(r4.status, 401);
    const b3 = await r3.text();
    const b4 = await r4.text();
    assert.equal(b3, b4, 'wrong password and unknown id must look identical');
    bodies.push(b3, b4);

    const r5 = await post(base, '/auth/register', { id: 'short_pw', password: 'short' });
    assert.equal(r5.status, 400);
    bodies.push(await r5.text());

    for (const b of bodies) assert.ok(!b.includes('Leak-Check'), `response leaks password: ${b}`);
    assert.ok(lines.length > 0, 'logger captured request lines');
    for (const l of lines) assert.ok(!l.includes('Leak-Check'), `log leaks password: ${l}`);
  });
});
