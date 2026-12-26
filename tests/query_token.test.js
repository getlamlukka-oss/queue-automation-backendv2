'use strict';

// Tokens in the request URL: every bypass of the central 400 gets its own test.
// Raw sockets are used so the request target reaches the server byte-for-byte
// (fetch would normalise fragments, encoding and dot segments).

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

const { createServer } = require(path.join(__dirname, '..', 'server'));

function makeLogger() {
  const lines = [];
  const rec = (level) => (...a) => lines.push(`${level} ${a.map(String).join(' ')}`);
  return { lines, info: rec('info'), warn: rec('warn'), error: rec('error'), log: rec('log') };
}

async function startApp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-qt-'));
  const logger = makeLogger();
  const app = createServer({
    dbPath: path.join(dir, 'test.db'),
    sessionSecret: 'test-secret-for-query-token-suite-000',
    nodeEnv: 'test',
    schedulerIntervalMs: 60000,
    windows: [],
    logger,
  });
  const { port } = await app.listen(0);
  return {
    app,
    logger,
    port,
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

// Send a request target verbatim; resolve { status, body }.
function rawRequest(port, method, target, { cookie, body } = {}) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1', () => {
      const payload = body === undefined ? '' : JSON.stringify(body);
      const head = [
        `${method} ${target} HTTP/1.1`,
        'Host: 127.0.0.1',
        'Connection: close',
        ...(payload ? ['Content-Type: application/json', `Content-Length: ${Buffer.byteLength(payload)}`] : []),
        ...(cookie ? [`Cookie: ${cookie}`] : []),
      ];
      sock.write(head.join('\r\n') + '\r\n\r\n' + payload);
    });
    let data = '';
    sock.setEncoding('utf8');
    sock.on('data', (c) => (data += c));
    sock.on('error', reject);
    sock.on('end', () => {
      const status = Number(data.split('\r\n')[0].split(' ')[1]);
      resolve({ status, body: data.slice(data.indexOf('\r\n\r\n') + 4) });
    });
  });
}

async function registerAndLogin(base, id, password) {
  const opts = (b) => ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) });
  const r = await fetch(`${base}/auth/register`, opts({ id, password }));
  assert.equal(r.status, 201);
  await r.text();
  const l = await fetch(`${base}/auth/login`, opts({ id, password }));
  assert.equal(l.status, 200);
  await l.text();
  const sid = l.headers.getSetCookie().map((c) => c.split(';')[0]).find((c) => c.startsWith('sid='));
  return { owner: id, cookie: sid };
}

// Every route the server has, plus one that matches nothing.
const ROUTES = [
  ['GET', '/'],
  ['GET', '/index.html'],
  ['GET', '/health'],
  ['POST', '/auth/register'],
  ['POST', '/auth/login'],
  ['POST', '/auth/logout'],
  ['POST', '/auth/callback'],
  ['POST', '/api/inquiries'],
  ['GET', '/api/inquiries/00000000-0000-0000-0000-000000000000'],
  ['GET', '/api/alerts'],
  ['GET', '/does-not-exist'],
];

// Each bypass: a name and a function turning a path into a poisoned target.
const BYPASSES = [
  ['plain ?access_token=', (p) => `${p}?access_token=LEAKTOKEN`],
  ['case variant Access_Token', (p) => `${p}?Access_Token=LEAKTOKEN`],
  ['upper case ACCESS_TOKEN', (p) => `${p}?ACCESS_TOKEN=LEAKTOKEN`],
  ['dash separator access-token', (p) => `${p}?access-token=LEAKTOKEN`],
  ['camelCase accessToken', (p) => `${p}?accessToken=LEAKTOKEN`],
  ['array suffix access_token[]', (p) => `${p}?access_token%5B%5D=LEAKTOKEN`],
  ['url-encoded key access%5Ftoken', (p) => `${p}?access%5Ftoken=LEAKTOKEN`],
  ['double-encoded key access%255Ftoken', (p) => `${p}?access%255Ftoken=LEAKTOKEN`],
  ['repeated param', (p) => `${p}?access_token=LEAKTOKEN&access_token=LEAKTOKEN2`],
  ['hidden behind ; separator', (p) => `${p}?state=1;access_token=LEAKTOKEN`],
  ['bare key with no value', (p) => `${p}?x=1&access_token`],
  ['encoded ? in the path (%3F)', (p) => `${p}%3Faccess_token=LEAKTOKEN`],
  ['fragment sent by a raw client', (p) => `${p}#access_token=LEAKTOKEN`],
  ['refresh_token', (p) => `${p}?Refresh_Token=LEAKTOKEN`],
  ['id_token', (p) => `${p}?ID_TOKEN=LEAKTOKEN`],
];

describe('tokens in the URL -> 400 on every endpoint, before auth and before logging', () => {
  let ctx;
  let user;
  before(async () => {
    ctx = await startApp();
    user = await registerAndLogin(ctx.base, 'qt_user', 'Query-Token-Pass-123');
  });
  after(async () => {
    if (ctx) await ctx.stop();
  });

  for (const [name, poison] of BYPASSES) {
    it(`bypass: ${name}`, async () => {
      for (const [method, p] of ROUTES) {
        const body = method === 'POST' ? { access_token: 'body-tok', state: 's', question: 'q', id: 'x', password: 'y' } : undefined;
        const res = await rawRequest(ctx.port, method, poison(p), { cookie: user.cookie, body });
        assert.equal(res.status, 400, `${method} ${poison(p)} -> ${res.status}`);
        assert.deepEqual(JSON.parse(res.body), { error: 'token_in_query_string_forbidden' });
      }
    });
  }

  it('rejected callback creates no pointer even with a valid session', () => {
    assert.equal(ctx.app.store.listPointers(user.owner).length, 0);
  });

  it('the token never reaches a log line, and neither does an unmatched path', async () => {
    await rawRequest(ctx.port, 'GET', '/secret-path-segment-XYZ');
    const all = ctx.logger.lines.join('\n');
    assert.ok(!all.includes('LEAKTOKEN'), 'token leaked to logs');
    assert.ok(!/access.?token/i.test(all), 'token key leaked to logs');
    assert.ok(!all.includes('secret-path-segment-XYZ'), 'unmatched path leaked to logs');
    assert.ok(all.includes('/<redacted> 400'));
    assert.ok(all.includes('/<unmatched> 404'));
  });

  it('no false positive on ordinary query strings', async () => {
    for (const q of ['?state=abc', '?valid_token_count=1', '?v=2&page=1', '?q=id%20token', '?id=&token=1', '?user.id_token_count=1', '?grid_token=1']) {
      const res = await rawRequest(ctx.port, 'GET', `/health${q}`);
      assert.equal(res.status, 200, q);
    }
  });
});

describe('external refs are stored only as ref:<hmac>', () => {
  let ctx;
  let user;
  before(async () => {
    ctx = await startApp();
    user = await registerAndLogin(ctx.base, 'ref_user', 'Ref-Pass-123456');
  });
  after(async () => {
    if (ctx) await ctx.stop();
  });

  it('a client-sent "ref:<raw token>" is hashed, not stored verbatim', async () => {
    const res = await rawRequest(ctx.port, 'POST', '/auth/callback', {
      cookie: user.cookie,
      body: { access_token: 'ref:RAW-PROVIDER-TOKEN-123', state: 's1' },
    });
    assert.equal(res.status, 200);
    const { pointer_id: id } = JSON.parse(res.body);
    const row = ctx.app.store.getPointer(user.owner, id);
    assert.match(row.ref, /^ref:[0-9a-f]{64}$/);
    assert.ok(!row.ref.includes('RAW-PROVIDER-TOKEN-123'));
  });

  it('a plain token is stored as ref:<64 hex>', async () => {
    const res = await rawRequest(ctx.port, 'POST', '/auth/callback', {
      cookie: user.cookie,
      body: { access_token: 'plain-provider-token', state: 's2' },
    });
    assert.equal(res.status, 200);
    const row = ctx.app.store.getPointer(user.owner, JSON.parse(res.body).pointer_id);
    assert.match(row.ref, /^ref:[0-9a-f]{64}$/);
  });
});
