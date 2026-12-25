'use strict';

// Restart / multi-instance dedupe for the event-window scheduler.
// A webhook for one (window, status, occurrence) must fire at most once, even
// across process restarts or two schedulers sharing the same SQLite file.
// Each test uses its own temp directory outside the repo, removed afterwards.

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const req = (rel) => require(path.join(ROOT, rel));
const { createScheduler } = req('src/queue/time_window_scheduler');
const { createFiredLedger, dedupeKey } = req('src/queue/fired_ledger');

const NOW = Date.parse('2026-12-25T12:00:00.000Z');
const iso = (ms) => new Date(NOW + ms).toISOString();
const WINDOWS = [
  { id: 'evening_quiz', title: 'Evening quiz', type: 'quiz', start: iso(-60e3), end: iso(10 * 60e3) },
  { id: 'reward_claim', title: 'Reward claim', type: 'reward', start: iso(-5 * 60e3), end: iso(60 * 60e3) },
];

let dir;
let dbPath;
const opened = [];

function ledger() {
  const l = createFiredLedger({ dbPath });
  opened.push(l);
  return l;
}

function scheduler(l, sink, now = () => NOW, windows = WINDOWS) {
  return createScheduler({
    windows,
    now,
    claim: (key) => l.claim(key),
    onAlert: (a, meta) => sink.push({ id: a.id, status: a.window_status, key: meta && meta.dedupeKey }),
  });
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-dedupe-'));
  dbPath = path.join(dir, 'app.db');
});

afterEach(() => {
  while (opened.length) opened.pop().close();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('scheduler dedupe across restarts', () => {
  it('two scheduler instances over the same window fire once in total', () => {
    const fired = [];
    const a = scheduler(ledger(), fired);
    const b = scheduler(ledger(), fired); // second process / second replica, own connection
    a.check();
    b.check();
    a.check();
    b.check();
    assert.deepEqual(fired.map((f) => f.id).sort(), ['evening_quiz', 'reward_claim']);
  });

  it('a restart (close + reopen the ledger) does not re-fire active windows', () => {
    const first = [];
    const l1 = ledger();
    scheduler(l1, first).check();
    assert.equal(first.length, 2);
    l1.close();

    for (let i = 0; i < 5; i += 1) {
      // crash-loop: 5 restarts inside the same window
      const again = [];
      const li = ledger();
      scheduler(li, again).check();
      li.close();
      assert.equal(again.length, 0, `restart #${i + 1} must not re-fire`);
    }
  });

  it('still fires on a real transition after restart (upcoming -> active)', () => {
    const win = [{ id: 'q', title: 'Q', type: 'quiz', start: iso(5 * 60e3), end: iso(20 * 60e3) }];
    const fired = [];
    const l1 = ledger();
    scheduler(l1, fired, () => NOW, win).check(); // upcoming
    l1.close();
    const l2 = ledger();
    const s2 = scheduler(l2, fired, () => NOW + 6 * 60e3, win);
    s2.check(); // now active -> new key
    s2.check();
    assert.deepEqual(fired.map((f) => f.status), ['upcoming', 'active']);
  });

  it('a daily window fires again for the next day occurrence', () => {
    const win = [{ id: 'd', title: 'Daily', type: 'quiz', daily: { start: '18:00', durationMinutes: 360, utcOffsetMinutes: 420 } }];
    const day1 = Date.parse('2026-12-25T12:00:00.000Z'); // 19:00 +07
    const fired = [];
    const l = ledger();
    scheduler(l, fired, () => day1, win).check();
    scheduler(ledger(), fired, () => day1 + 30 * 60e3, win).check(); // restart, same occurrence
    scheduler(ledger(), fired, () => day1 + 24 * 3600e3, win).check(); // next day
    assert.equal(fired.length, 2);
    assert.notEqual(fired[0].key, fired[1].key);
  });

  it('passes the dedupe key to onAlert and keeps the alert shape unchanged', () => {
    const got = [];
    const l = ledger();
    createScheduler({
      windows: WINDOWS.slice(0, 1),
      now: () => NOW,
      claim: (k) => l.claim(k),
      onAlert: (a, meta) => got.push({ a, meta }),
    }).check();
    assert.equal(got.length, 1);
    assert.deepEqual(Object.keys(got[0].a).sort(), ['expires_at', 'id', 'title', 'type', 'window_status']);
    assert.equal(got[0].meta.dedupeKey, dedupeKey('evening_quiz', 'active', Date.parse(iso(-60e3))));
  });

  it('a claim error does not fire and is retried on the next tick', () => {
    const fired = [];
    let fail = true;
    const l = ledger();
    const s = createScheduler({
      windows: WINDOWS.slice(0, 1),
      now: () => NOW,
      claim: (k) => {
        if (fail) throw new Error('SQLITE_BUSY');
        return l.claim(k);
      },
      onAlert: (a) => fired.push(a.id),
    });
    s.check();
    assert.equal(fired.length, 0, 'no fire when the claim cannot be recorded');
    fail = false;
    s.check();
    assert.deepEqual(fired, ['evening_quiz']);
  });

  it('release() lets a later restart retry a delivery that failed', () => {
    const l1 = ledger();
    const k = dedupeKey('w', 'active', 1);
    assert.equal(l1.claim(k), true);
    assert.equal(l1.claim(k), false);
    l1.release(k);
    assert.equal(ledger().claim(k), true);
  });

  it('prune() drops rows for occurrences that have ended', () => {
    const l = ledger();
    l.claim(dedupeKey('old', 'active', 1), { expiresAtMs: NOW - 2 * 3600e3 });
    l.claim(dedupeKey('live', 'active', 2), { expiresAtMs: NOW + 3600e3 });
    assert.equal(l.prune(NOW), 1);
    assert.equal(l.claim(dedupeKey('live', 'active', 2)), false);
  });

  it('a scheduler without claim keeps the old in-memory behaviour', () => {
    const fired = [];
    const s = createScheduler({ windows: WINDOWS, now: () => NOW, onAlert: (a) => fired.push(a.id) });
    s.check();
    s.check();
    assert.equal(fired.length, 2);
  });
});

describe('server: webhook is not re-sent after restart', () => {
  it('createServer twice on the same dbPath posts each alert once', async () => {
    const { createServer } = req('server');
    const posts = [];
    const fetchImpl = async (_url, init) => {
      posts.push(JSON.parse(init.body).data.id);
      return { status: 200, headers: new Headers() };
    };
    const quiet = { info() {}, warn() {}, error() {} };
    const opts = {
      dbPath,
      sessionSecret: 'x'.repeat(32),
      nodeEnv: 'test',
      windows: WINDOWS,
      now: () => NOW,
      webhookUrl: 'https://hooks.example.test/alerts',
      fetchImpl,
      logger: quiet,
    };
    for (let i = 0; i < 3; i += 1) {
      const app = createServer(opts);
      app.scheduler.check();
      await app.flushAlerts();
      await app.close();
    }
    assert.deepEqual(posts.sort(), ['evening_quiz', 'reward_claim']);
  });

  it('a failed delivery is retried after restart, then not again', async () => {
    const { createServer } = req('server');
    let up = false;
    const posts = [];
    const fetchImpl = async (_url, init) => {
      posts.push(JSON.parse(init.body).data.id);
      return { status: up ? 200 : 400, headers: new Headers() };
    };
    const opts = {
      dbPath,
      sessionSecret: 'x'.repeat(32),
      nodeEnv: 'test',
      windows: WINDOWS.slice(0, 1),
      now: () => NOW,
      webhookUrl: 'https://hooks.example.test/alerts',
      fetchImpl,
      logger: { info() {}, warn() {}, error() {} },
    };
    const run = async () => {
      const app = createServer(opts);
      app.scheduler.check();
      await app.flushAlerts();
      await app.close();
    };
    await run(); // 400, released
    up = true;
    await run(); // retried, delivered
    await run(); // claimed, silent
    assert.deepEqual(posts, ['evening_quiz', 'evening_quiz']);
  });
});
