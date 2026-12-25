'use strict';

// HUD handling of 429/503 + Retry-After, and logout status checking (public/index.html).

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const HTML = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');

function loadRetryHelpers() {
  const m = HTML.match(/\/\/ RETRY_HELPERS_START[^\n]*\n([\s\S]*?)\/\/ RETRY_HELPERS_END/);
  assert.ok(m, 'RETRY_HELPERS markers present in index.html');
  const sandbox = {};
  vm.runInNewContext(
    m[1] + '\nthis.parseRetryAfter = parseRetryAfter; this.formatClock = formatClock; this.formatWaitThai = formatWaitThai;',
    sandbox
  );
  return sandbox;
}

describe('HUD: Retry-After helpers', () => {
  const h = loadRetryHelpers();

  it('parses delta-seconds as the server sends them (429 -> 900, 503 -> 1)', () => {
    assert.equal(h.parseRetryAfter('900'), 900);
    assert.equal(h.parseRetryAfter('1'), 1);
    assert.equal(h.parseRetryAfter(' 30 '), 30);
    assert.equal(h.parseRetryAfter('0'), 0);
  });

  it('parses an HTTP-date relative to now, never negative', () => {
    const now = Date.parse('2026-12-25T12:00:00Z');
    assert.equal(h.parseRetryAfter('Fri, 25 Dec 2026 12:01:30 GMT', now), 90);
    assert.equal(h.parseRetryAfter('Fri, 25 Dec 2026 11:00:00 GMT', now), 0);
  });

  it('rejects missing or junk values and caps absurd ones', () => {
    assert.equal(h.parseRetryAfter(null), null);
    assert.equal(h.parseRetryAfter(undefined), null);
    assert.equal(h.parseRetryAfter('soon'), null);
    assert.equal(h.parseRetryAfter('-5'), null);
    assert.equal(h.parseRetryAfter('99999999'), 86400);
  });

  it('formats the countdown', () => {
    assert.equal(h.formatClock(900), '15:00');
    assert.equal(h.formatClock(61), '1:01');
    assert.equal(h.formatClock(5), '0:05');
    assert.equal(h.formatWaitThai(5), '5 วินาที');
    assert.equal(h.formatWaitThai(900), '15 นาที');
    assert.equal(h.formatWaitThai(61), '2 นาที');
  });
});

describe('HUD: wiring', () => {
  it('apiJson reads Retry-After on 429/503 and returns it', () => {
    const fn = HTML.slice(HTML.indexOf('function apiJson('), HTML.indexOf('// ---------- state'));
    assert.match(fn, /res\.status === 429 \|\| res\.status === 503/);
    assert.match(fn, /parseRetryAfter\(res\.headers\.get\('Retry-After'\)\)/);
    assert.match(fn, /retryAfter: retryAfter/);
  });

  it('auth submit locks on 429/503 and has a Thai 503 message', () => {
    assert.match(HTML, /r\.status === 429 \|\| r\.status === 503\)\s*\{\s*authBusy = false;\s*startThrottle\(r\.from, r\.status, r\.retryAfter\)/);
    assert.match(HTML, /if \(authBusy \|\| throttleLeft\(state\.mode\) > 0\) return;/);
    assert.match(HTML, /status === 503\) return 'เซิร์ฟเวอร์ไม่ว่างชั่วคราว/);
  });

  it('logout only logs out when the server confirms (r.ok)', () => {
    const start = HTML.indexOf("$('logoutBtn').addEventListener");
    const block = HTML.slice(start, HTML.indexOf('function setLoggedIn(', start));
    assert.match(block, /if \(r\.ok\) \{ setLoggedIn\(false\); return; \}/);
    assert.match(block, /ออกจากระบบไม่สำเร็จ/);
  });
});
