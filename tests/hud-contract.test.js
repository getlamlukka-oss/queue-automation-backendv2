'use strict';

// Static contract tests for the HUD (public/index.html).
// The fullstack suite only checks that data-component markers exist, so a
// HUD wired to the wrong endpoint, or with drifted theme colours, still
// passed. These tests read the HUD source and fail on either.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const HTML = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
const SERVER = fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8');

// Endpoints the HUD is allowed to call (project rule), with their method.
const ALLOWED = [
  ['POST', '/auth/login'],
  ['POST', '/auth/register'],
  ['POST', '/api/inquiries'],
  ['GET', '/api/alerts'],
];
// Not in the project's 4-endpoint rule, but the HUD's logout button calls it,
// server.js serves it and docs/CONTRACTS.md documents it. Listed on its own so
// the exception stays visible; remove it to make the rule strict.
const EXTRA_ALLOWED = [['POST', '/auth/logout']];
const ALL_ALLOWED = [...ALLOWED, ...EXTRA_ALLOWED];
const key = ([m, p]) => `${m} ${p}`;

// Theme palette (project rule): CSS custom property -> hex.
const THEME = {
  '--bg': '#0B0D14',
  '--card': '#141722',
  '--border': '#262B3D',
  '--red': '#DC2626',
  '--yellow': '#FACC15',
  '--violet': '#8B5CF6',
};

function blocks(tag) {
  const re = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)</${tag}>`, 'gi');
  return [...HTML.matchAll(re)].map((m) => m[1]);
}

// Drop JS comments so commented-out calls neither count nor hide.
function stripJsComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"\\])\/\/[^\n]*/g, '$1');
}

const SCRIPT = stripJsComments(blocks('script').join('\n'));
const CSS = blocks('style').join('\n').replace(/\/\*[\s\S]*?\*\//g, '');

function apiCalls() {
  // Every call to the wrapper, with its raw first two arguments.
  const calls = [...SCRIPT.matchAll(/\bapiJson\s*\(([^,)]*),\s*([^,)]*)/g)]
    .filter((m) => !/^\s*method\s*$/.test(m[1])) // the definition itself
    .map((m) => ({ method: m[1].trim(), path: m[2].trim() }));
  return calls;
}

describe('HUD endpoint wiring', () => {
  it('loads the HUD script', () => {
    assert.ok(SCRIPT.length > 1000, 'inline <script> found');
  });

  it('calls fetch only inside the apiJson wrapper, with its path argument', () => {
    const fetches = [...SCRIPT.matchAll(/\bfetch\s*\(([^,)]*)/g)].map((m) => m[1].trim());
    assert.deepEqual(fetches, ['path'], `direct fetch calls: ${JSON.stringify(fetches)}`);
    assert.match(SCRIPT, /function\s+apiJson\s*\(\s*method\s*,\s*path\b/);
  });

  it('uses no other network API', () => {
    for (const api of ['XMLHttpRequest', 'EventSource', 'WebSocket', 'sendBeacon', 'importScripts']) {
      assert.ok(!SCRIPT.includes(api), `HUD must not use ${api}`);
    }
    for (const m of HTML.matchAll(/<form\b[^>]*\baction\s*=\s*"([^"]*)"/gi)) {
      assert.equal(m[1], '#', `form action must stay "#", got "${m[1]}"`);
    }
  });

  it('every apiJson call uses a literal method and an allowed path', () => {
    const calls = apiCalls();
    assert.ok(calls.length > 0, 'found apiJson calls');
    const allowed = new Set(ALL_ALLOWED.map(key));
    for (const c of calls) {
      const m = /^'([A-Z]+)'$/.exec(c.method);
      const p = /^'([^']*)'$/.exec(c.path);
      assert.ok(m, `method must be a string literal, got ${c.method}`);
      assert.ok(p, `path must be a string literal, got ${c.path}`);
      const k = `${m[1]} ${p[1]}`;
      assert.ok(allowed.has(k), `HUD calls ${k}, which is not an allowed endpoint`);
    }
  });

  it('wires all four required endpoints', () => {
    const used = new Set(
      apiCalls().map((c) => `${c.method.replace(/'/g, '')} ${c.path.replace(/'/g, '')}`)
    );
    for (const e of ALLOWED) assert.ok(used.has(key(e)), `HUD never calls ${key(e)}`);
  });

  it('every allowed endpoint exists in server.js with the same method', () => {
    for (const [m, p] of ALL_ALLOWED) {
      const re = new RegExp(`method === '${m}' && p === '${p.replace(/\//g, '\\/')}'`);
      assert.match(SERVER, re, `server.js has no route ${m} ${p}`);
    }
  });
});

describe('HUD theme palette', () => {
  const rootMatch = /:root\s*\{([^}]*)\}/.exec(CSS);

  it('defines the theme in :root', () => {
    assert.ok(rootMatch, ':root block found');
  });

  for (const [name, hex] of Object.entries(THEME)) {
    it(`${name} is ${hex} and is used`, () => {
      const decl = new RegExp(`${name}\\s*:\\s*([^;]+);`).exec(rootMatch ? rootMatch[1] : '');
      assert.ok(decl, `${name} declared in :root`);
      assert.equal(decl[1].trim().toUpperCase(), hex, `${name} drifted`);
      assert.ok(CSS.includes(`var(${name})`), `${name} defined but never used`);
    });
  }

  it('page background, cards and borders use the theme variables', () => {
    assert.match(CSS, /body\s*\{[^}]*background\s*:\s*var\(--bg\)/, 'body background');
    assert.match(CSS, /background\s*:\s*var\(--card\)/, 'card background');
    assert.match(CSS, /border\s*:\s*1px solid var\(--border\)/, 'card border');
  });
});
