'use strict';

// Read-only chapter answer cache: loads the file once, never writes it, and is
// only exposed to logged-in players through GET /api/chapters/:id.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { createChapterCache, computeQuizSignature } = require('../src/workers/chapter_answer_cache');
const { createServer } = require('../server');

const quiz = [
  { id: 'q1', question: '<b>Who is the first hero?</b>', choice: [{ id: 'a' }, { id: 'b' }] },
  { id: 'q2', question: 'Best lane?', choice: [{ id: 'c' }, { id: 'd' }] },
];

const fileData = {
  version: 1,
  chapters: {
    ch1: {
      signature: computeQuizSignature(quiz),
      answers: ['b', 'c'],
      question_count: 2,
      updated_at: '2026-12-20T00:00:00.000Z',
      questions: [
        { question: '<b>Who is the first hero?</b>', choices: [{ id: 'a', text: 'Valhein' }, { id: 'b', text: 'Butterfly' }] },
        { question: 'Best lane?', choices: [{ id: 'c', text: 'Mid' }, { id: 'd', text: 'Jungle' }] },
      ],
    },
    ch2: { signature: 'x', answers: ['z'], updated_at: '2026-12-21T00:00:00.000Z' },
    broken: { answers: [] },
  },
};

describe('chapter answer cache module', () => {
  const cache = createChapterCache({ data: fileData });

  it('skips entries without answers', () => {
    assert.equal(cache.size, 2);
    assert.equal(cache.get('broken'), null);
  });

  it('returns answers with question and choice text when the file has them', () => {
    const c = cache.get('ch1');
    assert.equal(c.question_count, 2);
    assert.equal(c.has_text, true);
    assert.deepEqual(c.answers[0], { index: 1, answer_id: 'b', question: 'who is the first hero?', answer_text: 'butterfly' });
  });

  it('returns choice ids only when the file has no text', () => {
    const c = cache.get('ch2');
    assert.equal(c.has_text, false);
    assert.deepEqual(c.answers[0], { index: 1, answer_id: 'z', question: null, answer_text: null });
  });

  it('rejects bad ids and unknown chapters', () => {
    assert.equal(cache.get('../etc'), null);
    assert.equal(cache.get('nope'), null);
    assert.equal(cache.get(undefined), null);
  });

  it('verify() tells whether the cached entry still fits the quiz', () => {
    assert.deepEqual(cache.verify('ch1', quiz), { cached: true, signature_match: true, choices_match: true });
    const changed = [quiz[0], { id: 'q2', question: 'Best lane?', choice: [{ id: 'e' }, { id: 'f' }] }];
    assert.deepEqual(cache.verify('ch1', changed), { cached: true, signature_match: false, choices_match: false });
    assert.equal(cache.verify('nope', quiz).cached, false);
  });

  it('entries cannot be changed by callers', () => {
    const c = cache.get('ch1');
    assert.throws(() => {
      c.answers[0].answer_id = 'a';
    }, TypeError);
    assert.equal(cache.get('ch1').answers[0].answer_id, 'b');
  });

  it('never writes the cache file and exposes no submit or write method', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-ch-'));
    const file = path.join(dir, 'chapter_cache.json');
    fs.writeFileSync(file, JSON.stringify(fileData));
    const before = fs.statSync(file).mtimeMs;
    const c = createChapterCache({ filePath: file });
    c.get('ch1');
    c.verify('ch1', quiz);
    assert.equal(fs.statSync(file).mtimeMs, before);
    assert.deepEqual(fs.readdirSync(dir), ['chapter_cache.json']);
    for (const name of ['getDirectAnswers', 'setAnswers', 'recordHit', 'invalidate', 'submit']) {
      assert.equal(c[name], undefined, name);
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('missing file = empty cache, malformed file throws', () => {
    assert.equal(createChapterCache({ filePath: path.join(os.tmpdir(), 'qab-no-such-file.json') }).size, 0);
    assert.throws(() => createChapterCache({ data: [] }), /chapters/);
  });
});

describe('HTTP: GET /api/chapters/:id', () => {
  let app;
  let base;
  let dir;
  let cookie;
  const logLines = [];

  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-chhttp-'));
    const chapterCachePath = path.join(dir, 'chapter_cache.json');
    fs.writeFileSync(chapterCachePath, JSON.stringify(fileData));
    app = createServer({
      dbPath: path.join(dir, 'test.db'),
      sessionSecret: 'test-secret-test-secret-test-secret',
      nodeEnv: 'test',
      logger: { info: (m) => logLines.push(String(m)), warn() {}, error: (m) => logLines.push(String(m)), log() {} },
      chapterCachePath,
    });
    const { port } = await app.listen(0);
    base = `http://127.0.0.1:${port}`;
    const post = (p, body) =>
      fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    assert.equal((await post('/auth/register', { id: 'chapter_user', password: 'Chapter-Pass-123' })).status, 201);
    const l = await post('/auth/login', { id: 'chapter_user', password: 'Chapter-Pass-123' });
    assert.equal(l.status, 200);
    cookie = l.headers.getSetCookie().map((c) => c.split(';')[0]).find((c) => c.startsWith('sid='));
    assert.ok(cookie);
  });

  after(async () => {
    try {
      await app.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  const get = (p, withCookie = true) => fetch(base + p, { headers: withCookie ? { Cookie: cookie } : {} });

  it('requires login', async () => {
    assert.equal((await get('/api/chapters/ch1', false)).status, 401);
  });

  it('returns the cached chapter', async () => {
    const res = await get('/api/chapters/ch1');
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.chapter_id, 'ch1');
    assert.equal(body.answers[1].answer_text, 'mid');
  });

  it('404 for unknown, bad or malformed ids', async () => {
    for (const p of ['/api/chapters/nope', '/api/chapters/a%2F..', '/api/chapters/%E0%A4%A']) {
      assert.equal((await get(p)).status, 404, p);
    }
  });

  it('never logs the raw chapter id, only the route shape', async () => {
    logLines.length = 0;
    assert.equal((await get('/api/chapters/ch1')).status, 200);
    assert.equal((await get('/api/chapters/ch1', false)).status, 401);
    const all = logLines.join('\n');
    assert.ok(!all.includes('/api/chapters/ch1'), `raw chapter id in logs:\n${all}`);
    assert.ok(all.includes('GET /api/chapters/:id 200'), all);
    assert.ok(all.includes('GET /api/chapters/:id 401'), all);
  });

  it('only GET is served', async () => {
    const res = await fetch(base + '/api/chapters/ch1', { method: 'POST', headers: { Cookie: cookie } });
    assert.notEqual(res.status, 200);
  });
});
