'use strict';

// Regression tests for false-positive fuzzy matches in quiz_answer_cache.
// A wrong answer marked "answered" is worse than no answer, so questions that
// differ only by an opposite word, a short acronym or a number must NOT match.

const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { createQuizCache } = require('../src/workers/quiz_answer_cache');

const CACHE_FILE = path.join(__dirname, '..', 'json', 'quiz_cache.json');

describe('quiz matcher: no false positives on the real cache', () => {
  let cache;
  before(() => {
    cache = createQuizCache({ filePath: CACHE_FILE });
  });

  const wrongAnswer = (q, forbiddenQuestion) => {
    const r = cache.lookup(q);
    assert.notEqual(r.question, forbiddenQuestion, `"${q}" must not match "${forbiddenQuestion}" (got ${r.match_type} ${r.confidence})`);
    return r;
  };

  const LAST_BOSS = 'บอสตัวสุดท้ายของดันเจี้ยนถ้ำมังกรคือใคร';
  const MAX_LEVEL = 'What is the maximum player level?';
  const HP = 'What does HP stand for?';
  const STRONG_VS_WATER = 'Which element is strong against water?';
  const DAILY_RESET = 'How long is the daily quest reset?';

  it('first boss != last boss (EN)', () => wrongAnswer('first boss of the dragon cave', LAST_BOSS));
  it('first boss != last boss (TH)', () => wrongAnswer('บอสตัวแรกของดันเจี้ยนถ้ำมังกรคือใคร', LAST_BOSS));
  it('minimum level != level cap', () => wrongAnswer('minimum level', MAX_LEVEL));
  it('minimum player level != maximum player level', () => wrongAnswer('What is the minimum player level?', MAX_LEVEL));
  it('min level != max level (TH)', () => wrongAnswer('เลเวลต่ำสุดคือเท่าไหร่', MAX_LEVEL));
  it('XP != HP', () => wrongAnswer('What does XP stand for?', HP));
  it('XP stands for != HP', () => wrongAnswer('XP stands for', HP));
  it('XP != HP (TH)', () => wrongAnswer('XP ย่อมาจากอะไร', HP));
  it('weak against water != strong against water', () => wrongAnswer('Which element is weak against water?', STRONG_VS_WATER));
  it('weekly reset != daily reset', () => wrongAnswer('weekly reset time', DAILY_RESET));

  it('still finds same-meaning paraphrases (fuzzy)', () => {
    const cases = [
      ['what is max level in game', MAX_LEVEL],
      ['what is the highest player level', MAX_LEVEL],
      ['final boss of dragon cave', LAST_BOSS],
      ['what does hp stand for in this game', HP],
      ['daily quest reset', DAILY_RESET],
    ];
    for (const [q, expected] of cases) {
      const r = cache.lookup(q);
      assert.equal(r.matched, true, `"${q}" should match`);
      assert.equal(r.question, expected, `"${q}" -> ${r.question}`);
    }
  });

  it('exact questions and aliases still match with confidence 1', () => {
    for (const q of [MAX_LEVEL, 'max level', 'hp meaning', 'MP ย่อมาจากอะไร', LAST_BOSS]) {
      const r = cache.lookup(q);
      assert.equal(r.match_type, 'exact', q);
      assert.equal(r.confidence, 1, q);
    }
  });
});

describe('quiz matcher: guard rules', () => {
  const cache = createQuizCache({
    entries: [
      { question: 'What is the reward for level 10?', answer: 'Bronze chest' },
      { question: 'When does the summer event start?', answer: 'June 1' },
      { question: 'What does ATK stand for?', answer: 'Attack' },
    ],
  });

  it('different numbers never fuzzy-match', () => {
    const r = cache.lookup('What is the reward for level 20?');
    assert.notEqual(r.answer, 'Bronze chest');
  });

  it('start vs end never fuzzy-match', () => {
    const r = cache.lookup('When does the summer event end?');
    assert.notEqual(r.answer, 'June 1');
  });

  it('acronym written in capitals is required on both sides', () => {
    const r = cache.lookup('What does DEF stand for?');
    assert.notEqual(r.answer, 'Attack');
  });

  it('same acronym in lowercase still matches', () => {
    const r = cache.lookup('atk stands for what');
    assert.equal(r.answer, 'Attack');
  });

  it('every non-exact hit is flagged for review', () => {
    const r = cache.lookup('reward for level 10');
    assert.equal(r.match_type, 'fuzzy');
    assert.equal(r.needs_review, true);
    assert.equal(cache.lookup('What is the reward for level 10?').needs_review, false);
    assert.equal(cache.lookup('zzz qqq').needs_review, true);
  });
});
