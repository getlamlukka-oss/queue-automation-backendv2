'use strict';

/**
 * chapter_answer_cache — read-only view of cached chapter quiz answers.
 *
 * Display only. This module never writes the cache file and never contacts any
 * game service: it loads the file once into memory and lets the HUD show the
 * stored answers so the player can answer by hand.
 *
 *   const { createChapterCache, computeQuizSignature } = require('./src/workers/chapter_answer_cache');
 *   const cache = createChapterCache({ filePath, data });   // data overrides file
 *   cache.size
 *   cache.get(chapterId)            -> null | { chapter_id, question_count, updated_at, signature, has_text, answers: [...] }
 *   cache.verify(chapterId, quiz)   -> { cached, signature_match, choices_match }
 *
 * File format (same as the chapter cache the user keeps elsewhere):
 *   { "version": 1, "chapters": { "<id>": { "signature", "answers": ["<choice id>", ...],
 *     "question_count", "updated_at", "questions"?: [{ "question", "choices": [{ "id", "text" }] }] } } }
 * "questions" is optional; without it only choice ids can be shown.
 * A missing file means an empty cache. An unreadable or malformed file throws.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');

const CHAPTER_ID = /^[A-Za-z0-9_-]{1,64}$/;

function stripHtml(html) {
  return String(html || '')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

/** Same signature as the source cache: question id (or text) + choice ids, sha256, 16 hex chars. */
function computeQuizSignature(quizList) {
  const list = Array.isArray(quizList) ? quizList : [];
  const normalized = list.map((q) => ({
    q: q?.id ?? stripHtml(q?.question),
    c: (Array.isArray(q?.choice) ? q.choice : []).map((ch) => String(ch?.id ?? '')),
  }));
  return crypto.createHash('sha256').update(JSON.stringify(normalized)).digest('hex').slice(0, 16);
}

function isValidAnswers(answers) {
  return Array.isArray(answers) && answers.length > 0 && answers.every((a) => typeof a === 'string' && a.trim());
}

function readFile(filePath) {
  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw new Error(`chapter_answer_cache: cannot read "${filePath}": ${err.code || err.message}`);
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new Error(`chapter_answer_cache: invalid JSON in "${filePath}": ${err.message}`);
  }
}

function textFor(questions, index, answerId) {
  const q = Array.isArray(questions) ? questions[index] : undefined;
  if (!q || typeof q !== 'object') return { question: null, answer_text: null };
  const choices = Array.isArray(q.choices) ? q.choices : Array.isArray(q.choice) ? q.choice : [];
  const hit = choices.find((c) => c && String(c.id) === answerId);
  const text = hit && (typeof hit.text === 'string' ? hit.text : typeof hit.label === 'string' ? hit.label : null);
  return {
    question: typeof q.question === 'string' ? stripHtml(q.question) || null : null,
    answer_text: text ? stripHtml(text) || null : null,
  };
}

function createChapterCache({ filePath, data } = {}) {
  let parsed = data !== undefined ? data : filePath ? readFile(filePath) : null;
  if (parsed === null || parsed === undefined) parsed = { chapters: {} };
  if (typeof parsed !== 'object' || Array.isArray(parsed) || typeof parsed.chapters !== 'object' || !parsed.chapters) {
    throw new Error('chapter_answer_cache: cache must be an object with a "chapters" object');
  }

  // Build an immutable in-memory copy; entries without a valid answer list are skipped.
  const chapters = new Map();
  for (const [id, entry] of Object.entries(parsed.chapters)) {
    if (!CHAPTER_ID.test(id) || !entry || typeof entry !== 'object' || !isValidAnswers(entry.answers)) continue;
    const answers = entry.answers.map((answerId, index) => ({
      index: index + 1,
      answer_id: answerId,
      ...textFor(entry.questions, index, answerId),
    }));
    chapters.set(
      id,
      Object.freeze({
        chapter_id: id,
        question_count: answers.length,
        updated_at: typeof entry.updated_at === 'string' ? entry.updated_at : null,
        signature: typeof entry.signature === 'string' ? entry.signature : null,
        has_text: answers.some((a) => a.answer_text !== null),
        answers: Object.freeze(answers.map((a) => Object.freeze(a))),
      })
    );
  }

  function get(chapterId) {
    const id = String(chapterId ?? '');
    if (!CHAPTER_ID.test(id)) return null;
    return chapters.get(id) || null;
  }

  /** Does the cached entry still fit this quiz (same signature, every answer among its choices)? */
  function verify(chapterId, quizList) {
    const entry = get(chapterId);
    if (!entry) return { cached: false, signature_match: false, choices_match: false };
    const list = Array.isArray(quizList) ? quizList : [];
    const signatureMatch = entry.signature !== null && entry.signature === computeQuizSignature(list);
    const choicesMatch =
      list.length === entry.answers.length &&
      entry.answers.every((a, i) => (Array.isArray(list[i]?.choice) ? list[i].choice : []).some((c) => String(c?.id) === a.answer_id));
    return { cached: true, signature_match: signatureMatch, choices_match: choicesMatch };
  }

  return {
    get size() {
      return chapters.size;
    },
    get,
    verify,
  };
}

module.exports = { createChapterCache, computeQuizSignature, CHAPTER_ID };
