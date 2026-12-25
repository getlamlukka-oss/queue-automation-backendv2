'use strict';

/**
 * quiz_answer_cache — in-memory trivia answer index.
 *
 * Contract (docs/CONTRACTS.md):
 *   const { createQuizCache, normalize, FALLBACK_MESSAGE } = require('./src/workers/quiz_answer_cache');
 *   const cache = createQuizCache({ filePath, entries, minConfidence = 0.35 });
 *   cache.size
 *   cache.lookup(question) -> { matched, match_type: 'exact'|'fuzzy'|'none', question, answer, confidence }
 *
 * Matching:
 *   1. exact   — normalized question or alias equals a normalized key -> confidence 1.0
 *   2. fuzzy   — Dice coefficient over token sets (words; Thai runs also contribute
 *                character bigrams because Thai is written without spaces).
 *                Best score >= minConfidence -> confidence rounded to 2 dp, capped at 0.99.
 *   3. none    — FALLBACK_MESSAGE, confidence = best score seen (or 0).
 */

const fs = require('node:fs');

const FALLBACK_MESSAGE = 'ยังไม่มีคำตอบในคลัง ระบบบันทึกคำถามไว้ให้ทีมงานตรวจสอบ';

const THAI_CHAR = /[\u0E00-\u0E7F]/;

// Small English stop-word list: these carry no meaning for trivia matching and
// would otherwise inflate overlap between unrelated questions.
const STOP_WORDS = new Set([
  'a', 'an', 'the', 'is', 'are', 'was', 'were', 'be', 'of', 'in', 'on', 'at', 'to', 'for',
  'and', 'or', 'what', 'which', 'who', 'whom', 'how', 'many', 'much', 'does', 'do', 'did',
  'can', 'i', 'you', 'it', 'its', 'this', 'that', 'with', 'by', 'from', 'my', 'me', 'we',
]);

/**
 * Normalize free text for matching: NFKC, lowercase, drop punctuation/symbols
 * (keeping letters, digits, combining marks and the Thai block), collapse whitespace.
 */
function normalize(text) {
  if (typeof text !== 'string') return '';
  return text
    .normalize('NFKC')
    .toLowerCase()
    .replace(/['\u2019\u2018`]/g, '') // "what's" -> "whats"
    .replace(/[^\p{L}\p{N}\p{M}\u0E00-\u0E7F\s]+/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Character bigrams of a string (array of code points so marks stay attached). */
function bigrams(str) {
  const chars = Array.from(str);
  if (chars.length < 2) return chars.length ? [str] : [];
  const out = [];
  for (let i = 0; i < chars.length - 1; i += 1) out.push(chars[i] + chars[i + 1]);
  return out;
}

/** Token set for fuzzy scoring. Input must already be normalized. */
function tokenize(normalized) {
  const tokens = new Set();
  if (!normalized) return tokens;
  const words = normalized.split(' ');
  const meaningful = words.filter((w) => !STOP_WORDS.has(w));
  const source = meaningful.length ? meaningful : words;
  for (const word of source) {
    if (!word) continue;
    if (THAI_CHAR.test(word)) {
      // Split mixed tokens into Thai and non-Thai runs; Thai runs -> bigrams.
      const runs = word.match(/[\u0E00-\u0E7F]+|[^\u0E00-\u0E7F]+/g) || [];
      for (const run of runs) {
        if (THAI_CHAR.test(run)) {
          for (const bg of bigrams(run)) tokens.add(`th:${bg}`);
        } else {
          tokens.add(run);
        }
      }
    } else {
      tokens.add(word);
    }
  }
  return tokens;
}

function loadEntriesFromFile(filePath) {
  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new Error(`quiz_answer_cache: cannot read quiz cache file "${filePath}": ${err.code || err.message}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`quiz_answer_cache: invalid JSON in quiz cache file "${filePath}": ${err.message}`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`quiz_answer_cache: quiz cache file "${filePath}" must contain a JSON array`);
  }
  return parsed;
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function createQuizCache({ filePath, entries, minConfidence = 0.35 } = {}) {
  let list;
  if (entries !== undefined) {
    if (!Array.isArray(entries)) throw new Error('quiz_answer_cache: entries must be an array');
    list = entries;
  } else if (filePath) {
    list = loadEntriesFromFile(filePath);
  } else {
    throw new Error('quiz_answer_cache: either filePath or entries is required');
  }

  const records = [];            // [{ question, answer, tokenSets: Set[] }]
  const exactIndex = new Map();  // normalized key -> record index
  const invertedIndex = new Map(); // token -> Set<record index>

  for (const entry of list) {
    if (!entry || typeof entry.question !== 'string' || typeof entry.answer !== 'string') continue;
    const question = entry.question.trim();
    const answer = entry.answer.trim();
    if (!question || !answer) continue;

    const variants = [question];
    if (Array.isArray(entry.aliases)) {
      for (const alias of entry.aliases) if (typeof alias === 'string' && alias.trim()) variants.push(alias);
    }

    const idx = records.length;
    const record = { question, answer, tokenSets: [] };
    for (const variant of variants) {
      const key = normalize(variant);
      if (!key) continue;
      if (!exactIndex.has(key)) exactIndex.set(key, idx); // first entry wins on duplicates
      const tokens = tokenize(key);
      if (tokens.size === 0) continue;
      record.tokenSets.push(tokens);
      for (const t of tokens) {
        let bucket = invertedIndex.get(t);
        if (!bucket) {
          bucket = new Set();
          invertedIndex.set(t, bucket);
        }
        bucket.add(idx);
      }
    }
    if (record.tokenSets.length === 0 && !variants.some((v) => normalize(v))) continue;
    records.push(record);
  }

  function miss(confidence = 0) {
    return { matched: false, match_type: 'none', question: null, answer: FALLBACK_MESSAGE, confidence: round2(confidence) };
  }

  function lookup(input) {
    if (typeof input !== 'string') return miss(0);
    const key = normalize(input);
    if (!key) return miss(0);

    const exactIdx = exactIndex.get(key);
    if (exactIdx !== undefined) {
      const r = records[exactIdx];
      return { matched: true, match_type: 'exact', question: r.question, answer: r.answer, confidence: 1 };
    }

    const queryTokens = tokenize(key);
    if (queryTokens.size === 0) return miss(0);

    // Candidate generation via inverted index.
    const candidates = new Set();
    for (const t of queryTokens) {
      const bucket = invertedIndex.get(t);
      if (bucket) for (const idx of bucket) candidates.add(idx);
    }

    let bestScore = 0;
    let bestIdx = -1;
    for (const idx of candidates) {
      for (const set of records[idx].tokenSets) {
        let overlap = 0;
        for (const t of queryTokens) if (set.has(t)) overlap += 1;
        const dice = (2 * overlap) / (queryTokens.size + set.size);
        if (dice > bestScore) {
          bestScore = dice;
          bestIdx = idx;
        }
      }
    }

    if (bestIdx >= 0 && bestScore >= minConfidence) {
      const r = records[bestIdx];
      // Non-exact matches never report full confidence.
      const confidence = Math.min(0.99, round2(bestScore));
      return { matched: true, match_type: 'fuzzy', question: r.question, answer: r.answer, confidence };
    }
    return miss(bestScore);
  }

  return {
    get size() {
      return records.length;
    },
    lookup,
  };
}

module.exports = { createQuizCache, normalize, FALLBACK_MESSAGE };
