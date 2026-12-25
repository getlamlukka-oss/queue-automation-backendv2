'use strict';

/**
 * quiz_answer_cache — in-memory trivia answer index.
 *
 * Contract (docs/CONTRACTS.md):
 *   const { createQuizCache, normalize, FALLBACK_MESSAGE } = require('./src/workers/quiz_answer_cache');
 *   const cache = createQuizCache({ filePath, entries, minConfidence = 0.35 });
 *   cache.size
 *   cache.lookup(question) -> { matched, match_type: 'exact'|'fuzzy'|'none', question, answer, confidence, needs_review }
 *
 * Matching:
 *   1. exact   — normalized question or alias equals a normalized key -> confidence 1.0
 *   2. fuzzy   — Dice coefficient over token sets (words; Thai runs also contribute
 *                character bigrams because Thai is written without spaces).
 *                Best score >= minConfidence -> confidence rounded to 2 dp, capped at 0.99.
 *                A candidate is only eligible when its guard signature equals the
 *                query's (see GUARD_GROUPS): opposite words (first/last, min/max,
 *                strong/weak, start/end, daily/weekly, element names), short
 *                acronyms (HP/MP/XP/ATK…) and numbers must agree exactly, because a
 *                question that differs only in one of those asks something else.
 *   3. none    — FALLBACK_MESSAGE, confidence = best score seen (or 0).
 *
 * needs_review is true for everything except an exact match: callers must not
 * mark a fuzzy hit as answered.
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

// Mutually exclusive word classes. Within a group, the set of classes a query
// mentions must equal the set the cached variant mentions, otherwise the
// variant is not a fuzzy candidate ("first boss" must never answer "last boss").
// en: whole-word match on Latin tokens. th: substring match on Thai text
// (Thai has no spaces); patterns are matched longest-first and consumed so a
// longer word does not also count as a shorter one inside it.
const GUARD_GROUPS = [
  {
    name: 'order',
    classes: {
      first: { en: ['first', '1st', 'initial', 'earliest'], th: ['แรก'] },
      last: { en: ['last', 'final', 'ultimate', 'latest'], th: ['สุดท้าย'] },
    },
  },
  {
    name: 'extreme',
    classes: {
      min: { en: ['min', 'minimum', 'minimal', 'lowest', 'smallest'], th: ['ต่ำที่สุด', 'ต่ำสุด', 'น้อยที่สุด', 'น้อยสุด', 'ขั้นต่ำ'] },
      max: { en: ['max', 'maximum', 'maximal', 'highest', 'largest', 'biggest', 'cap'], th: ['สูงที่สุด', 'สูงสุด', 'มากที่สุด', 'มากสุด'] },
    },
  },
  {
    name: 'matchup',
    classes: {
      strong: { en: ['strong', 'stronger', 'strongest', 'beat', 'beats', 'win', 'wins'], th: ['ชนะ'] },
      weak: { en: ['weak', 'weaker', 'weakest', 'lose', 'loses'], th: ['แพ้'] },
      // "X weakness" means what beats X, which is not "what is X weak against".
      weakness: { en: ['weakness', 'weaknesses'], th: ['จุดอ่อน'] },
    },
  },
  {
    name: 'phase',
    classes: {
      start: { en: ['start', 'starts', 'starting', 'begin', 'begins', 'beginning', 'open', 'opens'], th: ['เริ่ม'] },
      end: { en: ['end', 'ends', 'ending', 'finish', 'finishes', 'close', 'closes', 'closing'], th: ['สิ้นสุด', 'จบ'] },
    },
  },
  {
    name: 'period',
    classes: {
      daily: { en: ['daily'], th: ['รายวัน', 'ประจำวัน'] },
      weekly: { en: ['weekly'], th: ['รายสัปดาห์', 'ประจำสัปดาห์'] },
      monthly: { en: ['monthly'], th: ['รายเดือน', 'ประจำเดือน'] },
    },
  },
  {
    name: 'rarity',
    classes: {
      rare: { en: ['rare', 'rarer', 'rarest'], th: ['หายาก'] },
      common: { en: ['common', 'commonest'], th: ['ทั่วไป'] },
    },
  },
  {
    // Thai element names are short and appear inside other words, so they only
    // count after ธาตุ ("element").
    name: 'element',
    classes: {
      fire: { en: ['fire'], th: ['ธาตุไฟ'] },
      water: { en: ['water'], th: ['ธาตุน้ำ'] },
      ice: { en: ['ice'], th: ['ธาตุน้ำแข็ง'] },
      wood: { en: ['wood'], th: ['ธาตุไม้'] },
      earth: { en: ['earth'], th: ['ธาตุดิน'] },
      wind: { en: ['wind'], th: ['ธาตุลม'] },
      lightning: { en: ['lightning', 'thunder'], th: ['ธาตุสายฟ้า', 'ธาตุไฟฟ้า'] },
      light: { en: ['light'], th: ['ธาตุแสง'] },
      dark: { en: ['dark', 'darkness'], th: ['ธาตุมืด', 'ธาตุความมืด'] },
    },
  },
];

// Pre-compiled lookup tables for the guard groups.
const GUARD_EN = new Map(); // word -> [{ group, cls }]
const GUARD_TH = [];        // [{ pattern, group, cls }] longest pattern first
for (const g of GUARD_GROUPS) {
  for (const [cls, def] of Object.entries(g.classes)) {
    for (const w of def.en) {
      if (!GUARD_EN.has(w)) GUARD_EN.set(w, []);
      GUARD_EN.get(w).push({ group: g.name, cls });
    }
    for (const t of def.th) GUARD_TH.push({ pattern: t, group: g.name, cls });
  }
}
GUARD_TH.sort((a, b) => b.pattern.length - a.pattern.length);

// Game acronyms recognised even when typed in lowercase. Any other 2-4 letter
// token written in capitals (e.g. "AOE") is also treated as an acronym.
const KNOWN_ACRONYMS = new Set([
  'hp', 'mp', 'xp', 'exp', 'sp', 'ap', 'atk', 'def', 'dps', 'dmg', 'aoe', 'pvp', 'pve',
  'npc', 'mvp', 'spd', 'cd', 'cc', 'dot', 'hot',
]);
const UPPER_ACRONYM = /(?<![A-Za-z0-9])[A-Z][A-Z0-9]{1,3}(?![A-Za-z0-9])/g;

/**
 * Guard signature of one question variant: which guard classes, acronyms and
 * numbers it mentions. Two signatures must be equal for a fuzzy match.
 */
function guardSignature(raw, normalized) {
  const parts = [];
  const latin = normalized.split(/[\s\u0E00-\u0E7F]+/).filter(Boolean);
  const classes = new Set();
  for (const w of latin) {
    const hits = GUARD_EN.get(w);
    if (hits) for (const h of hits) classes.add(`${h.group}:${h.cls}`);
  }
  let thai = (normalized.match(/[\u0E00-\u0E7F]+/g) || []).join(' ');
  for (const { pattern, group, cls } of GUARD_TH) {
    if (thai.includes(pattern)) {
      classes.add(`${group}:${cls}`);
      thai = thai.split(pattern).join(' ');
    }
  }
  parts.push(...classes);

  const acronyms = new Set();
  for (const w of latin) if (KNOWN_ACRONYMS.has(w)) acronyms.add(w);
  // Capitals only signal an acronym when the text is not written all in capitals.
  if (typeof raw === 'string' && /[a-z]/.test(raw)) {
    for (const m of raw.normalize('NFKC').match(UPPER_ACRONYM) || []) {
      const w = m.toLowerCase();
      if (!GUARD_EN.has(w) && !STOP_WORDS.has(w)) acronyms.add(w);
    }
  }
  for (const a of acronyms) parts.push(`acr:${a}`);

  for (const w of latin) if (/^\d+$/.test(w)) parts.push(`num:${Number(w)}`);

  return Array.from(new Set(parts)).sort().join('|');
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

  const records = [];            // [{ question, answer, variants: [{ tokens: Set, guard: string }] }]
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
    const record = { question, answer, variants: [] };
    for (const variant of variants) {
      const key = normalize(variant);
      if (!key) continue;
      if (!exactIndex.has(key)) exactIndex.set(key, idx); // first entry wins on duplicates
      const tokens = tokenize(key);
      if (tokens.size === 0) continue;
      record.variants.push({ tokens, guard: guardSignature(variant, key) });
      for (const t of tokens) {
        let bucket = invertedIndex.get(t);
        if (!bucket) {
          bucket = new Set();
          invertedIndex.set(t, bucket);
        }
        bucket.add(idx);
      }
    }
    if (record.variants.length === 0 && !variants.some((v) => normalize(v))) continue;
    records.push(record);
  }

  function miss(confidence = 0) {
    return {
      matched: false,
      match_type: 'none',
      question: null,
      answer: FALLBACK_MESSAGE,
      confidence: round2(confidence),
      needs_review: true,
    };
  }

  function lookup(input) {
    if (typeof input !== 'string') return miss(0);
    const key = normalize(input);
    if (!key) return miss(0);

    const exactIdx = exactIndex.get(key);
    if (exactIdx !== undefined) {
      const r = records[exactIdx];
      return { matched: true, match_type: 'exact', question: r.question, answer: r.answer, confidence: 1, needs_review: false };
    }

    const queryTokens = tokenize(key);
    if (queryTokens.size === 0) return miss(0);
    const queryGuard = guardSignature(input, key);

    // Candidate generation via inverted index.
    const candidates = new Set();
    for (const t of queryTokens) {
      const bucket = invertedIndex.get(t);
      if (bucket) for (const idx of bucket) candidates.add(idx);
    }

    let bestScore = 0;
    let bestIdx = -1;
    for (const idx of candidates) {
      for (const { tokens: set, guard } of records[idx].variants) {
        // Opposite words, acronyms and numbers must agree exactly.
        if (guard !== queryGuard) continue;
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
      return { matched: true, match_type: 'fuzzy', question: r.question, answer: r.answer, confidence, needs_review: true };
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

module.exports = { createQuizCache, normalize, guardSignature, FALLBACK_MESSAGE };
