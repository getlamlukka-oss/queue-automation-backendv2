'use strict';

/**
 * time_window_scheduler — detects active / upcoming quiz phases and reward claim windows.
 *
 * Contract (docs/CONTRACTS.md):
 *   const { createScheduler, loadWindows } = require('./src/queue/time_window_scheduler');
 *   const s = createScheduler({ windows, intervalMs = 30000, upcomingMs = 15*60*1000, now = Date.now, onAlert = () => {}, claim });
 *   s.check()     -> [{ id, title, type, window_status: 'active'|'upcoming', expires_at ISO }]
 *   s.getAlerts() -> last computed alerts
 *   s.start() / s.stop() / s.isRunning()
 *
 * Window shapes:
 *   absolute: { id, title, type: 'quiz'|'reward', start: ISO, end: ISO }
 *   daily:    { id, title, type, daily: { start: 'HH:MM', durationMinutes, utcOffsetMinutes = 420 } }
 *
 * Status rules:
 *   active   : start <= now < end
 *   upcoming : now < start <= now + upcomingMs
 *   past windows and windows further away than upcomingMs produce no alert.
 *
 * Restart-safe dedupe (optional `claim`):
 *   claim(dedupeKey, { expiresAtMs, nowMs }) -> boolean, called synchronously before onAlert.
 *   onAlert fires only when claim returns true. If claim throws, nothing fires and the
 *   transition is retried on the next check(). onAlert receives (alert, { dedupeKey }).
 *   Without `claim`, dedupe is in-memory only (fires again after a restart).
 *   See src/queue/fired_ledger.js for the SQLite-backed claim.
 *
 * expires_at choice: for BOTH statuses expires_at is the window's END time. An alert
 * stays relevant to the player until the window closes (an upcoming quiz is still
 * worth showing right up until it is over; it simply flips to 'active' at start),
 * and it is what the store uses to drop stale alerts. Using `start` for upcoming
 * alerts would make them vanish exactly when the window becomes playable.
 */

const fs = require('node:fs');
const { dedupeKey } = require('./fired_ledger');

const DAY_MS = 24 * 60 * 60 * 1000;
const MINUTE_MS = 60 * 1000;
const VALID_TYPES = new Set(['quiz', 'reward']);
const HHMM = /^([01]\d|2[0-3]):([0-5]\d)$/;

/** Read a JSON array of windows. Missing file -> []. Invalid JSON / non-array -> Error. */
function loadWindows(filePath) {
  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') return [];
    throw new Error(`time_window_scheduler: cannot read windows file "${filePath}": ${err.code || err.message}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`time_window_scheduler: invalid JSON in windows file "${filePath}": ${err.message}`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`time_window_scheduler: windows file "${filePath}" must contain a JSON array`);
  }
  return parsed;
}

/** Validate + normalize one window definition. Returns null when invalid (never throws). */
function normalizeWindow(w) {
  if (!w || typeof w !== 'object') return null;
  if (typeof w.id !== 'string' || !w.id.trim()) return null;
  if (typeof w.title !== 'string' || !w.title.trim()) return null;
  if (!VALID_TYPES.has(w.type)) return null;

  const base = { id: w.id.trim(), title: w.title.trim(), type: w.type };

  if (w.daily && typeof w.daily === 'object') {
    const { start, durationMinutes } = w.daily;
    const offset = w.daily.utcOffsetMinutes === undefined ? 420 : w.daily.utcOffsetMinutes;
    const m = typeof start === 'string' ? HHMM.exec(start) : null;
    if (!m) return null;
    if (typeof durationMinutes !== 'number' || !Number.isFinite(durationMinutes)) return null;
    if (durationMinutes <= 0 || durationMinutes > 24 * 60) return null;
    if (!Number.isInteger(offset) || offset < -14 * 60 || offset > 14 * 60) return null;
    return {
      ...base,
      kind: 'daily',
      startMinuteOfDay: Number(m[1]) * 60 + Number(m[2]),
      durationMs: durationMinutes * MINUTE_MS,
      offsetMs: offset * MINUTE_MS,
    };
  }

  if (typeof w.start === 'string' && typeof w.end === 'string') {
    const startMs = Date.parse(w.start);
    const endMs = Date.parse(w.end);
    if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) return null;
    return { ...base, kind: 'absolute', startMs, endMs };
  }
  return null;
}

/** Occurrences [{startMs,endMs}] of a window that could be relevant around nowMs. */
function occurrences(win, nowMs) {
  if (win.kind === 'absolute') return [{ startMs: win.startMs, endMs: win.endMs }];
  // Local "day start" in the window's UTC offset, expressed back in UTC ms.
  const localNow = nowMs + win.offsetMs;
  const localDayStart = Math.floor(localNow / DAY_MS) * DAY_MS;
  const todayStartUtc = localDayStart - win.offsetMs + win.startMinuteOfDay * MINUTE_MS;
  // Yesterday (may still be running past midnight), today, tomorrow (may be upcoming soon).
  return [-1, 0, 1].map((d) => {
    const startMs = todayStartUtc + d * DAY_MS;
    return { startMs, endMs: startMs + win.durationMs };
  });
}

function statusFor(occ, nowMs, upcomingMs) {
  if (occ.startMs <= nowMs && nowMs < occ.endMs) return 'active';
  if (nowMs < occ.startMs && occ.startMs <= nowMs + upcomingMs) return 'upcoming';
  return null;
}

function createScheduler({
  windows,
  intervalMs = 30000,
  upcomingMs = 15 * 60 * 1000,
  now = Date.now,
  onAlert = () => {},
  claim = null,
} = {}) {
  const defs = [];
  const seenIds = new Set();
  for (const w of Array.isArray(windows) ? windows : []) {
    const n = normalizeWindow(w);
    if (!n || seenIds.has(n.id)) continue; // skip invalid and duplicate ids
    seenIds.add(n.id);
    defs.push(n);
  }

  const lastState = new Map(); // window id -> `${status}@${occurrenceStartMs}`
  let alerts = [];
  let timer = null;

  function currentNow() {
    const v = typeof now === 'function' ? now() : Date.now();
    return v instanceof Date ? v.getTime() : Number(v);
  }

  function emit(alert, meta) {
    try {
      const r = onAlert({ ...alert }, { ...meta });
      if (r && typeof r.catch === 'function') r.catch(() => {});
    } catch {
      // onAlert errors must never break the scheduler.
    }
  }

  function check() {
    const nowMs = currentNow();
    const found = [];
    for (const win of defs) {
      let best = null;
      for (const occ of occurrences(win, nowMs)) {
        const status = statusFor(occ, nowMs, upcomingMs);
        if (!status) continue;
        // Prefer an active occurrence; otherwise the nearest upcoming one.
        if (!best || (status === 'active' && best.status !== 'active') ||
            (status === best.status && occ.startMs < best.occ.startMs)) {
          best = { status, occ };
        }
      }
      if (best) found.push({ win, ...best });
    }

    found.sort((a, b) => {
      if (a.status !== b.status) return a.status === 'active' ? -1 : 1;
      return a.occ.startMs - b.occ.startMs || a.win.id.localeCompare(b.win.id);
    });

    const next = found.map(({ win, status, occ }) => ({
      id: win.id,
      title: win.title,
      type: win.type,
      window_status: status,
      expires_at: new Date(occ.endMs).toISOString(), // END for both statuses — see header comment
    }));

    // Fire onAlert only on transitions (new window, status change, or new daily occurrence).
    const present = new Set();
    found.forEach(({ win, status, occ }, i) => {
      present.add(win.id);
      const key = `${status}@${occ.startMs}`;
      if (lastState.get(win.id) === key) return;
      const dk = dedupeKey(win.id, status, occ.startMs);
      if (typeof claim === 'function') {
        let won;
        try {
          won = claim(dk, { expiresAtMs: occ.endMs, nowMs }) === true;
        } catch {
          return; // could not record the claim: do not fire, retry next tick
        }
        lastState.set(win.id, key);
        if (!won) return; // already sent by an earlier process / another instance
      } else {
        lastState.set(win.id, key);
      }
      emit(next[i], { dedupeKey: dk });
    });
    for (const id of lastState.keys()) if (!present.has(id)) lastState.delete(id);

    alerts = next;
    return next.map((a) => ({ ...a }));
  }

  function safeCheck() {
    try {
      check();
    } catch {
      // Never let a timer tick throw.
    }
  }

  function start() {
    if (timer) return;
    safeCheck();
    timer = setInterval(safeCheck, intervalMs);
    if (typeof timer.unref === 'function') timer.unref(); // never keep the process alive
  }

  function stop() {
    if (!timer) return;
    clearInterval(timer);
    timer = null;
  }

  return {
    check,
    getAlerts: () => alerts.map((a) => ({ ...a })),
    start,
    stop,
    isRunning: () => timer !== null,
  };
}

module.exports = { createScheduler, loadWindows };
