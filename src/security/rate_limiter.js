'use strict';

// Fixed-window failure counters + client IP resolution + bounded async semaphore.
// createRateLimiter is in-memory and per-process (unit tests, single-process tools).
// The server uses the SQLite-backed limiter in src/storage/limit_store.js, which survives restarts.

const net = require('node:net');

/**
 * createRateLimiter({ windowMs, max, maxKeys, now })
 *  .blocked(key) -> boolean      (true once `max` hits in the current window)
 *  .hit(key)     -> count        (records one hit)
 *  .reset(key)
 *  .size
 * Memory is bounded: when maxKeys is reached, expired entries are swept first,
 * then the oldest entries are evicted (Map keeps insertion order). Never a full clear().
 */
function createRateLimiter({ windowMs, max, maxKeys = 50000, now = Date.now } = {}) {
  if (!(windowMs > 0) || !(max > 0)) throw new Error('rate limiter: windowMs and max must be > 0');
  const entries = new Map(); // key -> { count, start }

  function live(key) {
    const e = entries.get(key);
    if (!e) return null;
    if (now() - e.start >= windowMs) {
      entries.delete(key);
      return null;
    }
    return e;
  }

  function sweep() {
    const t = now();
    for (const [k, e] of entries) if (t - e.start >= windowMs) entries.delete(k);
    while (entries.size >= maxKeys) entries.delete(entries.keys().next().value);
  }

  return {
    blocked(key) {
      const e = live(key);
      return !!e && e.count >= max;
    },
    hit(key) {
      const e = live(key);
      if (e) {
        e.count += 1;
        return e.count;
      }
      if (entries.size >= maxKeys) sweep();
      entries.set(key, { count: 1, start: now() });
      return 1;
    },
    reset(key) {
      entries.delete(key);
    },
    get size() {
      return entries.size;
    },
  };
}

function normalizeIp(ip) {
  if (typeof ip !== 'string') return null;
  let v = ip.trim();
  if (v.startsWith('::ffff:') && net.isIPv4(v.slice(7))) v = v.slice(7);
  return net.isIP(v) ? v : null;
}

/**
 * clientIp(req, trustProxy)
 *  trustProxy = 0/false (default): socket address only; X-Forwarded-For is ignored (cannot be spoofed).
 *  trustProxy = N > 0: N trusted proxy hops in front of the app. The client is the N-th address
 *  from the right of [...X-Forwarded-For, socketAddress]. Entries left of that are client-controlled.
 */
function clientIp(req, trustProxy = 0) {
  const socketIp = normalizeIp(req.socket && req.socket.remoteAddress) || 'unknown';
  const hops = trustProxy === true ? 1 : Number(trustProxy) || 0;
  if (hops <= 0) return socketIp;
  const raw = req.headers['x-forwarded-for'];
  const xff = (Array.isArray(raw) ? raw.join(',') : String(raw || ''))
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const chain = [...xff, socketIp];
  const idx = chain.length - 1 - hops;
  if (idx < 0) return normalizeIp(chain[0]) || socketIp;
  return normalizeIp(chain[idx]) || socketIp;
}

/**
 * createSemaphore({ concurrency, maxQueue, maxPerKey })
 *  .run(fn, key?) -> fn's result; rejects Error code 'BUSY' when the queue is full,
 *  or code 'BUSY_KEY' when `key` already holds maxPerKey running + waiting jobs.
 * Caps concurrent scrypt jobs so they cannot occupy the whole libuv threadpool (fs, dns, zlib share it).
 * maxPerKey (keyed by client IP bucket) stops one client from filling the shared queue and
 * turning every other user's login into 503.
 */
function createSemaphore({ concurrency = 2, maxQueue = 64, maxPerKey = Infinity } = {}) {
  let active = 0;
  const queue = [];
  const perKey = new Map(); // key -> running + waiting jobs
  function release(key) {
    if (key === undefined) return;
    const n = (perKey.get(key) || 1) - 1;
    if (n <= 0) perKey.delete(key);
    else perKey.set(key, n);
  }
  function next() {
    if (active >= concurrency || queue.length === 0) return;
    active += 1;
    const { fn, key, resolve, reject } = queue.shift();
    Promise.resolve()
      .then(fn)
      .then(resolve, reject)
      .finally(() => {
        active -= 1;
        release(key);
        next();
      });
  }
  return {
    run(fn, key) {
      if (queue.length >= maxQueue) {
        const err = new Error('server busy');
        err.code = 'BUSY';
        return Promise.reject(err);
      }
      if (key !== undefined) {
        const n = perKey.get(key) || 0;
        if (n >= maxPerKey) {
          const err = new Error('too many concurrent jobs for this client');
          err.code = 'BUSY_KEY';
          return Promise.reject(err);
        }
        perKey.set(key, n + 1);
      }
      return new Promise((resolve, reject) => {
        queue.push({ fn, key, resolve, reject });
        next();
      });
    },
    get active() {
      return active;
    },
    get pending() {
      return queue.length;
    },
    get keys() {
      return perKey.size;
    },
  };
}

module.exports = { createRateLimiter, clientIp, normalizeIp, createSemaphore };
