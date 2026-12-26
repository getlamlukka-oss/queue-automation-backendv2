'use strict';

// Fixed-window rate limits (counted in SQLite) + client IP resolution + bounded async semaphore.

const net = require('node:net');

/**
 * createRateLimiter({ store, name, windowMs, max, keyOf })
 *  .exceeded(key) -> boolean   counts one hit; true once the window holds more than `max`
 *  .reset(key)
 * Counters live in the store's rate_limits table, so a restart or a second process on the
 * same file does not reset them. keyOf turns the raw key (IP, user ID) into what is stored,
 * so raw IPs and IDs never reach disk. Expired rows go in the server's purge sweep.
 */
function createRateLimiter({ store, name, windowMs, max, keyOf = String } = {}) {
  if (!store || !/^[a-z_]{1,32}$/.test(String(name)) || !(windowMs > 0) || !(max > 0)) {
    throw new Error('rate limiter: store, name, windowMs > 0 and max > 0 are required');
  }
  const k = (key) => `${name}:${keyOf(String(key))}`;
  return {
    exceeded: (key) => store.hitLimit(k(key), windowMs) > max,
    reset: (key) => store.resetLimit(k(key)),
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
 *  .run(fn, key?) -> fn's result; rejects Error code 'BUSY' when the queue is full, or
 *  'BUSY_KEY' when `key` already holds maxPerKey running + waiting jobs.
 * Caps concurrent scrypt jobs so they cannot occupy the whole libuv threadpool (fs, dns, zlib share it).
 * maxPerKey (keyed by client IP) stops one client from filling the queue and 503-ing everyone else.
 */
function createSemaphore({ concurrency = 2, maxQueue = 64, maxPerKey = Infinity } = {}) {
  let active = 0;
  const queue = [];
  const perKey = new Map(); // key -> running + waiting jobs
  const busy = (code, message) => Object.assign(new Error(message), { code });
  function next() {
    if (active >= concurrency || queue.length === 0) return;
    active += 1;
    const { fn, key, resolve, reject } = queue.shift();
    Promise.resolve()
      .then(fn)
      .then(resolve, reject)
      .finally(() => {
        active -= 1;
        if (key !== undefined) {
          const n = perKey.get(key) - 1;
          if (n > 0) perKey.set(key, n);
          else perKey.delete(key);
        }
        next();
      });
  }
  return {
    run(fn, key) {
      if (queue.length >= maxQueue) return Promise.reject(busy('BUSY', 'server busy'));
      if (key !== undefined) {
        const n = perKey.get(key) || 0;
        if (n >= maxPerKey) return Promise.reject(busy('BUSY_KEY', 'too many jobs for this client'));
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
  };
}

/** Rate-limit key for an IP: IPv4 as-is, IPv6 bucketed to its /64 (one subscriber usually owns the whole /64). */
function ipBucket(ip) {
  if (!net.isIPv6(ip)) return ip;
  const [head, tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const full = [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  return full.slice(0, 4).map((x) => x.toLowerCase().padStart(4, '0')).join(':') + '::/64';
}

module.exports = { createRateLimiter, clientIp, normalizeIp, createSemaphore, ipBucket };
