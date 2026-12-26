'use strict';

// Game Companion Platform — HTTP integration layer (lead).
// Zero dependencies: node:http + modules from src/. Contracts: docs/CONTRACTS.md

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { createStore } = require('./src/storage/sqlite_store');
const { createQuizCache } = require('./src/workers/quiz_answer_cache');
const { createChapterCache } = require('./src/workers/chapter_answer_cache');
const { createScheduler, loadWindows } = require('./src/queue/time_window_scheduler');
const { createFiredLedger } = require('./src/queue/fired_ledger');
const { createWebhookNotifier } = require('./src/workers/webhook_notifier');
const { createRateLimiter, clientIp, createSemaphore, ipBucket } = require('./src/security/rate_limiter');

const ROOT = __dirname;
const COOKIE_NAME = 'sid';
const DEVICE_COOKIE = 'did';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 16 * 1024;
const MAX_QUESTION_LEN = 500;
// Threat: a bearer token in the request target leaks into proxy/CDN access logs, browser history and
// Referer headers, where this process can't redact it. Policy: any access/refresh/id token KEY in the
// target (query, path, fragment; any case; _ - . or no separator; [] suffix; %-encoded up to 3 times)
// -> 400 before routing. Anchored on key boundaries, so values such as "?q=id token" or "?id=&token=1"
// are not false positives.
const TOKEN_KEY_RE = /(?:^|[?&;#/])(?:access|refresh|id)[-_.]?token(?:\[\])?(?=$|[=&;#/])/;
const POINTER_TTL_MS = 90 * 24 * 60 * 60 * 1000;
const PURGE_INTERVAL_MS = 10 * 60 * 1000;

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
};
const HTML_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
  "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

class HttpError extends Error {
  constructor(status, error) {
    super(error);
    this.status = status;
    this.error = error;
  }
}

/** Decodes %XX byte-wise (never throws on bad UTF-8; only ASCII key names matter) until stable or 3 passes. */
function hasTokenInUrl(target) {
  let s = String(target || '');
  for (let i = 0; i < 3 && s.includes('%'); i += 1) {
    s = s.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }
  return TOKEN_KEY_RE.test(s.toLowerCase());
}

function parseCookies(header) {
  const out = {};
  if (typeof header !== 'string') return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    if (!k || k in out) continue;
    out[k] = part.slice(i + 1).trim();
  }
  return out;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const ctype = String(req.headers['content-type'] || '').toLowerCase();
    if (!ctype.startsWith('application/json')) {
      // Drain so the socket can be reused, then reject.
      req.resume();
      return reject(new HttpError(415, 'unsupported_media_type'));
    }
    const declared = Number(req.headers['content-length'] || 0);
    if (declared > MAX_BODY_BYTES) {
      req.resume();
      return reject(new HttpError(413, 'payload_too_large'));
    }
    let size = 0;
    const chunks = [];
    let done = false;
    req.on('data', (c) => {
      if (done) return;
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        done = true;
        req.resume();
        return reject(new HttpError(413, 'payload_too_large'));
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) return resolve({});
      try {
        const v = JSON.parse(raw);
        if (!v || typeof v !== 'object' || Array.isArray(v)) {
          return reject(new HttpError(400, 'invalid_json'));
        }
        resolve(v);
      } catch {
        reject(new HttpError(400, 'invalid_json'));
      }
    });
    req.on('error', () => {
      if (done) return;
      done = true;
      reject(new HttpError(400, 'bad_request'));
    });
  });
}

function createServer(opts = {}) {
  const {
    dbPath,
    sessionSecret,
    nodeEnv = process.env.NODE_ENV || 'development',
    quizCachePath = path.join(ROOT, 'json', 'quiz_cache.json'),
    chapterCachePath = path.join(ROOT, 'json', 'chapter_cache.json'),
    windows,
    windowsPath = path.join(ROOT, 'json', 'event_windows.json'),
    schedulerIntervalMs = 30000,
    purgeIntervalMs = PURGE_INTERVAL_MS,
    webhookUrl,
    logger = console,
    now,
    fetchImpl,
    trustProxy = 0, // number of trusted reverse-proxy hops; 0 = ignore X-Forwarded-For
    limits = {},
  } = opts;
  const lim = {
    windowMs: 15 * 60 * 1000,
    loginPerIp: 30, // all attempts from one IP per window (counted before hashing)
    loginPerId: 10, // attempts against one ID per window from any IP without a trusted-device cookie; reset on success
    loginPerDevice: 10, // attempts per trusted-device cookie per window (instead of loginPerId)
    deviceTtlMs: 180 * 24 * 60 * 60 * 1000, // lifetime of the trusted-device cookie
    passwordChangePerSession: 5, // /auth/password attempts per session per window; over it the session is revoked
    registerWindowMs: 60 * 60 * 1000,
    registerPerIp: 20,
    hashConcurrency: 2, // concurrent scrypt jobs (libuv threadpool default is 4)
    hashMaxQueue: 64, // waiting scrypt jobs before 503
    hashMaxPerClient: 4, // running + waiting scrypt jobs per client IP before 429
    ...limits,
  };

  if (!dbPath) throw new Error('createServer: dbPath is required');
  if (!Number.isFinite(purgeIntervalMs) || purgeIntervalMs < 10) {
    throw new Error('createServer: purgeIntervalMs must be a number >= 10');
  }
  const isProd = nodeEnv === 'production';
  let secret = sessionSecret;
  if (!secret || String(secret).length < 32) {
    if (isProd) throw new Error('SESSION_SECRET must be set (>= 32 chars) in production');
    secret = secret || crypto.randomBytes(32).toString('hex');
  }

  const log = {
    info: (...a) => (logger.info || logger.log || (() => {})).apply(logger, a),
    warn: (...a) => (logger.warn || logger.log || (() => {})).apply(logger, a),
    error: (...a) => (logger.error || logger.log || (() => {})).apply(logger, a),
  };

  const store = createStore({ dbPath });
  const quizCache = createQuizCache({ filePath: quizCachePath });
  // Read-only: loaded once, never written, never sent anywhere. Missing file = empty.
  const chapterCache = createChapterCache({ filePath: chapterCachePath });
  const notifier = createWebhookNotifier({
    url: webhookUrl,
    logger: log,
    ...(fetchImpl ? { fetchImpl } : {}),
  });
  // Durable "already sent" ledger in the same SQLite file: a restart or a second
  // replica must not re-send webhooks for windows that already fired.
  const firedLedger = createFiredLedger({ dbPath });
  const pendingAlerts = new Set();
  const scheduler = createScheduler({
    windows: Array.isArray(windows) ? windows : loadWindows(windowsPath),
    intervalMs: schedulerIntervalMs,
    ...(now ? { now } : {}),
    claim: (key, info) => firedLedger.claim(key, info),
    onAlert: (alert, { dedupeKey } = {}) => {
      // Fire-and-forget; notifier never throws and redacts its payload/logs.
      // Claimed before send (at-most-once). A definite delivery failure releases the
      // claim so the next restart can retry it; this process will not re-send it.
      const p = notifier
        .notify({ event: 'window_alert', data: alert })
        .then((r) => {
          if (r && !r.delivered && !r.skipped && dedupeKey) firedLedger.release(dedupeKey);
        })
        .catch(() => {})
        .finally(() => pendingAlerts.delete(p));
      pendingAlerts.add(p);
    },
  });

  /** Resolves when every in-flight webhook from the scheduler has settled. */
  async function flushAlerts() {
    while (pendingAlerts.size) await Promise.allSettled([...pendingAlerts]);
  }

  const indexHtmlPath = path.join(ROOT, 'public', 'index.html');

  /**
   * The one keyed hash in this file: external refs, limiter keys, trusted-device cookies.
   * Key = session secret, so rotating SESSION_SECRET voids device cookies and starts limiter
   * counters fresh. Invariant: mac(x) with one part equals the HMAC this file always used for
   * refs, so refs stored before this change stay comparable.
   */
  function mac(...parts) {
    return crypto.createHmac('sha256', secret).update(parts.join('\0')).digest('hex');
  }

  // Counted in SQLite (rate_limits): a restart or a second process on the same file does not reset
  // them. Keys are HMACed, so raw IPs, IDs and session tokens never reach disk.
  const limiter = (name, windowMs, max) =>
    createRateLimiter({ store, name, windowMs, max, keyOf: (k) => mac('limit', k) });
  const loginIp = limiter('login_ip', lim.windowMs, lim.loginPerIp);
  const loginId = limiter('login_id', lim.windowMs, lim.loginPerId);
  const loginDevice = limiter('login_device', lim.windowMs, lim.loginPerDevice);
  const passwordChange = limiter('password_change', lim.windowMs, lim.passwordChangePerSession);
  const registerIp = limiter('register_ip', lim.registerWindowMs, lim.registerPerIp);
  const hashSem = createSemaphore({
    concurrency: lim.hashConcurrency,
    maxQueue: lim.hashMaxQueue,
    maxPerKey: lim.hashMaxPerClient,
  });

  // Per-client key for limits: IPv6 /64, since one subscriber can rotate through a whole /64.
  const clientKey = (req) => ipBucket(clientIp(req, trustProxy));

  // Threat: scrypt floods. The semaphore bounds threadpool use (503 when the queue is full) and
  // per-client share (429), so one client can't turn every other user's login into a 503.
  async function hashJob(fn, perClientKey) {
    try {
      return await hashSem.run(fn, perClientKey);
    } catch (err) {
      if (err && err.code === 'BUSY') throw new HttpError(503, 'server_busy');
      if (err && err.code === 'BUSY_KEY') throw new HttpError(429, 'too_many_attempts');
      throw err;
    }
  }

  function setCookie(name, value, maxAgeSec, { cookiePath = '/', sameSite = 'Lax' } = {}) {
    const parts = [`${name}=${value}`, `Path=${cookiePath}`, 'HttpOnly', `SameSite=${sameSite}`, `Max-Age=${maxAgeSec}`];
    if (isProd) parts.push('Secure');
    return parts.join('; ');
  }

  const sessionCookie = (token) => setCookie(COOKIE_NAME, token, Math.floor(SESSION_TTL_MS / 1000));

  // Trusted-device cookie (OWASP "device cookies").
  // Threat: the per-ID login cap is a lockout tool; anyone can burn it for a victim's ID.
  // Fix: a browser that logged in before presents `did` and gets its own bucket instead of the cap.
  // Format: nonce.HMAC(device, id, credentialTag(id), nonce). Binding to credentialTag (a hash of the
  // stored password hash) means a password change voids every cookie issued before it, without a
  // server-side table. Path=/auth + SameSite=Strict + HttpOnly: sent only to auth routes, never cross-site.
  function deviceCookie(id) {
    const nonce = crypto.randomBytes(16).toString('base64url');
    const value = `${nonce}.${mac('device', id, store.credentialTag(id), nonce)}`;
    return setCookie(DEVICE_COOKIE, value, Math.floor(lim.deviceTtlMs / 1000), { cookiePath: '/auth', sameSite: 'Strict' });
  }

  /** The device nonce if the request carries a valid `did` for this exact ID and current password, else null. */
  function trustedDevice(req, id) {
    const m = /^([A-Za-z0-9_-]{22})\.([0-9a-f]{64})$/.exec(parseCookies(req.headers.cookie)[DEVICE_COOKIE] || '');
    const tag = m && store.credentialTag(id);
    if (!tag) return null;
    const expected = Buffer.from(mac('device', id, tag, m[1]), 'hex');
    return crypto.timingSafeEqual(expected, Buffer.from(m[2], 'hex')) ? m[1] : null;
  }

  function send(res, status, body, headers = {}) {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
      ...SECURITY_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Length': Buffer.byteLength(payload),
      ...headers,
    });
    res.end(payload);
  }

  function authOwner(req) {
    const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
    if (!token) return null;
    try {
      return store.getSessionOwner(token);
    } catch {
      return null;
    }
  }

  function requireAuth(req) {
    const owner = authOwner(req);
    if (!owner) throw new HttpError(401, 'unauthorized');
    return owner;
  }

  // Invariant: what is stored is always ref:<HMAC>, never client input. A client-sent "ref:<raw token>"
  // used to pass through verbatim (and a long one hit the 512-char cap as a 500).
  const pointerFromToken = (token) => 'ref:' + mac(token);

  async function route(req, res, url, method) {
    const p = url.pathname;

    if (method === 'GET' && (p === '/' || p === '/index.html')) {
      const html = await fs.promises.readFile(indexHtmlPath);
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': HTML_CSP,
        'Cache-Control': 'no-cache',
        'Content-Length': html.length,
      });
      return res.end(html);
    }

    if (method === 'GET' && p === '/health') {
      try {
        store.ping();
        return send(res, 200, { status: 'healthy', db: 'connected' });
      } catch {
        return send(res, 503, { status: 'unhealthy', db: 'disconnected' });
      }
    }

    if (method === 'POST' && p === '/auth/register') {
      const { id, password } = await readJsonBody(req);
      const ip = clientKey(req);
      if (registerIp.exceeded(ip)) throw new HttpError(429, 'too_many_attempts');
      try {
        const { owner } = await hashJob(() => store.createUser(id, password), ip);
        return send(res, 201, { status: 'OK', owner });
      } catch (err) {
        if (err && err.code === 'USER_EXISTS') throw new HttpError(409, 'user_exists');
        if (err && err.code === 'INVALID_INPUT') throw new HttpError(400, 'invalid_input');
        throw err;
      }
    }

    if (method === 'POST' && p === '/auth/login') {
      const { id, password } = await readJsonBody(req);
      if (typeof id !== 'string' || typeof password !== 'string') throw new HttpError(400, 'invalid_input');
      // Count BEFORE hashing so parallel requests can't all slip past the check (no TOCTOU window).
      // The per-ID key is the exact ID: IDs are case-sensitive, so a case-folded key let "ALICE"
      // (another account) share and, on its own successful login, reset "alice"'s counter.
      // A valid `did` replaces the per-ID cap with its own bucket (see deviceCookie).
      const ip = clientKey(req);
      const idKey = id.slice(0, 64);
      const device = trustedDevice(req, id);
      if (loginIp.exceeded(ip) || (device ? loginDevice.exceeded(device) : loginId.exceeded(idKey))) {
        throw new HttpError(429, 'too_many_attempts');
      }
      const owner = await hashJob(() => store.verifyUser(id, password), ip);
      if (!owner) throw new HttpError(401, 'invalid_credentials');
      loginId.reset(idKey);
      if (device) loginDevice.reset(device);
      const token = store.createSession(owner, SESSION_TTL_MS);
      return send(res, 200, { status: 'OK', owner }, { 'Set-Cookie': [sessionCookie(token), deviceCookie(owner)] });
    }

    if (method === 'POST' && p === '/auth/password') {
      const owner = requireAuth(req);
      const { current_password: currentPassword, new_password: newPassword } = await readJsonBody(req);
      if (typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
        throw new HttpError(400, 'invalid_input');
      }
      if (newPassword === currentPassword) throw new HttpError(400, 'password_unchanged');
      // Threat: a stolen session brute-forcing the current password here.
      // Counted per session token, never against the login per-ID bucket: sharing that bucket let the
      // thief lock the owner out of /auth/login. Over the limit the guessing session is deleted, and
      // a new session needs the password, so guesses stay bounded per successful login.
      const sid = parseCookies(req.headers.cookie)[COOKIE_NAME];
      if (passwordChange.exceeded(sid)) {
        store.deleteSession(sid);
        throw new HttpError(401, 'session_revoked');
      }
      const ip = clientKey(req);
      let result;
      try {
        result = await hashJob(() => store.changePassword(owner, currentPassword, newPassword), ip);
      } catch (err) {
        if (err && err.code === 'INVALID_INPUT') throw new HttpError(400, 'invalid_input');
        if (err && err.code === 'CONFLICT') throw new HttpError(409, 'password_changed_concurrently');
        throw err;
      }
      // 403, not 401: the session is still valid, only the current password was wrong.
      if (!result) throw new HttpError(403, 'invalid_current_password');
      passwordChange.reset(sid);
      // changePassword deleted every session of this owner (stolen ones included) and the new hash voids
      // every older `did`. Re-issue both so only this browser stays signed in and trusted.
      const token = store.createSession(owner, SESSION_TTL_MS);
      return send(res, 200, { status: 'OK', sessions_revoked: result.sessionsRevoked }, {
        'Set-Cookie': [sessionCookie(token), deviceCookie(owner)],
      });
    }

    if (method === 'POST' && p === '/auth/logout') {
      req.resume();
      const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
      if (token) {
        try {
          store.deleteSession(token);
        } catch {
          /* ignore */
        }
      }
      return send(res, 200, { status: 'OK' }, { 'Set-Cookie': setCookie(COOKIE_NAME, '', 0) });
    }

    if (method === 'POST' && p === '/auth/callback') {
      // Query-string tokens were rejected before routing (see handler).
      const owner = requireAuth(req);
      const { access_token: accessToken, state } = await readJsonBody(req);
      if (typeof accessToken !== 'string' || accessToken.length < 1 || accessToken.length > 4096) {
        throw new HttpError(400, 'invalid_access_token');
      }
      if (state !== undefined && (typeof state !== 'string' || state.length > 256)) {
        throw new HttpError(400, 'invalid_state');
      }
      const { id } = store.savePointer(owner, {
        ref: pointerFromToken(accessToken),
        state: state ?? null,
        consentStatus: 'granted',
        consentExpires: new Date(Date.now() + POINTER_TTL_MS).toISOString(),
      });
      return send(res, 200, { status: 'OK', pointer_id: id });
    }

    if (method === 'POST' && p === '/api/inquiries') {
      const owner = requireAuth(req);
      const { question } = await readJsonBody(req);
      if (typeof question !== 'string' || !question.trim() || question.length > MAX_QUESTION_LEN) {
        throw new HttpError(400, 'invalid_question');
      }
      const hit = quizCache.lookup(question);
      const rec = store.createInquiry(owner, {
        question: question.trim(),
        suggestedAnswer: hit.answer,
        confidence: hit.confidence,
        // Only an exact cache hit counts as answered; fuzzy hits are suggestions
        // that a person still has to confirm.
        status: hit.match_type === 'exact' ? 'answered' : 'pending_review',
      });
      return send(res, 200, {
        id: rec.id,
        question: rec.question,
        suggested_answer: rec.suggested_answer,
        confidence: rec.confidence,
        status: rec.status,
      });
    }

    const m = /^\/api\/inquiries\/([A-Za-z0-9-]{1,64})$/.exec(p);
    if (method === 'GET' && m) {
      const owner = requireAuth(req);
      const rec = store.getInquiry(owner, m[1]);
      if (!rec) throw new HttpError(404, 'not_found');
      return send(res, 200, rec);
    }

    // Display-only view of cached chapter answers; the player answers in the game by hand.
    const cm = /^\/api\/chapters\/([^/]{1,64})$/.exec(p);
    if (method === 'GET' && cm) {
      requireAuth(req);
      let id;
      try {
        id = decodeURIComponent(cm[1]);
      } catch {
        throw new HttpError(404, 'not_found');
      }
      const entry = chapterCache.get(id);
      if (!entry) throw new HttpError(404, 'not_found');
      return send(res, 200, entry);
    }

    if (method === 'GET' && p === '/api/alerts') {
      const owner = requireAuth(req);
      const sys = scheduler.getAlerts().map((a) => ({
        id: a.id,
        title: a.title,
        window_status: a.window_status,
        expires_at: a.expires_at,
      }));
      const mine = store.listAlerts(owner);
      return send(res, 200, { alerts: [...sys, ...mine] });
    }

    throw new HttpError(404, 'not_found');
  }

  async function handler(req, res) {
    const started = Date.now();
    const method = req.method || 'GET';
    // Runs before URL parsing, routing, auth and any log line, so a poisoned target is never echoed.
    if (hasTokenInUrl(req.url)) {
      req.resume();
      send(res, 400, { error: 'token_in_query_string_forbidden' });
      return log.info(`[http] ${method} /<redacted> 400 ${Date.now() - started}ms`);
    }
    let url;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      req.resume();
      return send(res, 400, { error: 'bad_request' });
    }
    // Log only route shapes: never the query string, never an inquiry or chapter id (client-chosen
    // path text), never a path that matched no route (it is arbitrary client text and may carry a
    // token, e.g. "/x%3Faccess_token=...").
    const logPath = (status) =>
      status === 404
        ? '/<unmatched>'
        : url.pathname
            .replace(/^\/api\/inquiries\/.+$/, '/api/inquiries/:id')
            .replace(/^\/api\/chapters\/.+$/, '/api/chapters/:id');
    const logLine = (status) => log.info(`[http] ${method} ${logPath(status)} ${status} ${Date.now() - started}ms`);

    try {
      await route(req, res, url, method);
      logLine(res.statusCode);
    } catch (err) {
      if (err instanceof HttpError) {
        if (!res.headersSent) {
          const extra = err.status === 429 ? { 'Retry-After': String(Math.ceil(lim.windowMs / 1000)) }
            : err.status === 503 ? { 'Retry-After': '1' } : {};
          // Body not fully read (401 before body, 413, 415): close instead of draining up to
          // Content-Length bytes the client claimed, which would let it hold the socket.
          if (!req.complete) extra.Connection = 'close';
          send(res, err.status, { error: err.error }, extra);
        }
        return logLine(err.status);
      }
      log.error(`[http] ${method} ${logPath(500)} 500 ${err && err.code ? err.code : 'error'}`);
      if (!res.headersSent) send(res, 500, { error: 'internal_error' });
      else res.destroy();
    }
  }

  const server = http.createServer(handler);
  server.headersTimeout = 15000;
  server.requestTimeout = 30000;
  server.keepAliveTimeout = 5000;

  let purgeTimer = null;
  let closed = false;

  /**
   * Deletes expired pointers, sessions, rate-limit rows and fired-ledger entries. Without it, rows
   * nobody reads again (abandoned sessions, one-off limiter keys) grow the file forever.
   * Independent try blocks: one sweep failing must not stall the others.
   */
  function sweep() {
    const jobs = [
      ['pointers', () => store.purgeExpiredPointers()],
      ['sessions', () => store.purgeExpiredSessions()],
      ['rate limits', () => store.purgeExpiredLimits()],
      ['fired ledger', () => firedLedger.prune(now ? Number(now()) : Date.now())],
    ];
    for (const [what, job] of jobs) {
      try {
        job();
      } catch (e) {
        log.warn(`[purge] ${what} failed ${e && e.code ? e.code : 'error'}`);
      }
    }
  }

  function listen(port = 0, host) {
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => {
        server.off('error', reject);
        scheduler.start();
        sweep(); // rows that expired while the server was down go now, not one interval later
        purgeTimer = setInterval(sweep, purgeIntervalMs);
        purgeTimer.unref();
        resolve({ port: server.address().port });
      });
    });
  }

  async function close() {
    if (closed) return;
    closed = true;
    scheduler.stop();
    if (purgeTimer) clearInterval(purgeTimer);
    purgeTimer = null;
    if (server.listening) {
      await new Promise((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeIdleConnections === 'function') server.closeIdleConnections();
        // Hard stop for lingering keep-alive / slow clients.
        const t = setTimeout(() => server.closeAllConnections && server.closeAllConnections(), 5000);
        t.unref();
      });
    }
    // Give in-flight webhooks a short chance to settle so failures can release their claim.
    await Promise.race([flushAlerts(), new Promise((r) => setTimeout(r, 2000).unref())]);
    firedLedger.close();
    store.close();
  }

  return { server, listen, close, sweep, store, quizCache, chapterCache, scheduler, notifier, flushAlerts };
}

module.exports = { createServer };

if (require.main === module) {
  const app = createServer({
    dbPath: process.env.DB_PATH || path.join(ROOT, 'data', 'app.db'),
    sessionSecret: process.env.SESSION_SECRET,
    nodeEnv: process.env.NODE_ENV,
    webhookUrl: process.env.WEBHOOK_URL || undefined,
    trustProxy: Number(process.env.TRUST_PROXY) || 0,
  });
  const port = Number(process.env.PORT) || 3000;
  app
    .listen(port)
    .then(({ port: p }) => console.info(`[boot] listening on :${p}`))
    .catch((err) => {
      console.error(`[boot] failed: ${err.code || err.message}`);
      process.exit(1);
    });

  let shuttingDown = false;
  const shutdown = (sig) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.info(`[shutdown] ${sig} received`);
    const force = setTimeout(() => process.exit(1), 10000);
    force.unref();
    app
      .close()
      .then(() => process.exit(0))
      .catch(() => process.exit(1));
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}
