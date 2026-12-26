'use strict';

// Game Companion Platform — HTTP integration layer (lead).
// Zero dependencies: node:http + modules from src/. Contracts: docs/CONTRACTS.md

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { createStore } = require('./src/storage/sqlite_store');
const { createQuizCache } = require('./src/workers/quiz_answer_cache');
const { createScheduler, loadWindows } = require('./src/queue/time_window_scheduler');
const { createFiredLedger } = require('./src/queue/fired_ledger');
const { createWebhookNotifier } = require('./src/workers/webhook_notifier');
const { clientIp, createSemaphore } = require('./src/security/rate_limiter');
const { createLimitStore } = require('./src/storage/limit_store');

const ROOT = __dirname;
const COOKIE_NAME = 'sid';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 16 * 1024;
const MAX_QUESTION_LEN = 500;
const FORBIDDEN_QUERY_KEYS = ['access_token', 'refresh_token', 'id_token'];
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
    loginPerId: 10, // attempts against one ID per window from any IP; reset on success
    registerWindowMs: 60 * 60 * 1000,
    registerPerIp: 20,
    hashConcurrency: 2, // concurrent scrypt jobs (libuv threadpool default is 4)
    hashMaxQueue: 64, // waiting scrypt jobs before 503
    hashMaxPerClient: 4, // running + waiting scrypt jobs per client IP before 429 (one client can't fill the queue)
    limiterMaxKeys: 200000, // rate-limit rows kept in SQLite (expired rows are swept first)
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
  // Counters live in SQLite: a restart (or a second replica on the same file) keeps them.
  const limitStore = createLimitStore({
    dbPath,
    keySecret: secret,
    maxKeys: lim.limiterMaxKeys,
    ...(now ? { now: () => Number(now()) } : {}),
  });
  const loginIpLimiter = limitStore.limiter({ name: 'login_ip', windowMs: lim.windowMs, max: lim.loginPerIp });
  const loginIdLimiter = limitStore.limiter({ name: 'login_id', windowMs: lim.windowMs, max: lim.loginPerId });
  const registerIpLimiter = limitStore.limiter({
    name: 'register_ip',
    windowMs: lim.registerWindowMs,
    max: lim.registerPerIp,
  });
  const hashSem = createSemaphore({
    concurrency: lim.hashConcurrency,
    maxQueue: lim.hashMaxQueue,
    maxPerKey: lim.hashMaxPerClient,
  });

  async function hashJob(fn, clientKey) {
    try {
      return await hashSem.run(fn, clientKey);
    } catch (err) {
      if (err && err.code === 'BUSY') throw new HttpError(503, 'server_busy');
      if (err && err.code === 'BUSY_KEY') throw new HttpError(429, 'too_many_attempts');
      throw err;
    }
  }

  function cookieHeader(value, maxAgeSec) {
    const parts = [
      `${COOKIE_NAME}=${value}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${maxAgeSec}`,
    ];
    if (isProd) parts.push('Secure');
    return parts.join('; ');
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

  function pointerFromToken(token) {
    if (token.startsWith('ref:')) return token;
    return 'ref:' + crypto.createHmac('sha256', secret).update(token).digest('hex');
  }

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
      const ip = clientIp(req, trustProxy);
      if (registerIpLimiter.hit(ip) > lim.registerPerIp) {
        throw new HttpError(429, 'too_many_attempts');
      }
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
      const ip = clientIp(req, trustProxy);
      const idKey = id.trim().toLowerCase().slice(0, 64);
      if (loginIpLimiter.hit(ip) > lim.loginPerIp || loginIdLimiter.hit(idKey) > lim.loginPerId) {
        throw new HttpError(429, 'too_many_attempts');
      }
      const owner = await hashJob(() => store.verifyUser(id, password), ip);
      if (!owner) throw new HttpError(401, 'invalid_credentials');
      loginIdLimiter.reset(idKey);
      const token = store.createSession(owner, SESSION_TTL_MS);
      return send(res, 200, { status: 'OK', owner }, {
        'Set-Cookie': cookieHeader(token, Math.floor(SESSION_TTL_MS / 1000)),
      });
    }

    if (method === 'POST' && p === '/auth/password') {
      const owner = requireAuth(req);
      const { current_password: currentPassword, new_password: newPassword } = await readJsonBody(req);
      if (typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
        throw new HttpError(400, 'invalid_input');
      }
      // Same limits as /auth/login, counted BEFORE hashing: a stolen session can't use this
      // endpoint to brute-force the current password faster than the login form allows.
      const ip = clientIp(req, trustProxy);
      const idKey = owner.trim().toLowerCase().slice(0, 64);
      if (loginIpLimiter.hit(ip) > lim.loginPerIp || loginIdLimiter.hit(idKey) > lim.loginPerId) {
        throw new HttpError(429, 'too_many_attempts');
      }
      if (newPassword === currentPassword) throw new HttpError(400, 'password_unchanged');
      let result;
      try {
        result = await hashJob(() => store.changePassword(owner, currentPassword, newPassword), ip);
      } catch (err) {
        if (err && err.code === 'INVALID_INPUT') throw new HttpError(400, 'invalid_input');
        if (err && err.code === 'CONFLICT') throw new HttpError(409, 'conflict');
        throw err;
      }
      // 403, not 401: the session is still valid, only the current password was wrong.
      if (!result) throw new HttpError(403, 'invalid_current_password');
      loginIdLimiter.reset(idKey);
      // Every session of this owner (this one included) was deleted with the hash change.
      // Issue a fresh token so this browser stays signed in and the old token is dead.
      const token = store.createSession(owner, SESSION_TTL_MS);
      return send(res, 200, { status: 'OK', sessions_revoked: result.sessionsRevoked }, {
        'Set-Cookie': cookieHeader(token, Math.floor(SESSION_TTL_MS / 1000)),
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
      return send(res, 200, { status: 'OK' }, { 'Set-Cookie': cookieHeader('', 0) });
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
    let url;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      req.resume();
      return send(res, 400, { error: 'bad_request' });
    }
    // Only the pathname is ever logged — never the query string.
    const logLine = (status) => log.info(`[http] ${method} ${url.pathname} ${status} ${Date.now() - started}ms`);

    for (const k of FORBIDDEN_QUERY_KEYS) {
      if (url.searchParams.has(k)) {
        req.resume();
        send(res, 400, { error: 'token_in_query_string_forbidden' });
        return logLine(400);
      }
    }

    try {
      await route(req, res, url, method);
      logLine(res.statusCode);
    } catch (err) {
      if (err instanceof HttpError) {
        if (!res.headersSent) {
        const extra = err.status === 429 ? { 'Retry-After': String(Math.ceil(lim.windowMs / 1000)) }
          : err.status === 503 ? { 'Retry-After': '1' } : {};
        send(res, err.status, { error: err.error }, extra);
      }
        return logLine(err.status);
      }
      log.error(`[http] ${method} ${url.pathname} 500 ${err && err.code ? err.code : 'error'}`);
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

  function listen(port = 0, host) {
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => {
        server.off('error', reject);
        scheduler.start();
        const sweep = () => {
          // Independent try blocks: one sweep failing must not stall the others.
          try {
            store.purgeExpiredPointers();
          } catch (e) {
            log.warn(`[purge] pointers failed ${e && e.code ? e.code : ''}`);
          }
          try {
            store.purgeExpiredSessions();
          } catch (e) {
            log.warn(`[purge] sessions failed ${e && e.code ? e.code : ''}`);
          }
          try {
            firedLedger.prune(now ? Number(now()) : Date.now());
          } catch (e) {
            log.warn(`[purge] fired ledger prune failed ${e && e.code ? e.code : ''}`);
          }
          try {
            limitStore.prune(now ? Number(now()) : Date.now());
          } catch (e) {
            log.warn(`[purge] rate limits failed ${e && e.code ? e.code : ''}`);
          }
        };
        // Sweep once at boot too: after downtime, rows that expired meanwhile go now,
        // not up to purgeIntervalMs later.
        sweep();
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
    limitStore.close(); // before store.close(): an open connection can block its WAL truncate
    store.close();
  }

  return { server, listen, close, store, limitStore, quizCache, scheduler, notifier, flushAlerts };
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
