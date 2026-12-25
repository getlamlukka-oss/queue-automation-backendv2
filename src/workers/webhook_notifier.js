'use strict';

/**
 * webhook_notifier — dispatch structured JSON alerts to an optional WEBHOOK_URL.
 *
 * Contract (docs/CONTRACTS.md):
 *   const { createWebhookNotifier, redact } = require('./src/workers/webhook_notifier');
 *   const n = createWebhookNotifier({ url, fetchImpl = globalThis.fetch, logger = console, maxAttempts = 3, baseDelayMs = 500, sleep });
 *   await n.notify(payload) -> { delivered, attempts, status, skipped }   // never throws
 *   redact(value)           -> deep, redacted copy
 *
 * Request body: { event, sent_at, data }.
 *   - payload with an `event` string -> event = payload.event, data = payload.data (or the rest of payload)
 *   - any other payload               -> event = 'alert', data = payload
 *   `data` is always passed through redact() so pointer/token values never leave the process.
 *
 * Retries: only on HTTP 429, 5xx, or network/timeout errors; maxAttempts is the TOTAL
 * number of attempts. Delay = baseDelayMs * 2^(attempt-1) + jitter, or Retry-After
 * (seconds or HTTP date, capped at 30s) when the server sends one.
 *
 * Redirects: never followed (fetch redirect:'manual'). A 3xx is a non-retryable failure.
 * Following one would either turn the POST into a bodiless GET that still returns 2xx
 * (alert silently lost but reported delivered) or re-POST the payload to whatever host
 * the Location header names.
 *
 * Logging: only the URL host, HTTP status and attempt number. Never the full URL
 * (it may carry secrets in its path/query) and never the payload.
 */

const REDACTED = '[REDACTED]';
const SENSITIVE_KEY = /token|pointer|secret|password|authorization|cookie|ref/i;
const RETRY_AFTER_CAP_MS = 30000;
const REQUEST_TIMEOUT_MS = 5000;

function redactString(s) {
  if (/^ref:/i.test(s) || /^Bearer\s/i.test(s)) return REDACTED;
  return s
    // key=value secrets embedded in URLs / query strings / log lines
    .replace(/((?:access|refresh|id)_token|token|password|secret)=([^&\s#"']+)/gi, `$1=${REDACTED}`)
    // embedded bearer credentials
    .replace(/\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi, `Bearer ${REDACTED}`)
    // embedded pointer references
    .replace(/\bref:[^\s"',;&]+/gi, REDACTED);
}

/**
 * Deep copy of `value` with secrets removed:
 *   - object keys matching SENSITIVE_KEY -> '[REDACTED]'
 *   - strings starting with 'ref:' or 'Bearer ' -> '[REDACTED]'
 *   - embedded access_token=..., Bearer ..., ref:... inside strings are masked
 *   - cycles -> '[Circular]', bigint -> string, functions/symbols dropped
 */
function redact(value) {
  const ancestors = new WeakSet();

  function walk(v) {
    if (typeof v === 'string') return redactString(v);
    if (typeof v === 'bigint') return v.toString();
    if (typeof v === 'function' || typeof v === 'symbol') return undefined;
    if (v === null || typeof v !== 'object') return v;
    if (v instanceof Date) return new Date(v.getTime());
    if (ancestors.has(v)) return '[Circular]';

    ancestors.add(v);
    let out;
    if (Array.isArray(v)) {
      out = v.map((item) => {
        const r = walk(item);
        return r === undefined ? null : r;
      });
    } else if (v instanceof Map) {
      out = {};
      for (const [k, val] of v) {
        const key = String(k);
        out[key] = SENSITIVE_KEY.test(key) ? REDACTED : walk(val);
      }
    } else if (v instanceof Set) {
      out = Array.from(v, (item) => walk(item));
    } else {
      out = {};
      for (const key of Object.keys(v)) {
        if (SENSITIVE_KEY.test(key)) {
          out[key] = REDACTED;
          continue;
        }
        const r = walk(v[key]);
        if (r !== undefined) out[key] = r;
      }
    }
    ancestors.delete(v);
    return out;
  }

  return walk(value);
}

function defaultSleep(ms) {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    if (typeof t.unref === 'function') t.unref();
  });
}

function parseRetryAfter(headers) {
  if (!headers || typeof headers.get !== 'function') return null;
  const raw = headers.get('retry-after');
  if (raw == null || raw === '') return null;
  const str = String(raw).trim();
  let ms = null;
  if (/^\d+(\.\d+)?$/.test(str)) {
    ms = Number(str) * 1000;
  } else {
    const at = Date.parse(str);
    if (Number.isFinite(at)) ms = Math.max(0, at - Date.now());
  }
  if (ms === null || !Number.isFinite(ms)) return null;
  return Math.min(Math.max(0, ms), RETRY_AFTER_CAP_MS);
}

function buildBody(payload) {
  let event = 'alert';
  let data = payload;
  if (payload && typeof payload === 'object' && !Array.isArray(payload) && typeof payload.event === 'string') {
    event = payload.event;
    if ('data' in payload) {
      data = payload.data;
    } else {
      const { event: _e, ...rest } = payload;
      data = rest;
    }
  }
  return JSON.stringify({ event: redactString(event), sent_at: new Date().toISOString(), data: redact(data) ?? null });
}

function log(logger, level, msg) {
  try {
    const fn = logger && (logger[level] || logger.info || logger.log);
    if (typeof fn === 'function') fn.call(logger, msg);
  } catch {
    // logging must never break delivery
  }
}

function createWebhookNotifier({
  url,
  fetchImpl = globalThis.fetch,
  logger = console,
  maxAttempts = 3,
  baseDelayMs = 500,
  sleep = defaultSleep,
} = {}) {
  let host = null;
  let validUrl = false;
  if (url) {
    try {
      const parsed = new URL(url);
      validUrl = parsed.protocol === 'https:' || parsed.protocol === 'http:';
      host = parsed.host;
    } catch {
      validUrl = false;
    }
  }
  const attemptsAllowed = Math.max(1, Math.floor(Number(maxAttempts) || 1));

  async function notify(payload) {
    if (!url) return { delivered: false, attempts: 0, status: null, skipped: true };
    if (!validUrl || typeof fetchImpl !== 'function') {
      log(logger, 'warn', '[webhook] not configured correctly (invalid URL or no fetch); alert dropped');
      return { delivered: false, attempts: 0, status: null, skipped: false };
    }

    let body;
    try {
      body = buildBody(payload);
    } catch (err) {
      log(logger, 'warn', `[webhook] could not serialize payload (${err && err.name})`);
      return { delivered: false, attempts: 0, status: null, skipped: false };
    }

    let attempts = 0;
    let status = null;
    while (attempts < attemptsAllowed) {
      attempts += 1;
      let retryable = false;
      let retryAfterMs = null;
      try {
        const res = await fetchImpl(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body,
          redirect: 'manual',
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
        status = res && typeof res.status === 'number' ? res.status : null;
        try {
          if (res && res.body && typeof res.body.cancel === 'function') await res.body.cancel();
        } catch {
          // ignore body-drain errors
        }
        if (status !== null && status >= 200 && status < 300) {
          log(logger, 'info', `[webhook] delivered host=${host} status=${status} attempt=${attempts}`);
          return { delivered: true, attempts, status, skipped: false };
        }
        retryable = status === 429 || (status !== null && status >= 500);
        if (retryable) retryAfterMs = parseRetryAfter(res.headers);
        log(logger, 'warn', `[webhook] failed host=${host} status=${status} attempt=${attempts}/${attemptsAllowed}`);
      } catch (err) {
        status = null;
        retryable = true; // network error or timeout
        const kind = (err && (err.name === 'TimeoutError' || err.name === 'AbortError')) ? 'timeout' : 'network_error';
        log(logger, 'warn', `[webhook] ${kind} host=${host} attempt=${attempts}/${attemptsAllowed}`);
      }

      if (!retryable || attempts >= attemptsAllowed) break;

      const backoff = baseDelayMs * 2 ** (attempts - 1);
      const jitter = Math.floor(Math.random() * Math.min(100, Math.max(0, baseDelayMs)));
      const delay = retryAfterMs !== null ? retryAfterMs : backoff + jitter;
      try {
        await sleep(delay);
      } catch {
        // a failing sleep implementation should not abort retries
      }
    }

    log(logger, 'warn', `[webhook] giving up host=${host} status=${status} attempts=${attempts}`);
    return { delivered: false, attempts, status, skipped: false };
  }

  return { notify };
}

module.exports = { createWebhookNotifier, redact };
