# Module contracts (locked by lead before parallel build)

Runtime: Node >= 22.13, CommonJS (`require` / `module.exports`), ZERO npm dependencies.
SQLite: built-in `node:sqlite` (`const { DatabaseSync } = require('node:sqlite')`).
Tests: `node:test` + `node:assert/strict`. Run: `npm test`.

## HTTP API (server.js, owned by lead)
- POST /auth/register {id,password} -> 201 {status:"OK", owner}; 409 duplicate; 400 invalid
- POST /auth/login {id,password} -> 200 {status:"OK", owner} + Set-Cookie `sid=...; HttpOnly; SameSite=Lax; Path=/` (+ `Secure` when NODE_ENV=production); 401 wrong creds
- POST /auth/logout -> 200 {status:"OK"} + cookie cleared (Max-Age=0), session deleted server-side
- POST /auth/callback: any `access_token` (also refresh_token/id_token) in query string -> 400 BEFORE auth check, raw URL never logged.
  JSON {access_token, state} (auth required) -> 200 {status:"OK", pointer_id}. Raw token is never persisted: stored as `ref:<hmac-sha256>`.
- POST /api/inquiries {question} (auth) -> 200 {id, question, suggested_answer, confidence, status}
- GET /api/inquiries/:id (auth) -> 200 record scoped by owner, 404 for other owners
- GET /api/alerts (auth) -> 200 {alerts:[{id,title,window_status,expires_at}]}
- GET /health -> 200 {status:"healthy", db:"connected"} (503 if db ping fails)
- GET / -> public/index.html
- All POST bodies must be `Content-Type: application/json` (415 otherwise), max 16 KB (413).
- Unauthenticated /api/* and /auth/callback JSON -> 401 {error:"unauthorized"}

## server.js export (tests use this)
```js
const { createServer } = require('../server');
const app = createServer({
  dbPath,                 // required
  sessionSecret,          // string
  nodeEnv,                // 'test' | 'production' | ...
  quizCachePath,          // default json/quiz_cache.json
  windows,                // optional array, default json/event_windows.json
  schedulerIntervalMs,    // default 30000
  webhookUrl,             // optional
  logger,                 // {info,warn,error}; default console
  now,                    // optional () => ms, injected into scheduler
});
const { port } = await app.listen(0);
await app.close();        // stops scheduler, closes http server + sqlite
app.store; app.quizCache; app.scheduler; app.notifier;
```

## src/storage/sqlite_store.js (agent_1)
```js
const { createStore, hashPassword, verifyPassword, needsRehash, POINTER_PREFIX } = require('./src/storage/sqlite_store');
const store = createStore({ dbPath });     // opens, PRAGMAs, migrates (idempotent)
store.ping()                                 // -> true or throws
store.createUser(id, password)               // -> { owner: id }; throws Error with .code 'USER_EXISTS' | 'INVALID_INPUT'
store.verifyUser(id, password)               // -> owner string | null (timing-safe; runs a dummy hash when user missing)
store.createSession(owner, ttlMs)            // -> raw token (32 random bytes hex); DB stores sha256(token) only
store.getSessionOwner(token)                 // -> owner | null (expired sessions treated as missing and deleted)
store.deleteSession(token)                   // -> void
store.savePointer(owner, { ref, state, consentStatus = 'granted', consentExpires }) // ref must start with 'ref:' else Error .code 'INVALID_POINTER'; consentExpires ISO string; -> { id }
store.getPointer(owner, id)                  // -> row | null (purges this owner's expired first)
store.listPointers(owner)                    // -> rows (purges this owner's expired first)
store.deletePointer(owner, id)               // -> boolean
store.purgeExpiredPointers(nowMs = Date.now()) // -> number of rows deleted (global sweep, the ONLY non-owner-scoped query)
store.createInquiry(owner, { question, suggestedAnswer, confidence, status }) // -> record
store.getInquiry(owner, id)                  // -> record | null
store.listInquiries(owner)                   // -> records
store.createAlert(owner, { title, windowStatus, expiresAt }) // -> record
store.listAlerts(owner)                      // -> [{id,title,window_status,expires_at}] non-expired only
store.close()
```
Record shapes (snake_case keys): inquiry `{id, owner, question, suggested_answer, confidence, status, created_at}`;
pointer `{id, owner, ref, state, consent_status, consent_expires, created_at}`. ids are random UUIDs (crypto.randomUUID()).

## src/workers/quiz_answer_cache.js (agent_2)
```js
const { createQuizCache, normalize, FALLBACK_MESSAGE } = require('./src/workers/quiz_answer_cache');
const cache = createQuizCache({ filePath, entries, minConfidence = 0.35 }); // entries overrides file; loads synchronously
cache.size
cache.lookup(question) // -> { matched, match_type: 'exact'|'fuzzy'|'none', question: matchedQ|null, answer, confidence /*0..1*/ }
```
`json/quiz_cache.json`: `[{ "question": "...", "answer": "...", "aliases": ["..."] }]` (Thai + English OK).

## src/queue/time_window_scheduler.js (agent_2)
```js
const { createScheduler, loadWindows } = require('./src/queue/time_window_scheduler');
const s = createScheduler({ windows, intervalMs = 30000, upcomingMs = 15*60*1000, now = Date.now, onAlert = () => {} });
s.check()      // -> alerts [{id,title,type,window_status:'active'|'upcoming',expires_at ISO}]; onAlert(alert) only on status transitions
s.getAlerts()  // last computed
s.start()      // setInterval(...).unref(); idempotent; runs one check immediately
s.stop()       // clearInterval; idempotent
s.isRunning()
```
Window: `{id, title, type:'quiz'|'reward', start ISO, end ISO}` or daily `{id,title,type, daily:{start:'HH:MM', durationMinutes, utcOffsetMinutes = 420}}`.
`json/event_windows.json` default windows file.

## src/workers/webhook_notifier.js (agent_2)
```js
const { createWebhookNotifier, redact } = require('./src/workers/webhook_notifier');
const n = createWebhookNotifier({ url, fetchImpl = globalThis.fetch, logger = console, maxAttempts = 3, baseDelayMs = 500, sleep });
await n.notify(payload) // -> { delivered, attempts, status, skipped } ; skipped:true when no url. Never throws.
redact(value)           // deep copy; keys /token|pointer|secret|password|authorization|cookie|ref/i -> '[REDACTED]'; strings starting 'ref:' or 'Bearer ' -> '[REDACTED]'
```

## public/index.html (agent_3)
Single file, inline CSS/JS, no external resources. Section markers for smoke test:
`data-component="onboarding" | "auth" | "trivia" | "alerts" | "checklist"`.

## Auth hardening (PR #1 follow-up)
- Password hashing is async `crypto.scrypt` (N=16384, r=8, p=1); `hashPassword`, `verifyPassword`, `store.createUser`, `store.verifyUser` return Promises.
- Stored hash format: `scrypt$N$r$p$saltHex$hashHex` (16-byte random salt, 64-byte key, password NFC-normalized). Legacy `saltHex:hashHex` rows still verify and are rewritten to the current format/params on the next successful login (`needsRehash(stored)` is exported). Params read from the DB are bounded (N 2^14..2^17, r<=16, p<=4) so a tampered row can't force a huge scrypt.
- scrypt jobs go through a semaphore (`hashConcurrency` 2, `hashMaxQueue` 64) so they can't fill the libuv threadpool; queue full -> 503 + `Retry-After: 1`.
- Login: counted before hashing, per IP (30 / 15 min, all attempts) and per ID (10 / 15 min from any IP, reset on success) -> 429 + `Retry-After`. Register: 20 / hour per IP.
- Lockout DoS guard: a successful login also sets a trusted-device cookie `did` (HMAC-bound to that ID, HttpOnly, SameSite=Strict, Path=/auth, 180 days; logout keeps it). Attempts carrying a valid `did` for that exact ID skip the per-ID cap and use their own bucket (`loginPerDevice` 10 / 15 min), so attacking an ID can't lock its owner out of a known browser. Attempts without one count against the per-ID cap and a per-(IP, ID) cap (`loginPerIpId` 5 / 15 min). An owner on a brand-new browser can still be capped while the ID is under attack.
- Client IP: socket address unless `TRUST_PROXY=N` (N trusted hops; client = N-th entry from the right of X-Forwarded-For + socket).
- `src/security/rate_limiter.js`: `createRateLimiter`, `clientIp`, `normalizeIp`, `createSemaphore`. Limits are tunable via `createServer({ limits, trustProxy })`.
