# Module contracts (locked by lead before parallel build)

Runtime: Node >= 22.13, CommonJS (`require` / `module.exports`), ZERO npm dependencies.
SQLite: built-in `node:sqlite` (`const { DatabaseSync } = require('node:sqlite')`).
Tests: `node:test` + `node:assert/strict`. Run: `npm test`.

## HTTP API (server.js, owned by lead)
- POST /auth/register {id,password} -> 201 {status:"OK", owner}; 409 duplicate; 400 invalid
- POST /auth/login {id,password} -> 200 {status:"OK", owner} + Set-Cookie `sid=...; HttpOnly; SameSite=Lax; Path=/` (+ `Secure` when NODE_ENV=production) and trusted-device cookie `did=...; HttpOnly; SameSite=Strict; Path=/auth`; 401 wrong creds
- POST /auth/password {current_password,new_password} (auth required) -> 200 {status:"OK", sessions_revoked} + new `sid` and `did`; every older session of the owner and every older `did` is void. 403 invalid_current_password; 400 invalid_input | password_unchanged; 409 password_changed_concurrently; over `passwordChangePerSession` attempts -> 401 session_revoked (that session is deleted).
- POST /auth/logout -> 200 {status:"OK"} + cookie cleared (Max-Age=0), session deleted server-side
- Any request whose target holds an access/refresh/id token key (query, path or fragment; any case; `_` `-` `.` or no separator; `[]` suffix; %-encoded up to 3 times) -> 400 {error:"token_in_query_string_forbidden"} BEFORE routing and auth; the log line shows `/<redacted>`. Paths that match no route are logged as `/<unmatched>`.
- POST /auth/callback:
  JSON {access_token, state} (auth required) -> 200 {status:"OK", pointer_id}. Raw token is never persisted: stored as `ref:<hmac-sha256>`.
- POST /api/inquiries {question} (auth) -> 200 {id, question, suggested_answer, confidence, status}
- GET /api/chapters/:id (auth) -> 200 {chapter_id, question_count, updated_at, signature, has_text, answers:[{index, answer_id, question, answer_text}]} | 404. Display only.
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
  purgeIntervalMs,        // default 600000; sweeps expired pointers + sessions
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
store.verifyUser(id, password)               // -> owner string | null (timing-safe; runs a dummy hash when user missing; rewrites a legacy/weaker hash on success)
store.changePassword(owner, current, next)   // -> { sessionsRevoked } | null; CAS on the verified hash, deletes all owner sessions in the same transaction; .code 'INVALID_INPUT' | 'CONFLICT'
store.credentialTag(id)                      // -> sha256(password_hash) | null; changes whenever the password changes
store.createSession(owner, ttlMs)            // -> raw token (32 random bytes hex); DB stores sha256(token) only
store.getSessionOwner(token)                 // -> owner | null (expired sessions treated as missing and deleted)
store.deleteSession(token)                   // -> void
store.savePointer(owner, { ref, state, consentStatus = 'granted', consentExpires }) // ref must start with 'ref:' else Error .code 'INVALID_POINTER'; consentExpires ISO string; -> { id }
store.getPointer(owner, id)                  // -> row | null (purges this owner's expired first)
store.listPointers(owner)                    // -> rows (purges this owner's expired first)
store.deletePointer(owner, id)               // -> boolean
store.purgeExpiredPointers(nowMs = Date.now()) // -> number of rows deleted (global sweep by expiry; non-owner-scoped)
store.purgeExpiredSessions(nowMs = Date.now()) // -> number of rows deleted (global sweep by expiry; non-owner-scoped)
store.hitLimit(key, windowMs, nowMs)         // -> count in the current fixed window (rate_limits table; not owner data)
store.resetLimit(key) / store.purgeExpiredLimits(nowMs)
store.createInquiry(owner, { question, suggestedAnswer, confidence, status }) // -> record
store.getInquiry(owner, id)                  // -> record | null
store.listInquiries(owner)                   // -> records
store.createAlert(owner, { title, windowStatus, expiresAt }) // -> record
store.listAlerts(owner)                      // -> [{id,title,window_status,expires_at}] non-expired only
store.walStatus()                            // -> { journalMode: 'wal', journalSizeLimit } (journal_size_limit = 64 MiB)
store.close()                                // wal_checkpoint(TRUNCATE), then closes
```
Record shapes (snake_case keys): inquiry `{id, owner, question, suggested_answer, confidence, status, created_at}`;
pointer `{id, owner, ref, state, consent_status, consent_expires, created_at}`. ids are random UUIDs (crypto.randomUUID()).

## src/workers/quiz_answer_cache.js (agent_2)
```js
const { createQuizCache, normalize, FALLBACK_MESSAGE } = require('./src/workers/quiz_answer_cache');
const cache = createQuizCache({ filePath, entries, minConfidence = 0.35 }); // entries overrides file; loads synchronously
cache.size
cache.lookup(question) // -> { matched, match_type: 'exact'|'fuzzy'|'none', question: matchedQ|null, answer, confidence /*0..1*/, needs_review }
```
`json/quiz_cache.json`: `[{ "question": "...", "answer": "...", "aliases": ["..."] }]` (Thai + English OK).
Fuzzy matches only consider variants whose opposite words (first/last, min/max, strong/weak, start/end,
daily/weekly, element names), acronyms (HP/MP/XP…) and numbers equal the query's. `needs_review` is true for
every non-exact result; POST /api/inquiries stores status `answered` only for exact hits, otherwise `pending_review`.

## src/queue/time_window_scheduler.js (agent_2)
```js
const { createScheduler, loadWindows } = require('./src/queue/time_window_scheduler');
const s = createScheduler({ windows, intervalMs = 30000, upcomingMs = 15*60*1000, now = Date.now, onAlert = () => {}, claim });
s.check()      // -> alerts [{id,title,type,window_status:'active'|'upcoming',expires_at ISO}]; onAlert(alert, {dedupeKey}) only on status transitions
               //    with claim(key,{expiresAtMs,nowMs}) -> bool: fires only if claim returns true (restart/replica-safe); claim throw -> no fire, retry next tick
// src/queue/fired_ledger.js: createFiredLedger({dbPath}) -> {claim, release, prune, close}; table scheduler_fired, own connection (no user_version change)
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
- Stored hash format: `scrypt$N$r$p$saltHex$hashHex` (16-byte random salt, 64-byte key, password NFC-normalized). Legacy `saltHex:hashHex` rows still verify and are rewritten on the next successful login. N/r from a row are bounded by scrypt `maxmem` (64 MiB), p <= 4.
- scrypt jobs go through a semaphore (`hashConcurrency` 2, `hashMaxQueue` 64, `hashMaxPerClient` 4) so they can't fill the libuv threadpool; queue full -> 503 + `Retry-After: 1`; one client over its share -> 429.
- Login: counted before hashing, per IP (30 / 15 min, all attempts; IPv6 bucketed to /64) and per exact ID (10 / 15 min from any IP, reset on success) -> 429 + `Retry-After`. A valid `did` for that ID uses its own bucket (`loginPerDevice` 10 / 15 min) instead of the per-ID cap. Register: 20 / hour per IP.
- Counters live in the `rate_limits` table (migration v2), keyed by HMAC(SESSION_SECRET): they survive restarts and raw IPs/IDs never reach disk. Expired rows go in the purge sweep, which also runs once at `listen()` (`app.sweep()` runs it on demand).
- Client IP: socket address unless `TRUST_PROXY=N` (N trusted hops; client = N-th entry from the right of X-Forwarded-For + socket).
- `src/security/rate_limiter.js`: `createRateLimiter({ store, name, windowMs, max, keyOf })`, `clientIp`, `normalizeIp`, `createSemaphore`, `ipBucket`. Limits are tunable via `createServer({ limits, trustProxy })`.

## src/workers/chapter_answer_cache.js
```js
const { createChapterCache, computeQuizSignature } = require('./src/workers/chapter_answer_cache');
const cache = createChapterCache({ filePath, data }); // loads once, read-only; missing file = empty, malformed = throw
cache.get(chapterId)          // -> null | { chapter_id, question_count, updated_at, signature, has_text, answers }
cache.verify(chapterId, quiz) // -> { cached, signature_match, choices_match }
```
`json/chapter_cache.json` (optional): `{ "version": 1, "chapters": { "<id>": { "signature", "answers": ["<choice id>"], "updated_at", "questions"?: [{ "question", "choices": [{ "id", "text" }] }] } } }`.
Display only: no write path and no call to any game service. Submitting answers stays a manual step in the game.
