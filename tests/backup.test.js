'use strict';

// Tests for scripts/backup_db.sh, scripts/restore_db.sh and
// scripts/backup_scheduler.sh. They drive the real sqlite3 CLI; the suite is
// skipped where bash, sqlite3, flock or gzip are missing.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { DatabaseSync } = require('node:sqlite');

const ROOT = path.join(__dirname, '..');
const BACKUP = path.join(ROOT, 'scripts', 'backup_db.sh');
const RESTORE = path.join(ROOT, 'scripts', 'restore_db.sh');
const SCHEDULER = path.join(ROOT, 'scripts', 'backup_scheduler.sh');

const has = (bin) => spawnSync('sh', ['-c', `command -v ${bin}`], { stdio: 'ignore' }).status === 0;
const missing = ['bash', 'sqlite3', 'flock', 'gzip'].filter((b) => !has(b));
const skip = missing.length ? `needs ${missing.join(', ')}` : false;

const BACKUP_RE = /^app-\d{8}-\d{6}\.db(\.gz)?$/;

function run(script, args, env = {}) {
  const r = spawnSync('bash', [script, ...args], {
    encoding: 'utf8',
    env: { ...process.env, KEEP: '', BACKUP_KEEP: '', ...env },
    timeout: 60000,
  });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

function listBackups(dir) {
  return fs.readdirSync(dir).filter((f) => BACKUP_RE.test(f)).sort();
}

/** WAL database like the app's, with rows still in the WAL (no checkpoint). */
function makeDb(dbPath, rows, blobBytes = 64) {
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA wal_autocheckpoint = 0');
  db.exec('CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, v BLOB NOT NULL)');
  db.exec('BEGIN');
  const ins = db.prepare('INSERT INTO t (v) VALUES (randomblob(?))');
  for (let i = 0; i < rows; i += 1) ins.run(blobBytes);
  db.exec('COMMIT');
  return db;
}

/** Opens a backup (gz or plain) read-only via a temp copy. */
function readBackup(file, dir) {
  let target = file;
  if (file.endsWith('.gz')) {
    target = path.join(dir, `check-${path.basename(file, '.gz')}`);
    fs.writeFileSync(target, zlib.gunzipSync(fs.readFileSync(file)));
  }
  const db = new DatabaseSync(target, { readOnly: true });
  try {
    return {
      integrity: db.prepare('PRAGMA integrity_check').get().integrity_check,
      journal: db.prepare('PRAGMA journal_mode').get().journal_mode,
      rows: Number(db.prepare('SELECT count(*) AS n FROM t').get().n),
    };
  } finally {
    db.close();
  }
}

describe('scripts/backup_db.sh', { skip }, () => {
  let dir;
  before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-backup-'));
  });
  after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('copies a live WAL database, including rows not yet checkpointed', () => {
    const dbPath = path.join(dir, 'live.db');
    const out = path.join(dir, 'b-live');
    const db = makeDb(dbPath, 500);
    try {
      assert.ok(fs.statSync(`${dbPath}-wal`).size > 0, 'rows should still sit in the WAL');
      const r = run(BACKUP, [dbPath, out]);
      assert.equal(r.code, 0, r.err);
      const files = listBackups(out);
      assert.equal(files.length, 1);
      assert.match(files[0], /\.db\.gz$/);
      const file = path.join(out, files[0]);
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
      const info = readBackup(file, dir);
      assert.deepEqual(info, { integrity: 'ok', journal: 'delete', rows: 500 });
      // No temp files or sidecars left behind.
      assert.deepEqual(
        fs.readdirSync(out).filter((f) => !BACKUP_RE.test(f) && f !== '.backup.lock'),
        []
      );
    } finally {
      db.close();
    }
  });

  it('writes a plain .db when BACKUP_COMPRESS=0', () => {
    const dbPath = path.join(dir, 'plain.db');
    const out = path.join(dir, 'b-plain');
    makeDb(dbPath, 10).close();
    const r = run(BACKUP, [dbPath, out], { BACKUP_COMPRESS: '0' });
    assert.equal(r.code, 0, r.err);
    const files = listBackups(out);
    assert.equal(files.length, 1);
    assert.match(files[0], /^app-\d{8}-\d{6}\.db$/);
    assert.equal(readBackup(path.join(out, files[0]), dir).rows, 10);
  });

  it('keeps only the newest BACKUP_KEEP backups and never touches other files', () => {
    const dbPath = path.join(dir, 'rot.db');
    const out = path.join(dir, 'b-rot');
    makeDb(dbPath, 5).close();
    fs.mkdirSync(out, { recursive: true });
    for (const f of ['app-20200101-000000.db', 'app-20200102-000000.db.gz', 'app-20200103-000000.db.gz']) {
      fs.writeFileSync(path.join(out, f), 'old');
    }
    fs.writeFileSync(path.join(out, 'keep-me.db'), 'unrelated');
    fs.writeFileSync(path.join(out, 'app-latest.db'), 'unrelated');

    const r = run(BACKUP, [dbPath, out], { BACKUP_KEEP: '2' });
    assert.equal(r.code, 0, r.err);
    const files = listBackups(out);
    assert.equal(files.length, 2);
    assert.equal(files[0], 'app-20200103-000000.db.gz');
    assert.ok(fs.existsSync(path.join(out, 'keep-me.db')));
    assert.ok(fs.existsSync(path.join(out, 'app-latest.db')));
  });

  it('exits 75 without writing when another backup holds the lock', async () => {
    const dbPath = path.join(dir, 'lock.db');
    const out = path.join(dir, 'b-lock');
    makeDb(dbPath, 5).close();
    fs.mkdirSync(out, { recursive: true });
    const holder = spawn('flock', [path.join(out, '.backup.lock'), 'sleep', '10'], { stdio: 'ignore' });
    try {
      // Wait until the holder actually has the lock.
      for (let i = 0; i < 50; i += 1) {
        const probe = spawnSync('flock', ['-n', path.join(out, '.backup.lock'), 'true']);
        if (probe.status !== 0) break;
        await new Promise((r) => setTimeout(r, 50));
      }
      const r = run(BACKUP, [dbPath, out]);
      assert.equal(r.code, 75, r.err);
      assert.match(r.err, /another backup is running/);
      assert.deepEqual(listBackups(out), []);
    } finally {
      holder.kill('SIGKILL');
    }
  });

  it('finishes while another process writes nonstop (no restart livelock)', async () => {
    const dbPath = path.join(dir, 'busy.db');
    const out = path.join(dir, 'b-busy');
    makeDb(dbPath, 20000, 1000).close(); // ~20 MB, many backup steps
    const writer = spawn(
      process.execPath,
      [
        '--disable-warning=ExperimentalWarning',
        '-e',
        `const {DatabaseSync}=require('node:sqlite');
         const db=new DatabaseSync(process.argv[1]);
         db.exec('PRAGMA busy_timeout=5000');
         const s=db.prepare('INSERT INTO t (v) VALUES (randomblob(200))');
         const end=Date.now()+8000;
         process.stdout.write('go\\n');
         while(Date.now()<end) s.run();`,
        dbPath,
      ],
      { stdio: ['ignore', 'pipe', 'inherit'] }
    );
    await new Promise((resolve) => writer.stdout.once('data', resolve));
    try {
      const startedAt = Date.now();
      const r = run(BACKUP, [dbPath, out], { BACKUP_COMPRESS: '0' });
      const tookMs = Date.now() - startedAt;
      assert.equal(r.code, 0, r.err);
      assert.ok(writer.exitCode === null, 'writer must still be writing when the backup ends');
      assert.ok(tookMs < 7000, `backup took ${tookMs} ms`);
      const files = listBackups(out);
      assert.equal(files.length, 1);
      const info = readBackup(path.join(out, files[0]), dir);
      assert.equal(info.integrity, 'ok');
      assert.ok(info.rows >= 20000);
    } finally {
      writer.kill('SIGKILL');
    }
  });

  it('fails cleanly for a missing database and bad settings', () => {
    const out = path.join(dir, 'b-bad');
    assert.equal(run(BACKUP, [path.join(dir, 'nope.db'), out]).code, 1);
    const dbPath = path.join(dir, 'bad.db');
    makeDb(dbPath, 1).close();
    assert.equal(run(BACKUP, [dbPath, out], { BACKUP_KEEP: '0' }).code, 1);
    assert.equal(run(BACKUP, [dbPath, out], { BACKUP_COMPRESS: 'yes' }).code, 1);
    assert.equal(run(BACKUP, [path.join(dir, "it's.db"), out]).code, 1);
  });
});

describe('scripts/restore_db.sh', { skip }, () => {
  let dir;
  before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-restore-'));
  });
  after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function backupOf(dbPath, out, rows) {
    makeDb(dbPath, rows).close();
    const r = run(BACKUP, [dbPath, out]);
    assert.equal(r.code, 0, r.err);
    return path.join(out, listBackups(out).at(-1));
  }

  it('refuses while the database looks open, restores with --force, keeps the old copy and its WAL', () => {
    const src = path.join(dir, 'src.db');
    const file = backupOf(src, path.join(dir, 'b1'), 42);

    const dbPath = path.join(dir, 'app', 'app.db');
    fs.mkdirSync(path.dirname(dbPath));
    const live = makeDb(dbPath, 7); // open: -wal and -shm exist
    try {
      const refused = run(RESTORE, [file, dbPath]);
      assert.equal(refused.code, 1);
      assert.match(refused.err, /may still be running/);

      const forced = run(RESTORE, ['--force', file, dbPath]);
      assert.equal(forced.code, 0, forced.err);
    } finally {
      live.close();
    }
    // Closing the old handle after the swap must not have touched the new file.
    const names = fs.readdirSync(path.dirname(dbPath));
    const kept = names.find((n) => /^app\.db\.pre-restore-\d{8}-\d{6}$/.test(n));
    assert.ok(kept, names.join(','));

    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
      assert.equal(Number(db.prepare('SELECT count(*) AS n FROM t').get().n), 42);
    } finally {
      db.close();
    }
    const old = new DatabaseSync(path.join(path.dirname(dbPath), kept), { readOnly: true });
    try {
      assert.equal(Number(old.prepare('SELECT count(*) AS n FROM t').get().n), 7);
    } finally {
      old.close();
    }
  });

  it('restores a stopped database and removes stale sidecar files', () => {
    const file = backupOf(path.join(dir, 'src2.db'), path.join(dir, 'b2'), 9);
    const dbPath = path.join(dir, 'app2', 'app.db');
    fs.mkdirSync(path.dirname(dbPath));
    makeDb(dbPath, 3).close(); // clean close: no -wal/-shm
    assert.ok(!fs.existsSync(`${dbPath}-wal`));
    fs.writeFileSync(`${dbPath}-journal`, 'stale');

    const r = run(RESTORE, [file, dbPath]);
    assert.equal(r.code, 0, r.err);
    assert.ok(!fs.existsSync(`${dbPath}-journal`));
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      assert.equal(Number(db.prepare('SELECT count(*) AS n FROM t').get().n), 9);
    } finally {
      db.close();
    }
  });

  it('rejects a damaged backup and leaves the current database alone', () => {
    const dbPath = path.join(dir, 'app3', 'app.db');
    fs.mkdirSync(path.dirname(dbPath));
    makeDb(dbPath, 4).close();
    const before = fs.readFileSync(dbPath);

    const junk = path.join(dir, 'app-20990101-000000.db.gz');
    fs.writeFileSync(junk, zlib.gzipSync(Buffer.from('not a database')));
    const r = run(RESTORE, [junk, dbPath]);
    assert.equal(r.code, 1);
    assert.deepEqual(fs.readFileSync(dbPath), before);
    assert.deepEqual(
      fs.readdirSync(path.dirname(dbPath)).filter((n) => n.startsWith('.restore.')),
      []
    );
  });
});

describe('scripts/backup_scheduler.sh', { skip }, () => {
  let dir;
  before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qab-sched-'));
  });
  after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('runs a backup on start and stops promptly on SIGTERM', async () => {
    const dbPath = path.join(dir, 'app.db');
    const out = path.join(dir, 'backups');
    makeDb(dbPath, 5).close();
    const child = spawn('bash', [SCHEDULER, dbPath, out], {
      env: { ...process.env, BACKUP_INTERVAL_SECONDS: '60', BACKUP_FIRST_DELAY: '0' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let log = '';
    child.stdout.on('data', (d) => (log += d));
    child.stderr.on('data', (d) => (log += d));
    try {
      for (let i = 0; i < 100 && listBackups(fs.existsSync(out) ? out : dir).length === 0; i += 1) {
        await new Promise((r) => setTimeout(r, 100));
      }
      assert.equal(listBackups(out).length, 1, log);

      const exited = new Promise((resolve) => child.once('exit', (code) => resolve(code)));
      const t0 = Date.now();
      child.kill('SIGTERM');
      const code = await exited;
      assert.equal(code, 0, log);
      assert.ok(Date.now() - t0 < 3000, 'scheduler should stop within 3 s');
    } finally {
      child.kill('SIGKILL');
    }
  });

  it('rejects an interval under 60 seconds', () => {
    const r = run(SCHEDULER, [], { BACKUP_INTERVAL_SECONDS: '5' });
    assert.equal(r.code, 2);
  });
});
