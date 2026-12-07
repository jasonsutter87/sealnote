// sealnote server. Zero dependencies: node:http + node:sqlite.
// It stores sealed envelopes (ciphertext, salt, iv) and a hash of the burn
// proof. It never receives the password or the link key.

import http from 'node:http';
import { readFile, mkdir } from 'node:fs/promises';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import { isIP, BlockList } from 'node:net';
import { fileURLToPath } from 'node:url';
import { MIN_ITERATIONS, MAX_ITERATIONS } from './public/crypto.js';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC = path.join(ROOT, 'public');

export const TTLS = { '1h': 3600, '1d': 86400, '7d': 604800 };
const MAX_BODY = 256 * 1024; // bytes of JSON
const MAX_CT = 86_000; // chars of base64url ciphertext (~64 KB of note; a big .env is ~10 KB)
const ROW_OVERHEAD = 400; // bytes counted per note on top of the envelope: ids, hashes, index, page slack
const B64U = /^[A-Za-z0-9_-]+$/;
const ID_RE = /^[A-Za-z0-9_-]{22}$/;

const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/terms': ['terms.html', 'text/html; charset=utf-8'],
  '/app.css': ['app.css', 'text/css; charset=utf-8'],
  '/crypto.js': ['crypto.js', 'text/javascript; charset=utf-8'],
  '/create.js': ['create.js', 'text/javascript; charset=utf-8'],
  '/open.js': ['open.js', 'text/javascript; charset=utf-8'],
  '/ui.js': ['ui.js', 'text/javascript; charset=utf-8'],
  '/manage.js': ['manage.js', 'text/javascript; charset=utf-8'],
  '/favicon.svg': ['favicon.svg', 'image/svg+xml'],
  '/mark.svg': ['mark.svg', 'image/svg+xml'],
  '/mark-broken.svg': ['mark-broken.svg', 'image/svg+xml'],
};

// Page loads are counted by kind, never by address or note.
const PAGE_EVENTS = { '/': 'view_home', '/terms': 'view_terms' };
const KEEP_COUNTS_DAYS = 400;

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; " +
    "form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cache-Control': 'no-store',
};

// One short line per kind of problem, at most once a minute, never a stack
// trace: a flood of bad requests must not flood the logs.
const lastLogged = new Map();
function report(err, when = Date.now()) {
  const kind = String(err?.code || err?.name || 'error') + ' ' + String(err?.message || '').slice(0, 120);
  if (when - (lastLogged.get(kind) ?? 0) < 60_000) return;
  if (lastLogged.size > 100) lastLogged.clear();
  lastLogged.set(kind, when);
  console.error(`[sealnote] ${kind}`);
}

// A full disk or a failing database should say so plainly, not "server error".
// SQLITE_FULL = 13, SQLITE_IOERR = 10 (the low byte of errcode is the primary code).
function storageProblem(err) {
  if (err?.code !== 'ERR_SQLITE_ERROR') return null;
  const primary = (err.errcode ?? 0) & 0xff;
  if (primary === 13 || primary === 10) return { status: 507, message: 'this server is out of space right now, try again later' };
  return { status: 503, message: 'the note store is unavailable right now, try again shortly' };
}

// TRUST_PROXY must say exactly which kind of proxy sits in front, or nothing.
// A typo must stop the server, not quietly change who the rate limits see.
export function parseTrustProxy(value) {
  const v = String(value ?? '').trim().toLowerCase();
  if (['', '0', 'off', 'false', 'no'].includes(v)) return false;
  if (['1', 'true', 'on', 'yes'].includes(v)) return true;
  if (v === 'cloudflare') return 'cloudflare';
  throw new Error(`TRUST_PROXY must be unset, 1 (or true) or cloudflare, not "${value}"`);
}

const peerName = (addr) => String(addr || '').replace(/^::ffff:/i, '').toLowerCase();

// TRUSTED_PEERS entries: an address (1.2.3.4, ::1) or a range (172.18.0.0/16).
// A typo stops the server at startup rather than silently trusting nobody.
export function peerMatcher(entries) {
  const list = new BlockList();
  for (const raw of entries) {
    const [addr, bitsText, extra] = String(raw).trim().split('/');
    const family = isIP(peerName(addr));
    // The mask must be plain decimal digits. Number() would read "" as 0 (trust
    // everyone), "0x10" as 16 and "-0" as something Node aborts on.
    const maskOk = bitsText === undefined || /^\d{1,3}$/.test(bitsText);
    const bits = bitsText === undefined || !maskOk ? undefined : Number(bitsText);
    const max = family === 4 ? 32 : 128;
    if (!family || extra !== undefined || !maskOk || (bits !== undefined && !(bits >= 1 && bits <= max))) {
      throw new Error(`TRUSTED_PEERS entry "${raw}" is not an address or a range like 172.18.0.0/16 (a /0 range would trust the whole internet and is refused)`);
    }
    const a = peerName(addr);
    if (bits === undefined) list.addAddress(a, family === 4 ? 'ipv4' : 'ipv6');
    else list.addSubnet(a, bits, family === 4 ? 'ipv4' : 'ipv6');
  }
  return (peer) => {
    const a = peerName(peer);
    const family = isIP(a);
    return family !== 0 && list.check(a, family === 4 ? 'ipv4' : 'ipv6');
  };
}

// Clean up an address a proxy reported: drop brackets, a :port and a zone id.
// Returns '' when it isn't an IP address at all.
export function normalizeIp(ip) {
  let a = String(ip ?? '').trim().toLowerCase();
  let m;
  if ((m = a.match(/^\[(.*)\](?::\d+)?$/))) a = m[1];
  else if ((m = a.match(/^(\d+\.\d+\.\d+\.\d+):\d+$/))) a = m[1];
  a = a.split('%')[0];
  return isIP(a) ? a : '';
}

// An IPv6 address as eight 16-bit numbers.
function groupsOf(addr) {
  let a = addr;
  const dotted = a.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const o = dotted[2].split('.').map(Number);
    a = dotted[1] + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const [head, tail] = a.split('::');
  const part = (x) => (x ? x.split(':') : []);
  const h = part(head);
  const t = tail === undefined ? [] : part(tail);
  const fill = tail === undefined ? 0 : 8 - h.length - t.length;
  return [...h, ...Array(Math.max(0, fill)).fill('0'), ...t].map((g) => parseInt(g, 16));
}

// Rate limits count per visitor, not per address. One person on IPv6 controls a
// whole /64 (and often a /56 or /48 from their provider), so IPv6 addresses are
// grouped by their first `bits` bits (64 or 48). IPv4, including IPv4 written
// as ::ffff:a.b.c.d, is used whole.
export function ipBucket(ip, bits = 64) {
  const a = normalizeIp(ip);
  if (!a) return String(ip);
  if (isIP(a) === 4) return a;
  const g = groupsOf(a);
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return `${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`;
  }
  return g.slice(0, bits / 16).map((n) => n.toString(16)).join(':') + `::/${bits}`;
}

export class Limiter {
  constructor(max, windowMs, maxKeys = 100_000) {
    this.max = max;
    this.windowMs = windowMs;
    this.maxKeys = maxKeys;
    this.hits = new Map();
  }
  take(key, now = Date.now()) {
    const h = this.hits.get(key);
    if (!h || now - h.start > this.windowMs) {
      // A flood of distinct addresses must not grow memory without end: drop the oldest.
      if (!h && this.hits.size >= this.maxKeys) this.hits.delete(this.hits.keys().next().value);
      this.hits.set(key, { start: now, n: 1 });
      return true;
    }
    h.n += 1;
    return h.n <= this.max;
  }
  retryAfter(key, now = Date.now()) {
    const h = this.hits.get(key);
    return h ? Math.max(1, Math.ceil((h.start + this.windowMs - now) / 1000)) : 1;
  }
  sweep(now = Date.now()) {
    for (const [k, h] of this.hits) if (now - h.start > this.windowMs) this.hits.delete(k);
  }
}

function sha256(str) {
  return createHash('sha256').update(str).digest();
}

const isKey = (x) => typeof x === 'string' && x.length === 43 && B64U.test(x);

// Does SHA-256 of the presented secret match the stored hash? Constant time.
function secretMatches(secretB64u, storedHashB64u) {
  if (!isKey(secretB64u) || !isKey(storedHashB64u)) return false;
  const given = sha256(Buffer.from(secretB64u, 'base64url'));
  const stored = Buffer.from(storedHashB64u, 'base64url');
  return stored.length === given.length && timingSafeEqual(given, stored);
}

const cleanEnvelope = ({ v, kdf, iter, salt, iv, ct }) => JSON.stringify({ v, kdf, iter, salt, iv, ct });

function validEnvelope(e) {
  return (
    e && typeof e === 'object' &&
    e.v === 1 && e.kdf === 'pbkdf2-sha256' &&
    Number.isInteger(e.iter) && e.iter >= MIN_ITERATIONS && e.iter <= MAX_ITERATIONS &&
    typeof e.salt === 'string' && B64U.test(e.salt) && e.salt.length === 22 &&
    typeof e.iv === 'string' && B64U.test(e.iv) && e.iv.length === 16 &&
    typeof e.ct === 'string' && B64U.test(e.ct) && e.ct.length >= 22 && e.ct.length <= MAX_CT
  );
}

export function createApp({ dbPath = ':memory:', now = () => Date.now(), trustProxy = false, trustedPeers = null, maxStorageBytes = 256 * 1024 * 1024, maxBucketBytes = Math.floor(maxStorageBytes / 16), reserve = 0.2, limits = {} } = {}) {
  const peers = trustedPeers ? peerMatcher(trustedPeers) : null;
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA secure_delete = ON; -- deleted rows are overwritten with zeros, not just unlinked
    CREATE TABLE IF NOT EXISTS notes (
      id          TEXT PRIMARY KEY,
      envelope    TEXT NOT NULL,
      proof_hash  TEXT NOT NULL,
      manage_hash TEXT,
      burn        INTEGER NOT NULL,
      created_at  INTEGER NOT NULL,
      expires_at  INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS notes_expires ON notes (expires_at);
    -- Usage as plain daily totals: no addresses, no note ids, nothing about who.
    CREATE TABLE IF NOT EXISTS daily_counts (
      day   TEXT NOT NULL,
      event TEXT NOT NULL,
      n     INTEGER NOT NULL,
      PRIMARY KEY (day, event)
    );
  `);
  // Databases from before edit/delete existed lack manage_hash.
  if (!db.prepare('PRAGMA table_info(notes)').all().some((c) => c.name === 'manage_hash')) {
    db.exec('ALTER TABLE notes ADD COLUMN manage_hash TEXT');
  }
  const q = {
    insert: db.prepare('INSERT INTO notes (id, envelope, proof_hash, manage_hash, burn, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)'),
    update: db.prepare('UPDATE notes SET envelope = ?, proof_hash = ? WHERE id = ?'),
    get: db.prepare('SELECT * FROM notes WHERE id = ? AND expires_at > ?'),
    del: db.prepare('DELETE FROM notes WHERE id = ?'),
    purge: db.prepare('DELETE FROM notes WHERE expires_at <= ?'),
    expired: db.prepare('SELECT id FROM notes WHERE expires_at <= ?'),
  };

  // Total size of all stored envelopes, kept as a running count. Creates are
  // refused once it would pass the cap, so nobody can fill the disk.
  const countStored = () => db.prepare('SELECT COALESCE(SUM(length(envelope) + ?), 0) AS n FROM notes').get(ROW_OVERHEAD).n;
  let storedBytes = countStored();
  const FULL = { error: 'this sealnote server is full right now, try again later' };
  const SHARE_FULL = { error: 'too many notes are stored from your network right now. Wait for some to expire, or delete one you no longer need.' };

  // One network must not be able to fill the whole cap and lock everyone else
  // out for days. Each network (an IPv6 /48, or one IPv4 address) may hold a
  // share of it, and the last part of the cap is kept for networks that hold
  // nothing yet. This is remembered in memory only, so the database never
  // records who made a note; after a restart old notes simply count for nobody.
  const owner = new Map(); // note id -> { bucket, cost }
  const held = new Map(); // bucket -> bytes held
  const track = (id, bucket, cost) => {
    owner.set(id, { bucket, cost });
    held.set(bucket, (held.get(bucket) || 0) + cost);
  };
  const untrack = (id) => {
    const o = owner.get(id);
    if (!o) return;
    owner.delete(id);
    const left = held.get(o.bucket) - o.cost;
    if (left > 0) held.set(o.bucket, left);
    else held.delete(o.bucket);
  };
  // null when the note may be stored, otherwise the refusal to send.
  const refusal = (bucket, newCost, oldCost = 0) => {
    const mine = held.get(bucket) || 0;
    if (mine - oldCost + newCost > maxBucketBytes) return SHARE_FULL;
    const total = storedBytes - oldCost + newCost;
    if (total > maxStorageBytes) return FULL;
    if (mine - oldCost > 0 && total > maxStorageBytes * (1 - reserve)) return FULL;
    return null;
  };

  // Creates are counted twice: per /64 (one household) and, ten times looser,
  // per /48 (a whole delegation, so hopping between /64s inside it doesn't help).
  const createLimit = new Limiter(limits.create ?? 30, 10 * 60_000);
  const createLimitWide = new Limiter(limits.createWide ?? (limits.create ?? 30) * 10, 10 * 60_000);
  const readLimit = new Limiter(limits.read ?? 120, 60_000);
  // Counts only WRONG secrets on burn, edit and delete. A right secret is never
  // limited, so junk sent from a shared address can't stop a real reader from
  // burning their note, and guessing a secret is still capped.
  // Edits write up to ~200 KB and truncate the WAL each time, and anyone can own
  // a note, so even a right manage key gets a per-note allowance. Burn and delete
  // end in erasure and stay unmetered for right secrets.
  const editLimit = new Limiter(limits.edit ?? 10, 60_000);
  const authLimit = new Limiter(limits.auth ?? 30, 10 * 60_000);

  // Usage counts. Kept in memory and written once a minute, so a page view never
  // costs a disk write. Only the day and the kind of event are stored.
  const tally = new Map(); // "day|event" -> n
  const count = (event) => {
    const key = `${new Date(now()).toISOString().slice(0, 10)}|${event}`;
    tally.set(key, (tally.get(key) || 0) + 1);
  };
  const addCount = db.prepare('INSERT INTO daily_counts (day, event, n) VALUES (?, ?, ?) ON CONFLICT (day, event) DO UPDATE SET n = n + excluded.n');
  const flushCounts = () => {
    if (!tally.size) return;
    try {
      db.exec('BEGIN');
      for (const [key, n] of tally) addCount.run(...key.split('|'), n);
      db.prepare('DELETE FROM daily_counts WHERE day < ?').run(new Date(now() - KEEP_COUNTS_DAYS * 86_400_000).toISOString().slice(0, 10));
      db.exec('COMMIT');
      tally.clear();
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch {}
      report(err); // counts stay in memory and are tried again next minute
    }
  };

  // Erase for real: drop the rows, then fold the WAL (which still holds old
  // page copies) back into the main file and truncate it to zero bytes.
  // Best effort: the rows are already gone, so a failed checkpoint is logged, not fatal.
  const scrub = () => {
    try {
      db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    } catch (err) {
      report(err);
    }
  };
  const erase = (row) => {
    q.del.run(row.id);
    storedBytes -= row.envelope.length + ROW_OVERHEAD;
    untrack(row.id);
    scrub();
  };

  // Runs from a timer and at startup, so it must never throw: a full disk
  // would otherwise crash the process, and again on every restart.
  const purge = () => {
    try {
      const expired = q.expired.all(now());
      if (q.purge.run(now()).changes > 0) {
        for (const { id } of expired) { untrack(id); count('expired'); }
        storedBytes = countStored();
        scrub();
      }
    } catch (err) {
      report(err);
    }
    createLimit.sweep(); createLimitWide.sweep(); readLimit.sweep(); authLimit.sweep(); editLimit.sweep();
    flushCounts();
  };
  const timer = setInterval(purge, Number(process.env.SEALNOTE_SWEEP_MS) || 60_000);
  timer.unref();

  // Which address to rate-limit by. Behind a proxy the socket address is the
  // proxy's, so read what the proxy reports, but never a value the visitor
  // could have written themselves:
  //   'cloudflare': CF-Connecting-IP, which Cloudflare always overwrites
  //   true / '1':   the LAST X-Forwarded-For entry, the one our own proxy appended
  // With trustedPeers set, the headers count only when the connection itself
  // comes from one of those addresses, so a stray direct visitor can't forge them.
  const clientIp = (req) => {
    let ip = '';
    const believe = trustProxy && (!peers || peers(req.socket.remoteAddress));
    if (believe && trustProxy === 'cloudflare') ip = String(req.headers['cf-connecting-ip'] || '').trim();
    else if (believe) ip = String(req.headers['x-forwarded-for'] || '').split(',').pop().trim();
    return normalizeIp(ip) || req.socket.remoteAddress || '?';
  };

  function send(res, status, body, type = 'application/json; charset=utf-8', headers = {}) {
    const payload = body === undefined ? '' : typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
    res.writeHead(status, { ...SECURITY_HEADERS, ...headers, 'Content-Type': type });
    res.end(payload);
  }

  async function readJson(req) {
    if (!String(req.headers['content-type'] || '').startsWith('application/json')) throw Object.assign(new Error('expected JSON'), { status: 415 });
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      size += c.length;
      if (size > MAX_BODY) throw Object.assign(new Error('note too large'), { status: 413 });
      chunks.push(c);
    }
    let body;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      throw Object.assign(new Error('bad JSON'), { status: 400 });
    }
    // null, numbers, strings and arrays are valid JSON but never a valid request.
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw Object.assign(new Error('expected a JSON object'), { status: 400 });
    }
    return body;
  }

  async function serveFile(res, file, type) {
    try {
      send(res, 200, await readFile(path.join(PUBLIC, file)), type);
    } catch {
      send(res, 404, { error: 'not found' });
    }
  }

  async function handle(req, res) {
    // Only plain absolute paths. "//host/x" and "/\\host/x" would otherwise parse as a host.
    const target = String(req.url || '');
    if (!target.startsWith('/') || target.startsWith('//') || target.includes('\\')) return send(res, 400, { error: 'bad request' });
    // Dot segments ("/./x", "/%2e%2e/x") and encoded slashes would be tidied away by
    // the URL parser and alias other routes, so refuse them as they are written.
    const rawPath = target.split('?')[0].split('#')[0];
    if (/%2f/i.test(rawPath) || rawPath.split('/').some((seg) => ['.', '..'].includes(seg.replace(/%2e/gi, '.')))) {
      return send(res, 400, { error: 'bad request' });
    }
    let p;
    try {
      p = new URL(target, 'http://x').pathname;
    } catch {
      return send(res, 400, { error: 'bad request' });
    }
    const addr = clientIp(req);
    const ip = ipBucket(addr);
    const ip48 = ipBucket(addr, 48);

    if (req.method === 'GET' && STATIC[p]) {
      if (PAGE_EVENTS[p]) count(PAGE_EVENTS[p]);
      return serveFile(res, ...STATIC[p]);
    }
    if (req.method === 'GET' && /^\/n\/[A-Za-z0-9_-]{22}$/.test(p)) {
      count('view_note');
      return serveFile(res, 'note.html', 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && /^\/m\/[A-Za-z0-9_-]{22}$/.test(p)) {
      count('view_manage');
      return serveFile(res, 'manage.html', 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/healthz') return send(res, 200, { ok: true });

    if (req.method === 'POST' && p === '/api/notes') {
      if (!createLimit.take(ip) || !createLimitWide.take(ip48)) {
        const wait = Math.max(createLimit.retryAfter(ip), createLimitWide.retryAfter(ip48));
        return send(res, 429, { error: 'too many notes, try again later' }, undefined, { 'Retry-After': String(wait) });
      }
      const body = await readJson(req);
      const ttl = typeof body.ttl === 'string' && Object.hasOwn(TTLS, body.ttl) ? TTLS[body.ttl] : 0;
      if (!ttl) return send(res, 400, { error: 'ttl must be one of ' + Object.keys(TTLS).join(', ') });
      if (!validEnvelope(body.envelope)) return send(res, 400, { error: 'invalid envelope' });
      if (!isKey(body.proofHash)) return send(res, 400, { error: 'invalid proofHash' });
      if (!isKey(body.manageHash)) return send(res, 400, { error: 'invalid manageHash' });
      const stored = cleanEnvelope(body.envelope);
      const cost = stored.length + ROW_OVERHEAD;
      const no = refusal(ip48, cost);
      if (no) return send(res, 507, no);
      const id = randomBytes(16).toString('base64url');
      const t = now();
      q.insert.run(id, stored, body.proofHash, body.manageHash, body.burn === false ? 0 : 1, t, t + ttl * 1000);
      storedBytes += cost;
      track(id, ip48, cost);
      count('sealed');
      return send(res, 201, { id, expiresAt: t + ttl * 1000 });
    }

    const m = p.match(/^\/api\/notes\/([^/]+)(?:\/(burn|edit|delete))?$/);
    if (m) {
      const [, id, action] = m;
      if (!ID_RE.test(id)) return send(res, 404, { error: 'note not found' });

      if (req.method === 'GET' && !action) {
        if (!readLimit.take(ip)) return send(res, 429, { error: 'slow down' }, undefined, { 'Retry-After': String(readLimit.retryAfter(ip)) });
        const row = q.get.get(id, now());
        if (!row) return send(res, 404, { error: 'note not found' });
        return send(res, 200, { envelope: JSON.parse(row.envelope), burn: !!row.burn, expiresAt: row.expires_at });
      }

      if (req.method === 'POST' && action) {
        const body = await readJson(req);
        const row = q.get.get(id, now());
        if (!row) return send(res, 404, { error: 'note not found' });

        // burn needs the reader's proof (only a real unlock produces it); edit and
        // delete need the sender's manage key.
        const ok = action === 'burn' ? secretMatches(body.proof, row.proof_hash) : secretMatches(body.manageKey, row.manage_hash);
        if (!ok) {
          if (!authLimit.take(ip)) return send(res, 429, { error: 'slow down' }, undefined, { 'Retry-After': String(authLimit.retryAfter(ip)) });
          return send(res, 403, { error: action === 'burn' ? 'proof rejected' : 'manage key rejected' });
        }
        if (action !== 'edit') {
          erase(row);
          count(action === 'burn' ? 'read' : 'deleted');
          return send(res, 204);
        }
        if (!editLimit.take(id)) return send(res, 429, { error: 'too many edits, wait a moment' }, undefined, { 'Retry-After': String(editLimit.retryAfter(id)) });
        if (!validEnvelope(body.envelope)) return send(res, 400, { error: 'invalid envelope' });
        if (!isKey(body.proofHash)) return send(res, 400, { error: 'invalid proofHash' });
        const stored = cleanEnvelope(body.envelope);
        const was = owner.get(id);
        const oldCost = row.envelope.length + ROW_OVERHEAD;
        const cost = stored.length + ROW_OVERHEAD;
        // Only growth can be refused: shrinking or same-size edits always fit.
        if (cost > oldCost) {
          const no = was ? refusal(was.bucket, cost, was.cost) : storedBytes - oldCost + cost > maxStorageBytes ? FULL : null;
          if (no) return send(res, 507, no);
        }
        q.update.run(stored, body.proofHash, id);
        storedBytes += cost - oldCost;
        if (was) {
          untrack(id);
          track(id, was.bucket, cost);
        }
        scrub(); // the old ciphertext is still in the WAL until it is folded in and truncated
        count('edited');
        return send(res, 200, { id, expiresAt: row.expires_at });
      }
      return send(res, 405, { error: 'method not allowed' });
    }

    return send(res, 404, { error: 'not found' });
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      const problem = err.status ? null : storageProblem(err);
      if (!res.headersSent) {
        if (err.status) send(res, err.status, { error: err.message });
        else if (problem) send(res, problem.status, { error: problem.message });
        else send(res, 500, { error: 'server error' });
      }
      if (!err.status) report(err);
    });
  });
  server.on('close', () => {
    clearInterval(timer);
    flushCounts();
    db.close();
  });
  server.purge = purge;
  server.db = db; // for tests
  purge(); // clear anything that expired while the server was down
  return server;
}

// Daily totals for the last `days` days, newest first: [{ day, sealed, read, ... }].
export const COUNT_EVENTS = ['view_home', 'view_note', 'view_manage', 'view_terms', 'sealed', 'read', 'edited', 'deleted', 'expired'];
export function usageReport(db, days = 30, today = new Date()) {
  const has = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'daily_counts'").get();
  const rows = has ? db.prepare('SELECT day, event, n FROM daily_counts WHERE day > ? ORDER BY day DESC').all(new Date(today - days * 86_400_000).toISOString().slice(0, 10)) : [];
  const byDay = new Map();
  for (const { day, event, n } of rows) {
    if (!byDay.has(day)) byDay.set(day, Object.fromEntries([['day', day], ...COUNT_EVENTS.map((e) => [e, 0])]));
    if (event in byDay.get(day)) byDay.get(day)[event] = n;
  }
  return [...byDay.values()];
}

function printStats(dataDir, args) {
  const days = Number(args[args.indexOf('--days') + 1]) || 30;
  const file = path.join(dataDir, 'sealnote.db');
  let db;
  try {
    db = new DatabaseSync(file, { readOnly: true });
  } catch {
    console.error(`sealnote: no database at ${file} yet`);
    process.exit(1);
  }
  const report = usageReport(db, days);
  db.close();
  if (args.includes('--json')) return console.log(JSON.stringify(report, null, 2));
  const cols = [['day', 'Day'], ['view_home', 'Home'], ['view_note', 'Note pages'], ['sealed', 'Sealed'], ['read', 'Read'], ['edited', 'Edited'], ['deleted', 'Deleted'], ['expired', 'Expired'], ['view_terms', 'Terms']];
  const total = Object.fromEntries([['day', 'Total'], ...COUNT_EVENTS.map((e) => [e, report.reduce((sum, r) => sum + r[e], 0)])]);
  const table = [cols.map(([, h]) => h), ...[...report, total].map((r) => cols.map(([k]) => String(r[k])))];
  const width = cols.map((_, i) => Math.max(...table.map((row) => row[i].length)));
  console.log(`sealnote usage, last ${days} days (counts only: nothing about who)\n`);
  table.forEach((row, i) => {
    console.log(row.map((cell, j) => (j ? cell.padStart(width[j]) : cell.padEnd(width[j]))).join('  '));
    if (i === 0 || i === table.length - 2) console.log(width.map((w) => '-'.repeat(w)).join('  '));
  });
  if (!report.length) console.log('(nothing counted yet)');
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dataDir = process.env.SEALNOTE_DATA || path.join(ROOT, 'data');
  if (process.argv[2] === 'stats') {
    printStats(dataDir, process.argv.slice(3));
    process.exit(0);
  }
  await mkdir(dataDir, { recursive: true });
  const port = Number(process.env.PORT || 8787);
  const host = process.env.HOST || '127.0.0.1';
  let trustProxy;
  try {
    trustProxy = parseTrustProxy(process.env.TRUST_PROXY);
  } catch (err) {
    console.error(`sealnote: ${err.message}`);
    process.exit(1);
  }
  const trustedPeers = (process.env.TRUSTED_PEERS || '').split(',').map((x) => x.trim()).filter(Boolean);
  if (trustedPeers.length && !trustProxy) {
    console.error('sealnote: TRUSTED_PEERS is set but TRUST_PROXY is not, so it has no effect. Set TRUST_PROXY to 1 or cloudflare.');
  }
  try {
    peerMatcher(trustedPeers);
  } catch (err) {
    console.error(`sealnote: ${err.message}`);
    process.exit(1);
  }
  const mb = (name, fallback) => {
    const n = Number(process.env[name] ?? fallback);
    if (!(n > 0)) {
      console.error(`sealnote: ${name} must be a positive number, not "${process.env[name]}"`);
      process.exit(1);
    }
    return Math.floor(n * 1024 * 1024);
  };
  const maxStorageBytes = mb('SEALNOTE_MAX_STORAGE_MB', 256);
  const app = createApp({
    maxStorageBytes,
    maxBucketBytes: mb('SEALNOTE_MAX_SHARE_MB', maxStorageBytes / 16 / 1024 / 1024),
    dbPath: path.join(dataDir, 'sealnote.db'),
    trustProxy,
    trustedPeers: trustedPeers.length ? trustedPeers : null,
  });
  app.listen(port, host, () => console.log(`sealnote on http://${host}:${port}`));
}
