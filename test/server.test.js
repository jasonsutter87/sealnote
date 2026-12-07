import test from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../server.js';
import { seal, open, newManageKey } from '../public/crypto.js';

const FAST = { iterations: 100_000 };
const MANAGE = await newManageKey();
const MH = MANAGE.manageHash;

async function boot(opts = {}) {
  let clock = 1_700_000_000_000;
  const app = createApp({ now: () => clock, ...opts });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  const api = (p, init = {}) =>
    fetch(base + p, {
      ...init,
      headers: init.body ? { 'content-type': 'application/json' } : {},
      body: init.body && JSON.stringify(init.body),
    });
  return { app, base, api, tick: (ms) => (clock += ms), close: () => new Promise((r) => app.close(r)) };
}

async function makeNote(api, extra = {}) {
  const sealed = await seal('API_KEY=secret', 'pw', FAST);
  const res = await api('/api/notes', { method: 'POST', body: { envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH, ttl: '1d', ...extra } });
  return { res, sealed, body: res.status === 201 ? await res.json() : await res.json().catch(() => null) };
}

test('create, fetch ciphertext, decrypt, burn', async (t) => {
  const s = await boot();
  t.after(s.close);
  const { res, sealed, body } = await makeNote(s.api);
  assert.equal(res.status, 201);
  assert.match(body.id, /^[A-Za-z0-9_-]{22}$/);

  const got = await (await s.api(`/api/notes/${body.id}`)).json();
  assert.deepEqual(got.envelope, sealed.envelope);
  assert.equal(got.burn, true);
  assert.ok(!JSON.stringify(got).includes('secret'));

  const { plaintext, proof } = await open(got.envelope, sealed.linkKey, 'pw');
  assert.equal(plaintext, 'API_KEY=secret');

  assert.equal((await s.api(`/api/notes/${body.id}/burn`, { method: 'POST', body: { proof } })).status, 204);
  assert.equal((await s.api(`/api/notes/${body.id}`)).status, 404);
});

test('a fake proof cannot burn the note (user C cannot destroy it)', async (t) => {
  const s = await boot();
  t.after(s.close);
  const { body } = await makeNote(s.api);
  const fake = Buffer.alloc(32, 7).toString('base64url');
  assert.equal((await s.api(`/api/notes/${body.id}/burn`, { method: 'POST', body: { proof: fake } })).status, 403);
  assert.equal((await s.api(`/api/notes/${body.id}/burn`, { method: 'POST', body: { proof: 'x' } })).status, 403);
  assert.equal((await s.api(`/api/notes/${body.id}`)).status, 200);
});

test('notes expire', async (t) => {
  const s = await boot();
  t.after(s.close);
  const { sealed } = await makeNote(s.api);
  const r = await s.api('/api/notes', { method: 'POST', body: { envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' } });
  const { id } = await r.json();
  assert.equal((await s.api(`/api/notes/${id}`)).status, 200);
  s.tick(3600_000 + 1);
  assert.equal((await s.api(`/api/notes/${id}`)).status, 404);
  s.app.purge();
  assert.equal((await s.api(`/api/notes/${id}`)).status, 404);
});

test('burn:false is kept on the note', async (t) => {
  const s = await boot();
  t.after(s.close);
  const { body } = await makeNote(s.api, { burn: false });
  assert.equal((await (await s.api(`/api/notes/${body.id}`)).json()).burn, false);
});

test('rejects bad input', async (t) => {
  const s = await boot();
  t.after(s.close);
  const { sealed } = await makeNote(s.api);
  const post = (body) => s.api('/api/notes', { method: 'POST', body });
  assert.equal((await post({ envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH, ttl: '99y' })).status, 400);
  assert.equal((await post({ envelope: { ...sealed.envelope, iter: 5 }, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' })).status, 400);
  assert.equal((await post({ envelope: { ...sealed.envelope, ct: '<script>' }, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' })).status, 400);
  assert.equal((await post({ envelope: sealed.envelope, proofHash: 'nope', ttl: '1h' })).status, 400);
  const huge = { ...sealed.envelope, ct: 'A'.repeat(300 * 1024) };
  assert.equal((await post({ envelope: huge, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' })).status, 413);
  const notJson = await fetch(s.base + '/api/notes', { method: 'POST', body: 'x', headers: { 'content-type': 'text/plain' } });
  assert.equal(notJson.status, 415);
  assert.equal((await s.api('/api/notes/../../etc')).status, 404);
  assert.equal((await s.api('/api/notes/short')).status, 404);
});

test('extra envelope fields are not stored', async (t) => {
  const s = await boot();
  t.after(s.close);
  const { sealed } = await makeNote(s.api);
  const r = await s.api('/api/notes', {
    method: 'POST',
    body: { envelope: { ...sealed.envelope, evil: '<img onerror=x>' }, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' },
  });
  const { id } = await r.json();
  const got = await (await s.api(`/api/notes/${id}`)).json();
  assert.equal(got.envelope.evil, undefined);
});

test('create is rate limited', async (t) => {
  const s = await boot({ limits: { create: 2 } });
  t.after(s.close);
  assert.equal((await makeNote(s.api)).res.status, 201);
  assert.equal((await makeNote(s.api)).res.status, 201);
  assert.equal((await makeNote(s.api)).res.status, 429);
});

test('pages and security headers', async (t) => {
  const s = await boot();
  t.after(s.close);
  const home = await fetch(s.base + '/');
  assert.equal(home.status, 200);
  assert.match(home.headers.get('content-security-policy'), /script-src 'self'/);
  assert.match(home.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(home.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(home.headers.get('cache-control'), 'no-store');
  const note = await fetch(s.base + '/n/AAAAAAAAAAAAAAAAAAAAAA');
  assert.equal(note.status, 200);
  assert.match(note.headers.get('content-type'), /text\/html/);
  assert.equal((await fetch(s.base + '/n/../server.js')).status, 404);
  assert.equal((await fetch(s.base + '/server.js')).status, 404);
});

test('sender can edit with the manage key; reader link and password still work', async (t) => {
  const s = await boot();
  t.after(s.close);
  const { body, sealed } = await makeNote(s.api, { burn: false });
  const resealed = await seal('API_KEY=rotated', 'pw', { ...FAST, linkKey: sealed.linkKey });
  const edit = (manageKey) =>
    s.api(`/api/notes/${body.id}/edit`, { method: 'POST', body: { manageKey, envelope: resealed.envelope, proofHash: resealed.proofHash } });

  // Reader-side secrets and fakes can't edit.
  assert.equal((await edit(sealed.linkKey)).status, 403);
  assert.equal((await edit('x')).status, 403);
  assert.equal((await edit(undefined)).status, 403);

  const ok = await edit(MANAGE.manageKey);
  assert.equal(ok.status, 200);
  assert.equal((await ok.json()).expiresAt, body.expiresAt); // edit doesn't extend life

  const got = await (await s.api(`/api/notes/${body.id}`)).json();
  const { plaintext, proof } = await open(got.envelope, sealed.linkKey, 'pw');
  assert.equal(plaintext, 'API_KEY=rotated');
  // The new proof works for burn; the old one no longer does.
  const oldProof = (await open(sealed.envelope, sealed.linkKey, 'pw')).proof;
  assert.equal((await s.api(`/api/notes/${body.id}/burn`, { method: 'POST', body: { proof: oldProof } })).status, 403);
  assert.equal((await s.api(`/api/notes/${body.id}/burn`, { method: 'POST', body: { proof } })).status, 204);
});

test('edit rejects a bad envelope', async (t) => {
  const s = await boot();
  t.after(s.close);
  const { body, sealed } = await makeNote(s.api);
  const r = await s.api(`/api/notes/${body.id}/edit`, {
    method: 'POST',
    body: { manageKey: MANAGE.manageKey, envelope: { ...sealed.envelope, iter: 1 }, proofHash: sealed.proofHash },
  });
  assert.equal(r.status, 400);
});

test('sender can delete with the manage key; nobody else can', async (t) => {
  const s = await boot();
  t.after(s.close);
  const { body, sealed } = await makeNote(s.api);
  const del = (manageKey) => s.api(`/api/notes/${body.id}/delete`, { method: 'POST', body: { manageKey } });
  assert.equal((await del(sealed.linkKey)).status, 403);
  assert.equal((await del(sealed.proofHash)).status, 403);
  assert.equal((await s.api(`/api/notes/${body.id}`)).status, 200);
  assert.equal((await del(MANAGE.manageKey)).status, 204);
  assert.equal((await s.api(`/api/notes/${body.id}`)).status, 404);
  assert.equal((await del(MANAGE.manageKey)).status, 404);
});

test('create requires a manage hash', async (t) => {
  const s = await boot();
  t.after(s.close);
  const sealed = await seal('x', 'pw', FAST);
  const r = await s.api('/api/notes', { method: 'POST', body: { envelope: sealed.envelope, proofHash: sealed.proofHash, ttl: '1h' } });
  assert.equal(r.status, 400);
});

test('old databases get the manage_hash column', async (t) => {
  const { DatabaseSync } = await import('node:sqlite');
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const file = mkdtempSync(tmpdir() + '/sealnote-') + '/old.db';
  const old = new DatabaseSync(file);
  old.exec('CREATE TABLE notes (id TEXT PRIMARY KEY, envelope TEXT NOT NULL, proof_hash TEXT NOT NULL, burn INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)');
  old.close();
  const s = await boot({ dbPath: file });
  t.after(s.close);
  assert.equal((await makeNote(s.api)).res.status, 201);
});

// Reads the raw database files and looks for a note's ciphertext bytes.
async function bytesOnDisk(file, needle) {
  const { readFileSync, existsSync } = await import('node:fs');
  const hay = ['', '-wal', '-shm'].filter((x) => existsSync(file + x)).map((x) => readFileSync(file + x));
  return hay.some((buf) => buf.includes(needle));
}

async function tmpDb() {
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  return mkdtempSync(tmpdir() + '/sealnote-') + '/notes.db';
}

for (const how of ['expiry', 'burn', 'delete']) {
  test(`after ${how}, the ciphertext is erased from the database files`, async (t) => {
    const file = await tmpDb();
    const s = await boot({ dbPath: file });
    t.after(s.close);
    const { body, sealed } = await makeNote(s.api, { ttl: '1h' });
    const needle = sealed.envelope.ct.slice(0, 40);
    assert.equal(await bytesOnDisk(file, needle), true, 'sanity: stored before removal');

    if (how === 'expiry') {
      s.tick(3600_000 + 1);
      s.app.purge();
    } else if (how === 'burn') {
      const { proof } = await open(sealed.envelope, sealed.linkKey, 'pw');
      assert.equal((await s.api(`/api/notes/${body.id}/burn`, { method: 'POST', body: { proof } })).status, 204);
    } else {
      assert.equal((await s.api(`/api/notes/${body.id}/delete`, { method: 'POST', body: { manageKey: MANAGE.manageKey } })).status, 204);
    }
    assert.equal(await bytesOnDisk(file, needle), false);
  });
}

test('after an edit, the old ciphertext is erased from the database files too (MBK-006)', async (t) => {
  const file = await tmpDb();
  const s = await boot({ dbPath: file });
  t.after(s.close);
  const { body, sealed } = await makeNote(s.api, { burn: false });
  const old = sealed.envelope.ct.slice(0, 40);
  assert.equal(await bytesOnDisk(file, old), true, 'sanity: stored before the edit');
  const resealed = await seal('API_KEY=rotated', 'pw', { ...FAST, linkKey: sealed.linkKey });
  const r = await s.api(`/api/notes/${body.id}/edit`, { method: 'POST', body: { manageKey: MANAGE.manageKey, envelope: resealed.envelope, proofHash: resealed.proofHash } });
  assert.equal(r.status, 200);
  assert.equal(await bytesOnDisk(file, resealed.envelope.ct.slice(0, 40)), true, 'new text is stored');
  assert.equal(await bytesOnDisk(file, old), false);
});

test('notes that expired while the server was down are erased at startup', async () => {
  const file = await tmpDb();
  const first = await boot({ dbPath: file });
  const { sealed } = await makeNote(first.api, { ttl: '1h' });
  await first.close();
  const needle = sealed.envelope.ct.slice(0, 40);
  const { createApp } = await import('../server.js');
  const later = createApp({ dbPath: file, now: () => 1_700_000_000_000 + 2 * 3600_000 });
  assert.equal(await bytesOnDisk(file, needle), false);
  await new Promise((r) => later.close(r));
});

test('brand files are served as SVG', async (t) => {
  const s = await boot();
  t.after(s.close);
  for (const f of ['/mark.svg', '/mark-broken.svg', '/favicon.svg']) {
    const r = await fetch(s.base + f);
    assert.equal(r.status, 200, f);
    assert.equal(r.headers.get('content-type'), 'image/svg+xml');
  }
});

test('rate limits key on the address the trusted proxy reports, not one the visitor wrote', async (t) => {
  // Behind a plain proxy: the visitor can prepend fake X-Forwarded-For entries; only the last counts.
  const s = await boot({ trustProxy: true, limits: { create: 1 } });
  t.after(s.close);
  const sealed = await seal('x', 'pw', FAST);
  const post = (xff) =>
    fetch(s.base + '/api/notes', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': xff },
      body: JSON.stringify({ envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' }),
    });
  assert.equal((await post('6.6.6.1, 10.0.0.5')).status, 201);
  assert.equal((await post('6.6.6.2, 10.0.0.5')).status, 429); // same real client, spoofed first entry ignored
  assert.equal((await post('10.0.0.9')).status, 201); // a different client

  // Behind Cloudflare: CF-Connecting-IP, and X-Forwarded-For is ignored entirely.
  const c = await boot({ trustProxy: 'cloudflare', limits: { create: 1 } });
  t.after(c.close);
  const cpost = (cf, xff) =>
    fetch(c.base + '/api/notes', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': cf, 'x-forwarded-for': xff },
      body: JSON.stringify({ envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' }),
    });
  assert.equal((await cpost('203.0.113.7', '1.1.1.1')).status, 201);
  assert.equal((await cpost('203.0.113.7', '2.2.2.2')).status, 429);
  assert.equal((await cpost('203.0.113.8', '2.2.2.2')).status, 201);
});

// Raw request so the path is sent exactly as written.
async function rawRequest(base, method, target, { body, type = 'application/json' } = {}) {
  const { request } = await import('node:http');
  const u = new URL(base);
  return new Promise((resolve, reject) => {
    const r = request({ host: u.hostname, port: u.port, method, path: target, headers: body === undefined ? {} : { 'content-type': type } }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    r.on('error', reject);
    r.end(body);
  });
}

test('odd input gets a clean 400, never a 500 or a stack trace in the log (MBK-005)', async (t) => {
  const s = await boot();
  t.after(s.close);
  const errors = [];
  const orig = console.error;
  console.error = (...a) => errors.push(a);
  t.after(() => (console.error = orig));
  const { sealed } = await makeNote(s.api);
  const good = { envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH };

  for (const body of ['null', '5', '"x"', '[]', 'true']) {
    for (const p of ['/api/notes', '/api/notes/AAAAAAAAAAAAAAAAAAAAAA/burn', '/api/notes/AAAAAAAAAAAAAAAAAAAAAA/edit', '/api/notes/AAAAAAAAAAAAAAAAAAAAAA/delete']) {
      assert.equal(await rawRequest(s.base, 'POST', p, { body }), 400, `${body} to ${p}`);
    }
  }
  for (const ttl of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 5, null, ['1h']]) {
    assert.equal((await s.api('/api/notes', { method: 'POST', body: { ...good, ttl } })).status, 400, String(ttl));
  }
  assert.equal(await rawRequest(s.base, 'GET', '//'), 400);
  assert.equal(await rawRequest(s.base, 'GET', '//evil.example/healthz'), 400);
  assert.equal(await rawRequest(s.base, 'GET', '/healthz'), 200);
  assert.deepEqual(errors, []);
});

test('a full disk gives a clear 507 and the server keeps serving (MBK-003)', async (t) => {
  const s = await boot();
  t.after(s.close);
  const first = await makeNote(s.api);
  assert.equal(first.res.status, 201);
  const errors = [];
  const orig = console.error;
  console.error = (...a) => errors.push(a);
  t.after(() => (console.error = orig));

  // Shrink the database so the next insert cannot fit, like a full disk.
  const pages = s.app.db.prepare('PRAGMA page_count').get().page_count;
  s.app.db.exec(`PRAGMA max_page_count = ${pages}`);
  const big = await seal('X'.repeat(20_000), 'pw', FAST);
  const res = await s.api('/api/notes', { method: 'POST', body: { envelope: big.envelope, proofHash: big.proofHash, manageHash: MH, ttl: '1h' } });
  assert.equal(res.status, 507);
  assert.match((await res.json()).error, /out of space/);
  assert.equal(errors.every((e) => e.length === 1 && !String(e[0]).includes('\n    at ')), true, 'no stack traces');

  // Reads and burns still work.
  assert.equal((await s.api(`/api/notes/${first.body.id}`)).status, 200);
  const { proof } = await open(first.sealed.envelope, first.sealed.linkKey, 'pw');
  assert.equal((await s.api(`/api/notes/${first.body.id}/burn`, { method: 'POST', body: { proof } })).status, 204);
});

test('the sweep never throws, even when the database is broken (MBK-003)', async (t) => {
  const s = await boot();
  t.after(s.close);
  const orig = console.error;
  console.error = () => {};
  t.after(() => (console.error = orig));
  s.app.db.exec('DROP TABLE notes');
  assert.doesNotThrow(() => s.app.purge());
  assert.equal((await s.api('/healthz')).status, 200);
});

test('only a sane PBKDF2 iteration count is accepted (MBK-008)', async (t) => {
  const s = await boot();
  t.after(s.close);
  const { sealed } = await makeNote(s.api);
  for (const iter of [99_999, 1_000_001, 10_000_000, 1.5, '600000']) {
    const r = await s.api('/api/notes', { method: 'POST', body: { envelope: { ...sealed.envelope, iter }, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' } });
    assert.equal(r.status, 400, String(iter));
  }
  const ok = await s.api('/api/notes', { method: 'POST', body: { envelope: { ...sealed.envelope, iter: 1_000_000 }, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' } });
  assert.equal(ok.status, 201);
});

test('TRUST_PROXY accepts known values and refuses everything else (MBK-004)', async () => {
  const { parseTrustProxy } = await import('../server.js');
  for (const v of [undefined, '', '0', 'off', 'false']) assert.equal(parseTrustProxy(v), false, String(v));
  for (const v of ['1', 'true', 'TRUE']) assert.equal(parseTrustProxy(v), true, v);
  assert.equal(parseTrustProxy('cloudflare'), 'cloudflare');
  for (const v of ['cloudfare', 'yes please', '2', 'xff']) assert.throws(() => parseTrustProxy(v), /TRUST_PROXY/, v);
});

test('a bad TRUST_PROXY stops the server at startup (MBK-004)', async () => {
  const { spawn } = await import('node:child_process');
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const child = spawn(process.execPath, ['--no-warnings', 'server.js'], {
    env: { ...process.env, TRUST_PROXY: 'cloudfare', PORT: '0', SEALNOTE_DATA: mkdtempSync(tmpdir() + '/sealnote-') },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let err = '';
  child.stderr.on('data', (d) => (err += d));
  const timer = setTimeout(() => child.kill(), 5000);
  const code = await new Promise((r) => child.on('exit', r));
  clearTimeout(timer);
  assert.equal(code, 1);
  assert.match(err, /TRUST_PROXY must be/);
});

test('with TRUSTED_PEERS, proxy headers from anyone else are ignored (MBK-004)', async (t) => {
  const sealed = await seal('x', 'pw', FAST);
  const post = (base, cf) =>
    fetch(base + '/api/notes', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': cf },
      body: JSON.stringify({ envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' }),
    });
  // We connect from 127.0.0.1, which is not the trusted peer here: the forged header is ignored.
  const stranger = await boot({ trustProxy: 'cloudflare', trustedPeers: ['10.9.9.9'], limits: { create: 1 } });
  t.after(stranger.close);
  assert.equal((await post(stranger.base, '203.0.113.1')).status, 201);
  assert.equal((await post(stranger.base, '203.0.113.2')).status, 429);
  // From the trusted peer (loopback, also written as an IPv4-mapped address) the header counts.
  const trusted = await boot({ trustProxy: 'cloudflare', trustedPeers: ['::ffff:127.0.0.1'], limits: { create: 1 } });
  t.after(trusted.close);
  assert.equal((await post(trusted.base, '203.0.113.1')).status, 201);
  assert.equal((await post(trusted.base, '203.0.113.2')).status, 201);
});

test('a total storage cap refuses creates with 507 and frees up when notes go (MBK-002)', async (t) => {
  const s = await boot({ maxStorageBytes: 2500, maxBucketBytes: 1e9, reserve: 0 });
  t.after(s.close);
  const ids = [];
  let refused;
  for (let i = 0; i < 20 && !refused; i++) {
    const r = await makeNote(s.api);
    if (r.res.status === 201) ids.push(r.body.id);
    else refused = r;
  }
  assert.ok(ids.length >= 1 && ids.length < 20, `accepted ${ids.length}`);
  assert.equal(refused.res.status, 507);
  assert.match(refused.body.error, /full/);
  // Deleting one makes room again.
  assert.equal((await s.api(`/api/notes/${ids[0]}/delete`, { method: 'POST', body: { manageKey: MANAGE.manageKey } })).status, 204);
  assert.equal((await makeNote(s.api)).res.status, 201);
  // Edits can't grow a note past the cap either.
  const big = await seal('X'.repeat(3000), 'pw', FAST);
  const r = await s.api(`/api/notes/${ids[1]}/edit`, { method: 'POST', body: { manageKey: MANAGE.manageKey, envelope: big.envelope, proofHash: big.proofHash } });
  assert.equal(r.status, 507);
});

test('expiry gives storage back to the cap (MBK-002)', async (t) => {
  const s = await boot({ maxStorageBytes: 1500, maxBucketBytes: 1e9, reserve: 0 });
  t.after(s.close);
  while ((await makeNote(s.api, { ttl: '1h' })).res.status === 201);
  s.tick(3600_000 + 1);
  s.app.purge();
  assert.equal((await makeNote(s.api)).res.status, 201);
});

test('IPv6 addresses are limited per /64, not per address (MBK-002)', async () => {
  const { ipBucket } = await import('../server.js');
  assert.equal(ipBucket('2001:db8:1:2:aaaa:bbbb:cccc:dddd'), ipBucket('2001:0db8:0001:0002::1'));
  assert.equal(ipBucket('2001:db8:1:2::1'), ipBucket('2001:DB8:1:2:ffff:ffff:ffff:ffff'));
  assert.notEqual(ipBucket('2001:db8:1:2::1'), ipBucket('2001:db8:1:3::1'));
  assert.equal(ipBucket('::ffff:203.0.113.9'), '203.0.113.9');
  assert.equal(ipBucket('203.0.113.9'), '203.0.113.9');
  assert.equal(ipBucket('::1'), ipBucket('0:0:0:0:5::9'));
  // MBK-024: ports, brackets and every spelling of a mapped IPv4 address.
  assert.equal(ipBucket('1.2.3.4:5555'), '1.2.3.4');
  assert.equal(ipBucket('[2001:db8:1:2::1]:443'), ipBucket('2001:db8:1:2::9'));
  assert.equal(ipBucket('[2001:db8::1]'), ipBucket('2001:db8::2'));
  for (const v of ['::ffff:102:304', '0:0:0:0:0:ffff:1.2.3.4', '::FFFF:1.2.3.4']) assert.equal(ipBucket(v), '1.2.3.4', v);
  // MBK-022: a coarser /48 bucket for whole delegations.
  assert.equal(ipBucket('2001:db8:1:2::1', 48), ipBucket('2001:db8:1:ffff::1', 48));
  assert.notEqual(ipBucket('2001:db8:1::1', 48), ipBucket('2001:db8:2::1', 48));
  const { normalizeIp } = await import('../server.js');
  assert.equal(normalizeIp('not an ip'), '');
  assert.equal(normalizeIp('1.2.3.4:80'), '1.2.3.4');
  assert.equal(ipBucket('fe80::1%en0'), ipBucket('fe80::2'));
  assert.equal(ipBucket('?'), '?');
});

test('rotating through one IPv6 /64 does not escape the create limit (MBK-002)', async (t) => {
  const s = await boot({ trustProxy: 'cloudflare', limits: { create: 2 } });
  t.after(s.close);
  const sealed = await seal('x', 'pw', FAST);
  const post = (cf) =>
    fetch(s.base + '/api/notes', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': cf },
      body: JSON.stringify({ envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' }),
    });
  assert.equal((await post('2001:db8:1:2::1')).status, 201);
  assert.equal((await post('2001:db8:1:2::2')).status, 201);
  assert.equal((await post('2001:db8:1:2:dead:beef::3')).status, 429);
  assert.equal((await post('2001:db8:1:9::1')).status, 201);
});

test('the limiter map is bounded (MBK-002)', async () => {
  const { Limiter } = await import('../server.js');
  const l = new Limiter(5, 60_000, 100);
  for (let i = 0; i < 1000; i++) l.take('k' + i);
  assert.ok(l.hits.size <= 100);
  assert.equal(l.hits.has('k999'), true);
});

test('junk requests from the same address cannot stop a real burn (MBK-001)', async (t) => {
  const s = await boot({ limits: { auth: 3 } });
  t.after(s.close);
  const { body, sealed } = await makeNote(s.api);
  const { proof } = await open(sealed.envelope, sealed.linkKey, 'pw');
  const ghost = 'AAAAAAAAAAAAAAAAAAAAAA';
  // Junk at an id that doesn't exist uses up nothing.
  for (let i = 0; i < 20; i++) assert.equal((await s.api(`/api/notes/${ghost}/burn`, { method: 'POST', body: { proof: 'x' } })).status, 404);
  // Wrong proofs on the real note are capped, with a hint of when to retry...
  const fake = Buffer.alloc(32, 7).toString('base64url');
  const codes = [];
  let last;
  for (let i = 0; i < 6; i++) {
    last = await s.api(`/api/notes/${body.id}/burn`, { method: 'POST', body: { proof: fake } });
    codes.push(last.status);
  }
  assert.deepEqual(codes, [403, 403, 403, 429, 429, 429]);
  assert.ok(Number(last.headers.get('retry-after')) >= 1);
  // ...but the right proof still burns, even from the limited address.
  assert.equal((await s.api(`/api/notes/${body.id}/burn`, { method: 'POST', body: { proof } })).status, 204);
  assert.equal((await s.api(`/api/notes/${body.id}`)).status, 404);
});

test('the sender can still delete and edit while junk fills the wrong-secret limit (MBK-001)', async (t) => {
  const s = await boot({ limits: { auth: 1 } });
  t.after(s.close);
  const { body } = await makeNote(s.api, { burn: false });
  for (let i = 0; i < 5; i++) await s.api(`/api/notes/${body.id}/delete`, { method: 'POST', body: { manageKey: 'x' } });
  assert.equal((await s.api(`/api/notes/${body.id}/delete`, { method: 'POST', body: { manageKey: MANAGE.manageKey } })).status, 204);
});

test('backslash request targets are refused like // ones (MBK-020)', async (t) => {
  const s = await boot();
  t.after(s.close);
  for (const target of ['/\\evil.example/healthz', '/\\healthz', '/api\\notes', '/n/AAAAAAAAAAAAAAAAAAAAAA\\x']) {
    assert.equal(await rawRequest(s.base, 'GET', target), 400, target);
  }
  assert.equal(await rawRequest(s.base, 'GET', '/%5chealthz'), 404);
  assert.equal(await rawRequest(s.base, 'GET', '/healthz'), 200);
});

test('edits are limited per note, even with the right key; burn and delete are not (MBK-021)', async (t) => {
  const s = await boot({ limits: { edit: 3 } });
  t.after(s.close);
  const { body, sealed } = await makeNote(s.api, { burn: false });
  const other = await makeNote(s.api, { burn: false });
  const edit = (id) => s.api(`/api/notes/${id}/edit`, { method: 'POST', body: { manageKey: MANAGE.manageKey, envelope: sealed.envelope, proofHash: sealed.proofHash } });
  const codes = [];
  for (let i = 0; i < 5; i++) codes.push((await edit(body.id)).status);
  assert.deepEqual(codes, [200, 200, 200, 429, 429]);
  assert.equal((await edit(other.body.id)).status, 200, 'another note is unaffected');
  // A reader's burn with the right proof still works for the busy note.
  const { proof } = await open(sealed.envelope, sealed.linkKey, 'pw');
  assert.equal((await s.api(`/api/notes/${body.id}/burn`, { method: 'POST', body: { proof } })).status, 204);
});

test('hopping between /64s inside one /48 hits the wider create limit (MBK-022)', async (t) => {
  const s = await boot({ trustProxy: 'cloudflare', limits: { create: 2, createWide: 3 } });
  t.after(s.close);
  const sealed = await seal('x', 'pw', FAST);
  const post = (cf) =>
    fetch(s.base + '/api/notes', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': cf },
      body: JSON.stringify({ envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' }),
    });
  const codes = [];
  for (let i = 1; i <= 5; i++) codes.push((await post(`2001:db8:7:${i}::1`)).status);
  assert.deepEqual(codes, [201, 201, 201, 429, 429]);
  assert.equal((await post('2001:db8:8:1::1')).status, 201, 'another /48 is unaffected');
  // A garbage header falls back to the connection's own address instead of making its own bucket.
  const bad = await boot({ trustProxy: true, limits: { create: 1 } });
  t.after(bad.close);
  const hit = (v) => fetch(bad.base + '/api/notes', { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': v }, body: '{}' });
  await hit('junk1');
  assert.equal((await hit('junk2')).status, 429);
});

test('TRUSTED_PEERS accepts addresses and CIDR ranges and refuses typos (MBK-023)', async () => {
  const { peerMatcher } = await import('../server.js');
  const m = peerMatcher(['172.18.0.0/16', '10.0.0.5', '::1', 'fd00::/8']);
  assert.equal(m('172.18.3.4'), true);
  assert.equal(m('::ffff:172.18.3.4'), true);
  assert.equal(m('172.19.0.1'), false);
  assert.equal(m('10.0.0.5'), true);
  assert.equal(m('10.0.0.6'), false);
  assert.equal(m('::1'), true);
  assert.equal(m('fd12::1'), true);
  assert.equal(m('2001:db8::1'), false);
  assert.equal(m(undefined), false);
  for (const bad of ['172.18.0.0/33', 'nonsense', '1.2.3.4/x', '1.2.3.4/8/9', '']) assert.throws(() => peerMatcher([bad]), /TRUSTED_PEERS/, bad);
  assert.throws(() => createApp({ trustProxy: true, trustedPeers: ['oops'] }), /TRUSTED_PEERS/);
});

test('a CIDR in TRUSTED_PEERS works on a real connection (MBK-023)', async (t) => {
  const s = await boot({ trustProxy: 'cloudflare', trustedPeers: ['127.0.0.0/8'], limits: { create: 1 } });
  t.after(s.close);
  const sealed = await seal('x', 'pw', FAST);
  const post = (cf) => fetch(s.base + '/api/notes', { method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': cf }, body: JSON.stringify({ envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH, ttl: '1h' }) });
  assert.equal((await post('203.0.113.1')).status, 201);
  assert.equal((await post('203.0.113.2')).status, 201);
});

test('a bad TRUSTED_PEERS stops the server at startup (MBK-023)', async () => {
  const { spawn } = await import('node:child_process');
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const child = spawn(process.execPath, ['--no-warnings', 'server.js'], {
    env: { ...process.env, TRUST_PROXY: '1', TRUSTED_PEERS: '172.18.0.0/99', PORT: '0', SEALNOTE_DATA: mkdtempSync(tmpdir() + '/sealnote-') },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let err = '';
  child.stderr.on('data', (d) => (err += d));
  const timer = setTimeout(() => child.kill(), 5000);
  const code = await new Promise((r) => child.on('exit', r));
  clearTimeout(timer);
  assert.equal(code, 1);
  assert.match(err, /TRUSTED_PEERS entry/);
});

// A visitor identified by the address a trusted proxy reports.
async function bootProxied(opts) {
  const s = await boot({ trustProxy: 'cloudflare', limits: { create: 1000, createWide: 1000 }, ...opts });
  const sealed = await seal('API_KEY=secret', 'pw', FAST);
  s.create = async (cf, extra = {}) => {
    const res = await fetch(s.base + '/api/notes', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': cf },
      body: JSON.stringify({ envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: MH, ttl: '7d', ...extra }),
    });
    return { status: res.status, body: await res.json() };
  };
  return s;
}

test('one network cannot fill the whole cap and lock everyone else out (MBK-019)', async (t) => {
  // Cap fits about 10 notes, one network may hold about 3, and the last 20% is kept for newcomers.
  const s = await bootProxied({ maxStorageBytes: 7500, maxBucketBytes: 2300 });
  t.after(s.close);
  const attacker = (i) => `2001:db8:aaaa:${i}::1`; // different /64s, one /48
  const results = [];
  for (let i = 0; i < 12; i++) results.push((await s.create(attacker(i))).status);
  const accepted = results.filter((c) => c === 201).length;
  assert.ok(accepted >= 1 && accepted <= 4, `attacker got ${accepted} notes in`);
  const refused = await s.create(attacker(99));
  assert.equal(refused.status, 507);
  assert.match(refused.body.error, /your network/);
  // Everyone else can still create, each from their own network.
  for (const ip of ['203.0.113.1', '203.0.113.2', '2001:db8:bbbb::1']) assert.equal((await s.create(ip)).status, 201, ip);
  // Deleting frees the share again.
  const first = await s.create('198.51.100.7');
  assert.equal(first.status, 201);
});

test('the last part of the cap is kept for networks that hold nothing yet (MBK-019)', async (t) => {
  const s = await bootProxied({ maxStorageBytes: 3000, maxBucketBytes: 1e9, reserve: 0.4 });
  t.after(s.close);
  for (let i = 1; i <= 4; i++) assert.equal((await s.create(`203.0.113.${i}`)).status, 201);
  // Total is now past 40% of the cap...
  // ...so a network that already holds a note is refused another one...
  assert.equal((await s.create('203.0.113.1')).status, 507);
  // ...but a brand-new network still gets in.
  assert.equal((await s.create('192.0.2.50')).status, 201);
});

test('a networks share is given back when its notes expire or are deleted (MBK-019)', async (t) => {
  const s = await bootProxied({ maxStorageBytes: 1e9, maxBucketBytes: 1500, reserve: 0 });
  t.after(s.close);
  const made = [];
  for (let i = 0; i < 10; i++) {
    const r = await s.create('203.0.113.9', { ttl: '1h' });
    if (r.status !== 201) break;
    made.push(r.body.id);
  }
  assert.ok(made.length >= 1 && made.length < 10);
  assert.equal((await s.create('203.0.113.9')).status, 507);
  assert.equal((await s.api(`/api/notes/${made[0]}/delete`, { method: 'POST', body: { manageKey: MANAGE.manageKey } })).status, 204);
  const again = await s.create('203.0.113.9', { ttl: '1h' });
  assert.equal(again.status, 201);
  assert.equal((await s.create('203.0.113.9')).status, 507);
  s.tick(3600_000 + 1);
  s.app.purge();
  assert.equal((await s.create('203.0.113.9')).status, 201);
});

test('the largest note is about 64 KB, still far more than a .env (MBK-019)', async (t) => {
  const s = await boot();
  t.after(s.close);
  const post = async (n) => {
    const big = await seal('X'.repeat(n), 'pw', FAST);
    return (await s.api('/api/notes', { method: 'POST', body: { envelope: big.envelope, proofHash: big.proofHash, manageHash: MH, ttl: '1h' } })).status;
  };
  assert.equal(await post(10_000), 201);
  assert.equal(await post(64_000), 201);
  assert.equal(await post(70_000), 400);
});

test('TRUSTED_PEERS without TRUST_PROXY warns at startup (MBK-023)', async () => {
  const { spawn } = await import('node:child_process');
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const child = spawn(process.execPath, ['--no-warnings', 'server.js'], {
    env: { ...process.env, TRUST_PROXY: '', TRUSTED_PEERS: '127.0.0.1', PORT: '0', SEALNOTE_DATA: mkdtempSync(tmpdir() + '/sealnote-') },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let err = '';
  const seen = new Promise((resolve) => child.stderr.on('data', (d) => ((err += d), /no effect/.test(err) && resolve())));
  const timer = setTimeout(() => child.kill(), 5000);
  await seen;
  clearTimeout(timer);
  child.kill();
  assert.match(err, /TRUSTED_PEERS is set but TRUST_PROXY is not/);
});

test('TRUSTED_PEERS masks are strict decimal numbers, and /0 is refused (MBK-028, MBK-029)', async () => {
  const { peerMatcher } = await import('../server.js');
  for (const bad of ['10.0.0.1/', '10.0.0.1/0', '::1/0', '10.0.0.1/0x10', '10.0.0.1/1e1', '10.0.0.1/-0', '10.0.0.1/+8', '10.0.0.1/ 8', '10.0.0.1/08x', '10.0.0.1/1000', '10.0.0.1/33', '::1/129']) {
    assert.throws(() => peerMatcher([bad]), /TRUSTED_PEERS entry/, JSON.stringify(bad));
  }
  assert.equal(peerMatcher(['10.0.0.1/32'])('8.8.8.8'), false);
  assert.equal(peerMatcher(['10.0.0.0/8'])('10.9.9.9'), true);
  assert.equal(peerMatcher(['fd00::/8'])('fd00::1'), true);
});

test('dot segments and encoded slashes in the path get a 400 (MBK-030)', async (t) => {
  const s = await boot();
  t.after(s.close);
  for (const target of ['/./healthz', '/%2e%2e/healthz', '/%2E/healthz', '/n/%2e%2e/healthz', '/a/../healthz', '/api%2fnotes', '/.%2e/healthz']) {
    assert.equal(await rawRequest(s.base, 'GET', target), 400, target);
  }
  assert.equal(await rawRequest(s.base, 'GET', '/healthz?x=/../'), 200);
  assert.equal(await rawRequest(s.base, 'GET', '/n/AAAAAAAAAAAAAAAAAAAAAA'), 200);
});

test('the terms page is served with the same security headers, and every page links to it and to the source', async (t) => {
  const s = await boot();
  t.after(s.close);
  const terms = await fetch(s.base + '/terms');
  assert.equal(terms.status, 200);
  assert.match(terms.headers.get('content-type'), /text\/html/);
  assert.match(terms.headers.get('content-security-policy'), /default-src 'none'/);
  const body = await terms.text();
  assert.match(body, /<h1>Terms and privacy<\/h1>/);
  assert.doesNotMatch(body, /<script|style=/); // nothing inline, CSP stays strict
  for (const page of ['/', '/n/AAAAAAAAAAAAAAAAAAAAAA', '/m/AAAAAAAAAAAAAAAAAAAAAA']) {
    const html = await (await fetch(s.base + page)).text();
    assert.match(html, /href="\/terms"/, `${page} links to the terms`);
    assert.match(html, /href="https:\/\/github\.com\/jasonsutter87\/sealnote"/, `${page} links to the source`);
  }
});
