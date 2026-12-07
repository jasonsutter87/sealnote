import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp, usageReport } from '../server.js';
import { seal, open, newManageKey } from '../public/crypto.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const DAY = '2023-11-14'; // the test clock below

async function boot(dbPath = ':memory:') {
  let clock = 1_699_963_200_000;
  const app = createApp({ dbPath, now: () => clock });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  const post = (p, body) => fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { app, base, post, tick: (ms) => (clock += ms), close: () => new Promise((r) => app.close(r)) };
}

async function note(post, ttl = '1d') {
  const manage = await newManageKey();
  const sealed = await seal('a private note', 'pw', { iterations: 100_000 });
  const res = await post('/api/notes', { envelope: sealed.envelope, proofHash: sealed.proofHash, manageHash: manage.manageHash, ttl });
  return { id: (await res.json()).id, sealed, manage };
}

test('usage is counted per day and kind of event, and nothing about who', async (t) => {
  const s = await boot();
  t.after(s.close);
  await fetch(s.base + '/');
  await fetch(s.base + '/');
  await fetch(s.base + '/terms');
  const a = await note(s.post);
  await fetch(`${s.base}/n/${a.id}`);
  const got = await (await fetch(`${s.base}/api/notes/${a.id}`)).json();
  const { proof } = await open(got.envelope, a.sealed.linkKey, 'pw'); // only a real unlock gives the proof
  assert.equal((await s.post(`/api/notes/${a.id}/burn`, { proof })).status, 204);
  const b = await note(s.post);
  await fetch(`${s.base}/m/${b.id}`);
  const edit = await seal('changed', 'pw', { iterations: 100_000 });
  await s.post(`/api/notes/${b.id}/edit`, { manageKey: b.manage.manageKey, envelope: edit.envelope, proofHash: edit.proofHash });
  await s.post(`/api/notes/${b.id}/delete`, { manageKey: b.manage.manageKey });
  await note(s.post, '1h');
  await s.post(`/api/notes/${b.id}/burn`, { proof: 'AAAA' }); // a failed attempt counts as nothing
  s.tick(2 * 3600_000);
  s.app.purge(); // expires the 1h note and writes the counts

  const [today] = usageReport(s.app.db, 30, new Date(1_699_963_200_000 + 2 * 3600_000));
  assert.deepEqual(today, { day: DAY, view_home: 2, view_note: 1, view_manage: 1, view_terms: 1, sealed: 3, read: 1, edited: 1, deleted: 1, expired: 1 });

  // The table holds only a day, a kind and a number: no address, no note id.
  const cols = s.app.db.prepare('PRAGMA table_info(daily_counts)').all().map((c) => c.name);
  assert.deepEqual(cols, ['day', 'event', 'n']);
  const values = JSON.stringify(s.app.db.prepare('SELECT * FROM daily_counts').all());
  assert.doesNotMatch(values, /127\.0\.0\.1|::1/);
  assert.ok(!values.includes(a.id) && !values.includes(b.id));
});

test('counts are kept in memory until the minute sweep, then added up across days', async (t) => {
  const s = await boot();
  t.after(s.close);
  await fetch(s.base + '/');
  assert.equal(s.app.db.prepare('SELECT COUNT(*) AS n FROM daily_counts').get().n, 0); // no write per page view
  s.app.purge();
  await fetch(s.base + '/');
  s.app.purge();
  assert.equal(s.app.db.prepare("SELECT n FROM daily_counts WHERE event = 'view_home'").get().n, 2);
  s.tick(86_400_000);
  await fetch(s.base + '/');
  s.app.purge();
  const report = usageReport(s.app.db, 30, new Date(1_699_963_200_000 + 86_400_000));
  assert.deepEqual(report.map((r) => [r.day, r.view_home]), [['2023-11-15', 1], [DAY, 2]]);
});

test('`node server.js stats` prints the totals from the data folder', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sealnote-stats-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const s = await boot(path.join(dir, 'sealnote.db'));
  await fetch(s.base + '/');
  await note(s.post);
  await s.close(); // closing writes what's still in memory
  const run = (...args) => execFileSync(process.execPath, ['--no-warnings', 'server.js', 'stats', '--days', '100000', ...args], { cwd: ROOT, env: { ...process.env, SEALNOTE_DATA: dir }, encoding: 'utf8' });
  const text = run();
  assert.match(text, /nothing about who/);
  assert.match(text, new RegExp(`${DAY}\\s+1\\s+0\\s+1`)); // day, home 1, note pages 0, sealed 1
  const json = JSON.parse(run('--json'));
  assert.equal(json[0].sealed, 1);
});
