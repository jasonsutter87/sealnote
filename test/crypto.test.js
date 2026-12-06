import test from 'node:test';
import assert from 'node:assert/strict';
import { seal, open, toB64u, fromB64u, sha256B64u, newManageKey } from '../public/crypto.js';

// Low iteration count keeps tests fast; the real default is checked separately.
const FAST = { iterations: 100_000 };
const ENV = 'DATABASE_URL=postgres://u:p@host/db\nSTRIPE_KEY=sk_test_abc123\n';

test('round trip: right password opens the note', async () => {
  const { envelope, linkKey } = await seal(ENV, 'correct horse', FAST);
  const { plaintext } = await open(envelope, linkKey, 'correct horse');
  assert.equal(plaintext, ENV);
});

test('envelope holds no plaintext, password or link key', async () => {
  const { envelope, linkKey } = await seal(ENV, 'correct horse', FAST);
  const json = JSON.stringify(envelope);
  assert.ok(!json.includes('sk_test_abc123'));
  assert.ok(!json.includes('correct horse'));
  assert.ok(!json.includes(linkKey));
});

test('wrong password fails', async () => {
  const { envelope, linkKey } = await seal(ENV, 'correct horse', FAST);
  await assert.rejects(open(envelope, linkKey, 'wrong'), /wrong password/);
});

test('password alone is not enough: wrong link key fails', async () => {
  const { envelope } = await seal(ENV, 'correct horse', FAST);
  const other = toB64u(crypto.getRandomValues(new Uint8Array(32)));
  await assert.rejects(open(envelope, other, 'correct horse'), /wrong password/);
});

test('missing or short link key is reported as incomplete link', async () => {
  const { envelope } = await seal(ENV, 'pw', FAST);
  await assert.rejects(open(envelope, '', 'pw'), /incomplete/);
  await assert.rejects(open(envelope, 'abc', 'pw'), /incomplete/);
});

test('tampered ciphertext fails', async () => {
  const { envelope, linkKey } = await seal(ENV, 'pw', FAST);
  const ct = fromB64u(envelope.ct);
  ct[0] ^= 1;
  await assert.rejects(open({ ...envelope, ct: toB64u(ct) }, linkKey, 'pw'), /wrong password/);
});

test('every note gets its own salt, iv and link key', async () => {
  const a = await seal(ENV, 'pw', FAST);
  const b = await seal(ENV, 'pw', FAST);
  assert.notEqual(a.envelope.salt, b.envelope.salt);
  assert.notEqual(a.envelope.iv, b.envelope.iv);
  assert.notEqual(a.linkKey, b.linkKey);
  assert.notEqual(a.envelope.ct, b.envelope.ct);
});

test('proof from opening matches the stored proof hash', async () => {
  const { envelope, linkKey, proofHash } = await seal(ENV, 'pw', FAST);
  const { proof } = await open(envelope, linkKey, 'pw');
  assert.equal(await sha256B64u(fromB64u(proof)), proofHash);
});

test('rejects silly iteration counts from a hostile server', async () => {
  const { envelope, linkKey } = await seal(ENV, 'pw', FAST);
  await assert.rejects(open({ ...envelope, iter: 1 }, linkKey, 'pw'), /unsupported/);
  await assert.rejects(open({ ...envelope, iter: 1e12 }, linkKey, 'pw'), /unsupported/);
});

test('empty note or empty password is refused', async () => {
  await assert.rejects(seal('', 'pw', FAST), /empty/);
  await assert.rejects(seal('x', '', FAST), /password/);
});

test('default uses 600k PBKDF2 iterations and unicode survives', async () => {
  const { envelope, linkKey } = await seal('clé = 🔑', 'pässword');
  assert.equal(envelope.iter, 600_000);
  assert.equal((await open(envelope, linkKey, 'pässword')).plaintext, 'clé = 🔑');
});

test('reseal with the same link key: old link + same password opens the new text', async () => {
  const first = await seal('A=1', 'pw', FAST);
  const second = await seal('A=2', 'pw', { ...FAST, linkKey: first.linkKey });
  assert.equal(second.linkKey, first.linkKey);
  assert.notEqual(second.envelope.salt, first.envelope.salt);
  assert.equal((await open(second.envelope, first.linkKey, 'pw')).plaintext, 'A=2');
});

test('manage keys are random and hash to what the server stores', async () => {
  const a = await newManageKey();
  const b = await newManageKey();
  assert.notEqual(a.manageKey, b.manageKey);
  assert.equal(await sha256B64u(fromB64u(a.manageKey)), a.manageHash);
});

test('open refuses a hostile iteration count before running the key derivation (MBK-008)', async () => {
  const { envelope, linkKey } = await seal('x', 'pw', { iterations: 100_000 });
  const started = Date.now();
  for (const iter of [10_000_000, 1_000_001, 99_999]) {
    await assert.rejects(open({ ...envelope, iter }, linkKey, 'pw'), /unsupported note format/);
  }
  assert.ok(Date.now() - started < 1000, 'refused without deriving');
});

test('a mangled link key is reported as an incomplete link (MBK-018)', async () => {
  const { envelope, linkKey } = await seal('x', 'pw', { iterations: 100_000 });
  for (const bad of [linkKey + '.', linkKey + ')', linkKey.slice(0, -1), 'not a key!', '']) {
    await assert.rejects(open(envelope, bad, 'pw'), /link is incomplete/, JSON.stringify(bad));
    if (bad) await assert.rejects(seal('y', 'pw', { iterations: 100_000, linkKey: bad }), /link is incomplete/);
  }
});
