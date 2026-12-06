// sealnote crypto core. Runs unchanged in the browser and in Node (WebCrypto).
//
// Two secrets are needed to open a note:
//   1. the link key: 32 random bytes in the URL fragment (#...). Browsers never
//      send the fragment to the server, so the server never sees it.
//   2. the password, shared through a different channel.
//
// Someone who has only the page (or the server's database) sees ciphertext and
// cannot even start guessing passwords, because the link key is missing.
//
//   pwKey   = PBKDF2-SHA256(password, salt, 600 000 iterations) -> 32 bytes
//   ikm     = linkKey || pwKey
//   encKey  = HKDF-SHA256(ikm, salt, "sealnote v1 enc")  -> AES-256-GCM key
//   proof   = HKDF-SHA256(ikm, salt, "sealnote v1 proof") -> 32 bytes
//
// The server keeps SHA-256(proof). Only someone who could decrypt can present
// the proof, so only a real reader can burn the note.

export const VERSION = 1;
export const PBKDF2_ITERATIONS = 600_000;
// The band a note's iteration count must fall in. Anyone can store a note, so a
// reader's browser refuses anything outside it before spending time on it.
export const MIN_ITERATIONS = 100_000;
export const MAX_ITERATIONS = 1_000_000;
const AAD = new TextEncoder().encode('sealnote v1');

const subtle = globalThis.crypto.subtle;
const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

export function toB64u(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64u(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) throw new Error('bad base64url');
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// A link key from the URL. A chat app that tacks punctuation onto the link
// breaks it in odd ways, so every failure here means the same thing to the reader.
function parseLinkKey(str) {
  let key;
  try {
    key = fromB64u(str);
  } catch {
    throw new Error('link is incomplete');
  }
  if (key.length !== 32) throw new Error('link is incomplete');
  return key;
}

async function deriveKeys(password, linkKey, salt, iterations) {
  const pwBase = await subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const pwKey = new Uint8Array(
    await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, pwBase, 256),
  );
  const ikm = new Uint8Array(linkKey.length + pwKey.length);
  ikm.set(linkKey, 0);
  ikm.set(pwKey, linkKey.length);
  const hkdfBase = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey', 'deriveBits']);
  const encKey = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('sealnote v1 enc') },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  const proof = new Uint8Array(
    await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('sealnote v1 proof') },
      hkdfBase,
      256,
    ),
  );
  return { encKey, proof };
}

export async function sha256B64u(bytes) {
  return toB64u(new Uint8Array(await subtle.digest('SHA-256', bytes)));
}

/**
 * Seal plaintext with a password.
 * @returns {{ envelope: object, linkKey: string, proofHash: string }}
 *   envelope goes to the server, linkKey goes in the URL fragment only.
 */
export async function seal(plaintext, password, { iterations = PBKDF2_ITERATIONS, linkKey: reuse } = {}) {
  if (typeof plaintext !== 'string' || plaintext.length === 0) throw new Error('note is empty');
  if (typeof password !== 'string' || password.length === 0) throw new Error('password is required');
  // Editing reseals under the same link key so the reader's link keeps working.
  const linkKey = reuse ? parseLinkKey(reuse) : rand(32);
  const salt = rand(16);
  const iv = rand(12);
  const { encKey, proof } = await deriveKeys(password, linkKey, salt, iterations);
  const ct = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: AAD }, encKey, new TextEncoder().encode(plaintext)),
  );
  return {
    envelope: { v: VERSION, kdf: 'pbkdf2-sha256', iter: iterations, salt: toB64u(salt), iv: toB64u(iv), ct: toB64u(ct) },
    linkKey: toB64u(linkKey),
    proofHash: await sha256B64u(proof),
  };
}

/**
 * A manage key lets the sender edit or delete their note. It is random and
 * separate from the note's keys; the server stores only its SHA-256.
 * @returns {{ manageKey: string, manageHash: string }}
 */
export async function newManageKey() {
  const k = rand(32);
  return { manageKey: toB64u(k), manageHash: await sha256B64u(k) };
}

/**
 * Open a sealed envelope. Throws 'wrong password' if the password (or link key) is wrong.
 * @returns {{ plaintext: string, proof: string }}
 */
export async function open(envelope, linkKeyB64u, password) {
  if (!envelope || envelope.v !== VERSION || envelope.kdf !== 'pbkdf2-sha256') throw new Error('unsupported note format');
  const iter = envelope.iter;
  if (!Number.isInteger(iter) || iter < MIN_ITERATIONS || iter > MAX_ITERATIONS) throw new Error('unsupported note format');
  const linkKey = parseLinkKey(linkKeyB64u);
  const salt = fromB64u(envelope.salt);
  const iv = fromB64u(envelope.iv);
  const ct = fromB64u(envelope.ct);
  const { encKey, proof } = await deriveKeys(password, linkKey, salt, iter);
  let pt;
  try {
    pt = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: AAD }, encKey, ct);
  } catch {
    throw new Error('wrong password');
  }
  return { plaintext: new TextDecoder().decode(pt), proof: toB64u(proof) };
}
