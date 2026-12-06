import { seal, newManageKey } from './crypto.js';
import { $, show, setError, wireCopyButtons, when } from './ui.js';

// Unambiguous characters only (no 0/O, 1/l/I), grouped so it can be read aloud.
const ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
function makePassword() {
  const pick = new Uint32Array(16);
  crypto.getRandomValues(pick);
  let out = '';
  for (let i = 0; i < pick.length; i++) {
    if (i && i % 4 === 0) out += '-';
    out += ALPHABET[pick[i] % ALPHABET.length]; // 2^32 % 31 bias is negligible
  }
  return out;
}

const note = $('note');
const pw = $('password');

note.addEventListener('input', () => ($('count').textContent = note.value.length.toLocaleString()));

$('toggle-pw').addEventListener('click', (e) => {
  const showing = pw.type === 'text';
  pw.type = showing ? 'password' : 'text';
  e.currentTarget.textContent = showing ? 'Show' : 'Hide';
  e.currentTarget.setAttribute('aria-pressed', String(!showing));
});

$('gen-pw').addEventListener('click', () => {
  pw.value = makePassword();
  pw.type = 'text';
  $('toggle-pw').textContent = 'Hide';
  pw.dispatchEvent(new Event('input'));
});

pw.addEventListener('input', () => {
  const short = pw.value.length > 0 && pw.value.length < 8;
  $('pw-hint').textContent = short
    ? 'Short passwords are easy to guess. 8 or more characters, or press "Make one".'
    : 'Send this password a different way than the link: a text message or a call.';
  $('pw-hint').classList.toggle('warn-text', short);
});

$('seal').addEventListener('click', async () => {
  setError('compose-error');
  if (!note.value) return setError('compose-error', 'Write or paste something to seal first.');
  if (!pw.value) return setError('compose-error', 'Set a password, or press "Make one".');
  const btn = $('seal');
  btn.disabled = true;
  btn.textContent = 'Sealing…';
  try {
    const { envelope, linkKey, proofHash } = await seal(note.value, pw.value);
    const { manageKey, manageHash } = await newManageKey();
    const res = await fetch('/api/notes', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ envelope, proofHash, manageHash, ttl: $('ttl').value, burn: $('burn').checked }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error || `server said ${res.status}`);
    $('link').value = `${location.origin}/n/${body.id}#${linkKey}`;
    $('pw-out').value = pw.value;
    $('manage-link').value = `${location.origin}/m/${body.id}#${linkKey}.${manageKey}`;
    $('done-meta').textContent =
      `Expires ${when(body.expiresAt)}` + ($('burn').checked ? ', or as soon as it is opened.' : '.');
    // Drop the plaintext from the page now that it's sealed.
    note.value = '';
    pw.value = '';
    $('count').textContent = '0';
    show('compose', false);
    show('done');
    $('link').select();
  } catch (err) {
    setError('compose-error', `Couldn't seal it: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Seal it';
  }
});

$('again').addEventListener('click', () => {
  $('link').value = '';
  $('pw-out').value = '';
  $('manage-link').value = '';
  show('done', false);
  show('compose');
  note.focus();
});

wireCopyButtons();
