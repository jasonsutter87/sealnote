import { seal, newManageKey } from './crypto.js';
import { $, show, setError, wireCopyButtons, when, countKeys, setGutter, plural } from './ui.js';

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

function refreshEditor() {
  setGutter($('gutter'), note.value);
  const keys = countKeys(note.value);
  $('meta').textContent = note.value
    ? `${keys ? plural(keys, 'key') + ' · ' : ''}${plural(note.value.length, 'character')} · stays in this tab until you seal it`
    : 'stays in this tab until you seal it';
}
note.addEventListener('input', refreshEditor);
note.addEventListener('scroll', () => ($('gutter').scrollTop = note.scrollTop));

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

// What the server accepts, with room for the encryption overhead.
const MAX_NOTE_BYTES = 150_000;

$('seal').addEventListener('click', async () => {
  setError('compose-error');
  if (!note.value) return setError('compose-error', 'Write or paste something to seal first.');
  if (!pw.value) return setError('compose-error', 'Set a password, or press "Make one".');
  if (new TextEncoder().encode(note.value).length > MAX_NOTE_BYTES) {
    return setError('compose-error', `That's too big. A note can be up to ${MAX_NOTE_BYTES / 1000} KB. Split it into two.`);
  }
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
    // Drop the plaintext from the page now that it's sealed, and show what the server got.
    note.value = '';
    pw.value = '';
    $('sealed-text').textContent = envelope.ct;
    setGutter($('gutter'), '');
    show('note', false);
    show('sealed-text');
    $('file').textContent = 'secret';
    $('meta').textContent = 'sealed · AES-256-GCM · this is all the server has';
    $('window').classList.add('stamped');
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
  $('sealed-text').textContent = '';
  show('sealed-text', false);
  show('note');
  $('window').classList.remove('stamped');
  refreshEditor();
  show('done', false);
  show('compose');
  note.focus();
});

refreshEditor();
wireCopyButtons();
