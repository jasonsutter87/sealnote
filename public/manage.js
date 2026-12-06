import { open, seal } from './crypto.js';
import { $, show, setError, when, setGutter, countKeys, plural } from './ui.js';

const id = location.pathname.split('/').pop();
const [linkKey = '', manageKey = ''] = location.hash.slice(1).split('.');
// The keys now live only in this page's memory, not in the address bar, browser
// history or a screenshot of the tab. (The reader page does the same.)
if (location.hash) history.replaceState(null, '', location.pathname);
const api = (action, body) =>
  fetch(`/api/notes/${encodeURIComponent(id)}/${action}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ manageKey, ...body }),
  });

const KEY_43 = /^[A-Za-z0-9_-]{43}$/;
// Same limit as the create page; the server refuses anything bigger.
const MAX_NOTE_BYTES = 64_000;
let note = null;
let password = '';

function solo(section) {
  for (const s of ['loading', 'manage', 'unlock', 'editor', 'window']) show(s, false);
  $('desk').classList.add('solo');
  show(section);
}
const gone = () => solo('gone');

function editorMeta() {
  const keys = countKeys($('note').value);
  $('meta').textContent = `${keys ? plural(keys, 'key') + ' · ' : ''}editing · same link and password after you save`;
  setGutter($('gutter'), $('note').value);
}

async function load() {
  if (!KEY_43.test(linkKey) || !KEY_43.test(manageKey)) {
    return solo('bad-link');
  }
  const res = await fetch(`/api/notes/${encodeURIComponent(id)}`);
  show('loading', false);
  if (res.status === 404) return gone();
  if (!res.ok) return setError('manage-error', `Couldn't load the note: server said ${res.status}`), show('manage');
  note = await res.json();
  $('expires').textContent = when(note.expiresAt);
  $('burn-state').textContent = note.burn ? 'Destroyed the first time' : 'Can be opened again until it expires';
  $('cipher').textContent = note.envelope.ct;
  show('window');
  show('manage');
}

// Delete asks twice instead of using a browser dialog.
let armed = false;
$('delete').addEventListener('click', async () => {
  setError('manage-error');
  if (!armed) {
    armed = true;
    $('delete').textContent = 'Yes, delete it';
    show('confirm-delete');
    return;
  }
  const res = await api('delete');
  if (res.ok || res.status === 404) return gone();
  setError('manage-error', res.status === 403 ? 'This manage link is not valid for this note.' : `Delete failed: ${res.status}`);
});

$('start-edit').addEventListener('click', () => {
  show('unlock');
  $('password').focus();
});

async function unlock() {
  setError('unlock-error');
  const pw = $('password').value;
  if (!pw) return setError('unlock-error', 'Type the password you set for this note.');
  $('open').disabled = true;
  try {
    const { plaintext } = await open(note.envelope, linkKey, pw);
    password = pw;
    $('password').value = '';
    $('note').value = plaintext;
    show('cipher', false);
    show('note');
    $('file').textContent = 'secret';
    editorMeta();
    show('unlock', false);
    show('manage', false);
    show('editor');
    $('note').focus();
  } catch (err) {
    setError('unlock-error', err.message === 'wrong password' ? "That password didn't work." : err.message);
  } finally {
    $('open').disabled = false;
  }
}
$('open').addEventListener('click', unlock);
$('password').addEventListener('keydown', (e) => e.key === 'Enter' && unlock());

$('save').addEventListener('click', async () => {
  setError('save-error');
  show('saved', false);
  if (!$('note').value) return setError('save-error', 'The note is empty. To remove it, use Delete instead.');
  if (new TextEncoder().encode($('note').value).length > MAX_NOTE_BYTES) {
    return setError('save-error', `That's too big. A note can be up to ${MAX_NOTE_BYTES / 1000} KB. Cut some out and save again.`);
  }
  const btn = $('save');
  btn.disabled = true;
  btn.textContent = 'Saving…';
  try {
    const resealed = await seal($('note').value, password, { linkKey });
    const res = await api('edit', { envelope: resealed.envelope, proofHash: resealed.proofHash });
    if (res.status === 404) return gone();
    if (!res.ok) throw new Error(res.status === 403 ? 'this manage link is not valid for this note' : res.status === 429 ? 'too many saves in a row, wait a minute and try again' : `server said ${res.status}`);
    note.envelope = resealed.envelope;
    show('saved');
  } catch (err) {
    setError('save-error', `Couldn't save: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Save changes';
  }
});

$('note').addEventListener('input', editorMeta);
$('note').addEventListener('scroll', () => ($('gutter').scrollTop = $('note').scrollTop));

$('cancel').addEventListener('click', () => {
  $('note').value = '';
  show('note', false);
  show('cipher');
  $('cipher').textContent = note.envelope.ct;
  $('file').textContent = 'sealed note';
  $('meta').textContent = 'This is what the server holds. Unlock it to edit.';
  setGutter($('gutter'), '');
  password = '';
  show('editor', false);
  show('saved', false);
  show('manage');
});

load();
