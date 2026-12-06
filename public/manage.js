import { open, seal } from './crypto.js';
import { $, show, setError, when } from './ui.js';

const id = location.pathname.split('/').pop();
const [linkKey = '', manageKey = ''] = location.hash.slice(1).split('.');
const api = (action, body) =>
  fetch(`/api/notes/${encodeURIComponent(id)}/${action}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ manageKey, ...body }),
  });

let note = null;
let password = '';

function gone() {
  for (const s of ['loading', 'manage', 'unlock', 'editor']) show(s, false);
  show('gone');
}

async function load() {
  if (linkKey.length !== 43 || manageKey.length !== 43) {
    show('loading', false);
    return show('bad-link');
  }
  const res = await fetch(`/api/notes/${encodeURIComponent(id)}`);
  show('loading', false);
  if (res.status === 404) return gone();
  if (!res.ok) return setError('manage-error', `Couldn't load the note: server said ${res.status}`), show('manage');
  note = await res.json();
  $('expires').textContent = `Expires ${when(note.expiresAt)}.`;
  $('burn-state').textContent = note.burn
    ? 'It will be destroyed the first time someone opens it.'
    : 'It can be opened more than once until it expires.';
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
  const btn = $('save');
  btn.disabled = true;
  btn.textContent = 'Saving…';
  try {
    const resealed = await seal($('note').value, password, { linkKey });
    const res = await api('edit', { envelope: resealed.envelope, proofHash: resealed.proofHash });
    if (res.status === 404) return gone();
    if (!res.ok) throw new Error(res.status === 403 ? 'this manage link is not valid for this note' : `server said ${res.status}`);
    note.envelope = resealed.envelope;
    show('saved');
  } catch (err) {
    setError('save-error', `Couldn't save: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Save changes';
  }
});

$('cancel').addEventListener('click', () => {
  $('note').value = '';
  password = '';
  show('editor', false);
  show('saved', false);
  show('manage');
});

load();
