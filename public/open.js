import { open } from './crypto.js';
import { $, show, setError, wireCopyButtons, when, countKeys, renderEnv, setGutter, plural } from './ui.js';

const id = location.pathname.split('/').pop();
const linkKey = location.hash.slice(1);
let note = null;
let proof = null;

function goneView() {
  show('window', false);
  $('desk').classList.add('solo');
  show('gone');
}

async function load() {
  try {
    const res = await fetch(`/api/notes/${encodeURIComponent(id)}`);
    show('loading', false);
    if (res.status === 404) return goneView();
    if (!res.ok) throw new Error(`server said ${res.status}`);
    note = await res.json();
  } catch (err) {
    show('loading', false);
    show('sealed');
    show('unlock', false);
    $('expires').textContent = `Couldn't load the note: ${err.message}`;
    return;
  }
  $('cipher').textContent = note.envelope.ct;
  show('window');
  $('expires').textContent = `Expires ${when(note.expiresAt)}.`;
  show('burn-hint', note.burn);
  if (!linkKey) {
    show('no-key');
    show('unlock', false);
  }
  show('sealed');
  if (linkKey) $('password').focus();
}

async function unlock() {
  setError('open-error');
  const pw = $('password').value;
  if (!pw) return setError('open-error', 'Type the password the sender gave you.');
  const btn = $('open');
  btn.disabled = true;
  btn.textContent = 'Opening…';
  try {
    const opened = await open(note.envelope, linkKey, pw);
    const plaintext = opened.plaintext;
    proof = opened.proof;
    renderEnv($('plain'), plaintext);
    setGutter($('gutter'), plaintext);
    show('cipher', false);
    show('plain');
    $('window').classList.add('opened');
    $('file').textContent = countKeys(plaintext) ? '.env' : 'note';
    const keys = countKeys(plaintext);
    $('meta').textContent = `${keys ? plural(keys, 'key') + ' · ' : ''}decrypted in this browser`;
    $('password').value = '';
    // Take the key out of the address bar and history.
    history.replaceState(null, '', location.pathname);
    show('sealed', false);
    show('opened');
    if (note.burn) show('burned', await burn());
    else show('delete-now');
  } catch (err) {
    setError('open-error', err.message === 'wrong password' ? "That password didn't work. Check it and try again." : err.message);
    $('password').select();
  } finally {
    btn.disabled = false;
    btn.textContent = 'Open';
  }
}

// Burning needs the proof that only a successful decrypt produces.
async function burn() {
  const res = await fetch(`/api/notes/${encodeURIComponent(id)}/burn`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ proof }),
  });
  return res.ok || res.status === 404;
}

$('delete-now').addEventListener('click', async () => {
  if (await burn()) {
    show('delete-now', false);
    show('deleted');
  }
});

$('open').addEventListener('click', unlock);
$('password').addEventListener('keydown', (e) => e.key === 'Enter' && unlock());

$('download').addEventListener('click', () => {
  const blob = new Blob([$('plain').textContent], { type: 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = '.env';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

$('plain').addEventListener('scroll', () => ($('gutter').scrollTop = $('plain').scrollTop));
wireCopyButtons();
load();
