import { open } from './crypto.js';
import { $, show, setError, wireCopyButtons, when, countKeys, renderEnv, setGutter, plural } from './ui.js';

const id = location.pathname.split('/').pop();
const linkKey = location.hash.slice(1);
let note = null;
let proof = null;
let password = '';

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
    password = pw;
    renderEnv($('plain'), plaintext);
    setGutter($('gutter'), plaintext);
    show('cipher', false);
    show('plain');
    $('window').classList.add('opened');
    $('file').textContent = countKeys(plaintext) ? '.env' : 'note';
    const keys = countKeys(plaintext);
    $('download').textContent = keys ? 'Download as .env' : 'Download as .txt';
    $('meta').textContent = `${keys ? plural(keys, 'key') + ' · ' : ''}decrypted in this browser`;
    $('password').value = '';
    // Take the key out of the address bar and history.
    history.replaceState(null, '', location.pathname);
    show('sealed', false);
    show('opened');
    if (note.burn) await removeFromServer();
    else show('delete-now');
  } catch (err) {
    setError(
      'open-error',
      err.message === 'wrong password'
        ? "That password didn't work. Check it and try again."
        : err.message === 'link is incomplete'
          ? "This link looks cut off or has extra characters on the end. Ask the sender to send the full link again."
          : err.message,
    );
    $('password').select();
  } finally {
    btn.disabled = false;
    btn.textContent = 'Open';
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The sender may have edited the note after this page fetched it, which changes
// the proof. Fetch the new version, open it again with the same password, and
// show it. Returns 'gone' (already deleted), 'ok' or 'failed'.
async function refreshAfterEdit() {
  try {
    const res = await fetch(`/api/notes/${encodeURIComponent(id)}`);
    if (res.status === 404) return 'gone';
    if (!res.ok) return 'failed';
    note = await res.json();
    const opened = await open(note.envelope, linkKey, password);
    proof = opened.proof;
    renderEnv($('plain'), opened.plaintext);
    setGutter($('gutter'), opened.plaintext);
    $('meta').textContent = 'the sender updated this note while you were reading · showing the new version';
    return 'ok';
  } catch {
    return 'failed';
  }
}

// Tell the server to delete the note. Needs the proof that only a successful
// decrypt produces. Tries a few times, because a busy or flaky connection
// shouldn't leave a note behind. Returns true once the note is gone.
async function burn() {
  for (let attempt = 0; attempt < 4; attempt++) {
    let wait = 400 * (attempt + 1);
    try {
      const res = await fetch(`/api/notes/${encodeURIComponent(id)}/burn`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ proof }),
      });
      if (res.ok || res.status === 404) return true;
      if (res.status === 403) {
        const fresh = await refreshAfterEdit();
        if (fresh === 'gone') return true;
        if (fresh === 'ok') wait = 0;
      } else if (res.status === 429) {
        wait = Math.min(Number(res.headers.get('retry-after')) || 1, 5) * 1000;
      }
    } catch {
      // offline or the connection dropped: wait and try again
    }
    if (attempt < 3) await sleep(wait);
  }
  return false;
}

// Burn, then say plainly what happened. If the note could not be deleted, say
// so and keep the delete button in reach: never show "deleted" on a guess.
async function removeFromServer() {
  show('burn-failed', false);
  const gone = await burn();
  show('burned', gone && note.burn);
  show('deleted', gone && !note.burn);
  show('delete-now', !gone);
  show('burn-failed', !gone);
  return gone;
}

$('delete-now').addEventListener('click', async () => {
  $('delete-now').disabled = true;
  await removeFromServer();
  $('delete-now').disabled = false;
});

$('open').addEventListener('click', unlock);
$('password').addEventListener('keydown', (e) => e.key === 'Enter' && unlock());

$('download').addEventListener('click', () => {
  const text = $('plain').textContent;
  const env = countKeys(text) > 0;
  // Browsers won't save a file whose name starts with a dot (".env" arrives as "env.txt"), so name it sealnote.env.
  // octet-stream keeps them from adding .txt to it.
  const blob = new Blob([text], { type: env ? 'application/octet-stream' : 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = env ? 'sealnote.env' : 'note.txt';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

$('plain').addEventListener('scroll', () => ($('gutter').scrollTop = $('plain').scrollTop));
wireCopyButtons();
load();
