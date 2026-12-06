export const $ = (id) => document.getElementById(id);

export function show(el, on = true) {
  (typeof el === 'string' ? $(el) : el).hidden = !on;
}

export function setError(id, msg) {
  const el = $(id);
  el.textContent = msg || '';
  el.hidden = !msg;
}

// Buttons with data-copy="<element id>" copy that element's value or text.
export function wireCopyButtons() {
  for (const btn of document.querySelectorAll('[data-copy]')) {
    btn.addEventListener('click', async () => {
      const el = $(btn.dataset.copy);
      const text = 'value' in el ? el.value : el.textContent;
      const label = btn.textContent;
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = 'Copied';
      } catch {
        btn.textContent = 'Copy failed: select it by hand';
      }
      setTimeout(() => (btn.textContent = label), 1500);
    });
  }
}

export function when(ms) {
  return new Date(ms).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

const ENV_LINE = /^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.-]*)(\s*=)(.*)$/;

// Lines that look like KEY=value.
export function countKeys(text) {
  return text.split('\n').filter((l) => ENV_LINE.test(l)).length;
}

// Fill a <pre> with the text, keys and comments tinted. Built with
// textContent only, so a note can never inject markup.
export function renderEnv(pre, text) {
  pre.replaceChildren();
  const lines = text.split('\n');
  lines.forEach((line, i) => {
    const m = line.match(ENV_LINE);
    const span = (cls, t) => {
      const s = document.createElement('span');
      s.className = cls;
      s.textContent = t;
      return s;
    };
    if (/^\s*#/.test(line)) pre.append(span('c', line));
    else if (m) pre.append(m[1], span('k', m[2]), span('eq', m[3]), m[4]);
    else pre.append(line);
    if (i < lines.length - 1) pre.append('\n');
  });
}

// Line numbers for an editor gutter.
export function setGutter(gutter, text) {
  const n = Math.max(1, text.split('\n').length);
  gutter.textContent = Array.from({ length: n }, (_, i) => i + 1).join('\n');
}

export function plural(n, one, many = one + 's') {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}
