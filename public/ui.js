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
