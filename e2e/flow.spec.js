import { test, expect } from '@playwright/test';

const SECRET = 'DATABASE_URL=postgres://app:hunter2@db/prod\nSTRIPE_KEY=sk_test_123';

async function sealNote(page, { burn = true } = {}) {
  await page.goto('/');
  await page.fill('#note', SECRET);
  await page.click('#gen-pw');
  const password = await page.inputValue('#password');
  if (!burn) await page.uncheck('#burn');
  await page.click('#seal');
  await expect(page.locator('#done')).toBeVisible();
  const link = await page.inputValue('#link');
  expect(link).toMatch(/\/n\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}$/);
  const manage = await page.inputValue('#manage-link');
  expect(manage).toMatch(/\/m\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/);
  return { link, password, manage };
}

test('A seals, C sees only ciphertext, B opens, note burns', async ({ page, browser }) => {
  const { link, password } = await sealNote(page);
  await expect(page.locator('#note')).toHaveValue(''); // plaintext cleared after sealing

  // User C: has the page but not the key. Sees scrambled text, no way to type a password.
  const c = await browser.newPage();
  await c.goto(link.split('#')[0]);
  await expect(c.locator('#cipher')).not.toBeEmpty();
  await expect(c.locator('#cipher')).not.toContainText('hunter2');
  await expect(c.locator('#no-key')).toBeVisible();
  await expect(c.locator('#unlock')).toBeHidden();

  // User B: has link + password. Wrong password first, then right.
  const b = await browser.newPage();
  await b.goto(link);
  await expect(b.locator('#burn-hint')).toBeVisible();
  await b.fill('#password', 'nope');
  await b.click('#open');
  await expect(b.locator('#open-error')).toContainText("didn't work");
  await b.fill('#password', password);
  await b.press('#password', 'Enter');
  await expect(b.locator('#plain')).toHaveText(SECRET);
  await expect(b.locator('#burned')).toBeVisible();
  expect(new URL(b.url()).hash).toBe(''); // key removed from address bar

  // Anyone after that: gone.
  const later = await browser.newPage();
  await later.goto(link);
  await expect(later.locator('#gone')).toBeVisible();
});

test('without burn, the note can be opened twice', async ({ page, browser }) => {
  const { link, password } = await sealNote(page, { burn: false });
  for (let i = 0; i < 2; i++) {
    const b = await browser.newPage();
    await b.goto(link);
    await expect(b.locator('#burn-hint')).toBeHidden();
    await b.fill('#password', password);
    await b.click('#open');
    await expect(b.locator('#plain')).toHaveText(SECRET);
    await expect(b.locator('#burned')).toBeHidden();
  }
});

test('compose validation', async ({ page }) => {
  await page.goto('/');
  await page.click('#seal');
  await expect(page.locator('#compose-error')).toContainText('Write or paste');
  await page.fill('#note', 'x');
  await page.click('#seal');
  await expect(page.locator('#compose-error')).toContainText('password');
  await page.fill('#password', 'abc');
  await expect(page.locator('#pw-hint')).toContainText('easy to guess');
});

test('no CSP violations or console errors', async ({ page }) => {
  const errors = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  page.on('pageerror', (e) => errors.push(e.message));
  await sealNote(page);
  expect(errors).toEqual([]);
});

test('sender edits through the manage link; reader gets the new text with the same link', async ({ page, browser }) => {
  const { link, password, manage } = await sealNote(page);
  const m = await browser.newPage();
  await m.goto(manage);
  await expect(m.locator('#burn-state')).toContainText(/destroyed the first time/i);
  await m.click('#start-edit');
  await m.fill('#password', 'wrong');
  await m.click('#open');
  await expect(m.locator('#unlock-error')).toBeVisible();
  await m.fill('#password', password);
  await m.click('#open');
  await expect(m.locator('#note')).toHaveValue(SECRET);
  await m.fill('#note', 'STRIPE_KEY=sk_test_rotated');
  await m.click('#save');
  await expect(m.locator('#saved')).toBeVisible();

  const b = await browser.newPage();
  await b.goto(link);
  await b.fill('#password', password);
  await b.click('#open');
  await expect(b.locator('#plain')).toHaveText('STRIPE_KEY=sk_test_rotated');

  // It burned, so the manage page now says it's gone.
  const m2 = await browser.newPage();
  await m2.goto(manage);
  await expect(m2.locator('#gone')).toBeVisible();
});

test('sender deletes through the manage link (two presses); reader link dies', async ({ page, browser }) => {
  const { link, manage } = await sealNote(page);
  const m = await browser.newPage();
  await m.goto(manage);
  await m.click('#delete');
  await expect(m.locator('#confirm-delete')).toBeVisible();
  await m.click('#delete');
  await expect(m.locator('#gone')).toBeVisible();
  const b = await browser.newPage();
  await b.goto(link);
  await expect(b.locator('#gone')).toBeVisible();
});

test('a cut-off manage link is refused', async ({ page, browser }) => {
  const { manage } = await sealNote(page);
  const m = await browser.newPage();
  await m.goto(manage.split('.').slice(0, -1).join('.'));
  await expect(m.locator('#bad-link')).toBeVisible();
});

test('reader can delete a reusable note after opening it', async ({ page, browser }) => {
  const { link, password } = await sealNote(page, { burn: false });
  const b = await browser.newPage();
  await b.goto(link);
  await b.fill('#password', password);
  await b.click('#open');
  await b.click('#delete-now');
  await expect(b.locator('#deleted')).toBeVisible();
  const again = await browser.newPage();
  await again.goto(link);
  await expect(again.locator('#gone')).toBeVisible();
});

test('workbench editor: line numbers, key count, stamped ciphertext after sealing', async ({ page }) => {
  await page.goto('/');
  await page.fill('#note', '# prod\nA=1\nB=2');
  await expect(page.locator('#gutter')).toHaveText('1\n2\n3');
  await expect(page.locator('#meta')).toContainText('2 keys');
  await page.fill('#password', 'long-enough-pw');
  await page.click('#seal');
  await expect(page.locator('#window')).toHaveClass(/stamped/);
  await expect(page.locator('#sealed-text')).not.toBeEmpty();
  await expect(page.locator('#note')).toBeHidden();
  await page.click('#again');
  await expect(page.locator('#note')).toBeVisible();
  await expect(page.locator('#window')).not.toHaveClass(/stamped/);
});

test('opened note: keys highlighted, markup in a note is shown as text', async ({ page, browser }) => {
  await page.goto('/');
  await page.fill('#note', 'API_KEY=<img src=x onerror=alert(1)>');
  await page.fill('#password', 'long-enough-pw');
  await page.click('#seal');
  await expect(page.locator('#done')).toBeVisible();
  const link = await page.inputValue('#link');
  const b = await browser.newPage();
  await b.goto(link);
  await b.fill('#password', 'long-enough-pw');
  await b.click('#open');
  await expect(b.locator('#plain .k')).toHaveText('API_KEY');
  await expect(b.locator('#plain img')).toHaveCount(0);
  await expect(b.locator('#plain')).toHaveText('API_KEY=<img src=x onerror=alert(1)>');
  await expect(b.locator('#meta')).toContainText('1 key');
});

test('desktop layout: editor and panel sit side by side at 1280px', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto('/');
  const w = await page.locator('#window').boundingBox();
  const p = await page.locator('.panel').boundingBox();
  expect(p.x).toBeGreaterThan(w.x + w.width - 1);
  expect(w.width).toBeGreaterThan(700);
});

test('mobile layout: one column at 375px, nothing wider than the screen', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto('/');
  const w = await page.locator('#window').boundingBox();
  const p = await page.locator('.panel').boundingBox();
  expect(p.y).toBeGreaterThan(w.y + w.height - 1);
  const scrollW = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(scrollW).toBeLessThanOrEqual(375);
});

async function openWith(browser, link, password) {
  const b = await browser.newPage();
  await b.goto(link);
  await b.fill('#password', password);
  return b;
}

test('a burn that fails once is retried and the reader sees it deleted (MBK-001)', async ({ page, browser }) => {
  const { link, password } = await sealNote(page);
  const b = await openWith(browser, link, password);
  let calls = 0;
  await b.route('**/burn', (route) => (++calls === 1 ? route.fulfill({ status: 500, body: '{}' }) : route.continue()));
  await b.click('#open');
  await expect(b.locator('#plain')).toHaveText(SECRET);
  await expect(b.locator('#burned')).toBeVisible();
  await expect(b.locator('#burn-failed')).toBeHidden();
  expect(calls).toBe(2);
  const later = await browser.newPage();
  await later.goto(link);
  await expect(later.locator('#gone')).toBeVisible();
});

test('a burn that keeps failing is never shown as deleted; the reader is told and can retry (MBK-001)', async ({ page, browser }) => {
  const { link, password } = await sealNote(page);
  const b = await openWith(browser, link, password);
  await b.route('**/burn', (route) => route.fulfill({ status: 429, headers: { 'retry-after': '1' }, body: '{}' }));
  await b.click('#open');
  await expect(b.locator('#plain')).toHaveText(SECRET);
  await expect(b.locator('#burn-failed')).toBeVisible({ timeout: 15_000 });
  await expect(b.locator('#burn-failed')).toContainText('still there');
  await expect(b.locator('#burned')).toBeHidden();
  await expect(b.locator('#delete-now')).toBeVisible();
  // The note really is still on the server.
  expect((await b.request.get(new URL(link).pathname.replace('/n/', '/api/notes/'))).status()).toBe(200);

  await b.unroute('**/burn');
  await b.click('#delete-now');
  await expect(b.locator('#burned')).toBeVisible();
  await expect(b.locator('#burn-failed')).toBeHidden();
  expect((await b.request.get(new URL(link).pathname.replace('/n/', '/api/notes/'))).status()).toBe(404);
});

test('if the sender edits while the reader has the page open, the reader gets the new text and it still burns (MBK-001)', async ({ page, browser }) => {
  const { link, password, manage } = await sealNote(page);
  const b = await openWith(browser, link, password);
  // Pause the reader's burn until the sender has edited.
  const m = await browser.newPage();
  await m.goto(manage);
  await m.click('#start-edit');
  await m.fill('#password', password);
  await m.click('#open');
  await m.fill('#note', 'STRIPE_KEY=sk_test_rotated');
  let release;
  const held = new Promise((r) => (release = r));
  await b.route('**/burn', async (route) => {
    await held;
    await route.continue();
  });
  await b.click('#open');
  await expect(b.locator('#plain')).toHaveText(SECRET);
  await m.click('#save');
  await expect(m.locator('#saved')).toBeVisible();
  release();
  await expect(b.locator('#plain')).toHaveText('STRIPE_KEY=sk_test_rotated', { timeout: 15_000 });
  await expect(b.locator('#burned')).toBeVisible();
  await expect(b.locator('#meta')).toContainText('updated');
});

test('the manage page removes its keys from the address bar but keeps working (MBK-010)', async ({ page, browser }) => {
  const { manage, password } = await sealNote(page);
  const m = await browser.newPage();
  await m.goto(manage);
  await expect(m.locator('#manage')).toBeVisible();
  expect(new URL(m.url()).hash).toBe('');
  expect(await m.evaluate(() => history.length)).toBeGreaterThan(0);
  // Still functional: unlock and edit with the keys held in memory.
  await m.click('#start-edit');
  await m.fill('#password', password);
  await m.click('#open');
  await expect(m.locator('#note')).toHaveValue(SECRET);
  await m.fill('#note', 'A=1');
  await m.click('#save');
  await expect(m.locator('#saved')).toBeVisible();
  // A reload loses the keys and says so, rather than failing oddly.
  await m.reload();
  await expect(m.locator('#bad-link')).toBeVisible();
});

test('a link with stray characters on the end gets a friendly message (MBK-018)', async ({ page, browser }) => {
  const { link, password } = await sealNote(page);
  const b = await browser.newPage();
  await b.goto(link + '.');
  await b.fill('#password', password);
  await b.click('#open');
  await expect(b.locator('#open-error')).toContainText('cut off');
  await expect(b.locator('#open-error')).not.toContainText('base64');
});

test('a note that is too big is refused before sealing, with a clear message (MBK-012)', async ({ page }) => {
  await page.goto('/');
  await page.fill('#note', 'A'.repeat(160_000));
  await page.fill('#password', 'long-enough-pw');
  await page.click('#seal');
  await expect(page.locator('#compose-error')).toContainText('too big');
  await expect(page.locator('#done')).toBeHidden();
});

test('the reader page reminds people the note is written by the sender, before and after opening (MBK-009)', async ({ page, browser }) => {
  const { link, password } = await sealNote(page);
  const b = await browser.newPage();
  await b.goto(link);
  await expect(b.locator('#trust-note')).toBeVisible();
  await expect(b.locator('#trust-note')).toContainText('never asks you to log in, pay');
  await b.fill('#password', password);
  await b.click('#open');
  await expect(b.locator('#plain')).toHaveText(SECRET);
  await expect(b.locator('#trust-note')).toBeVisible();
});

test('an edit that is too big says so in plain words before saving (MBK-032)', async ({ page, browser }) => {
  const { manage, password } = await sealNote(page);
  const m = await browser.newPage();
  await m.goto(manage);
  await m.click('#start-edit');
  await m.fill('#password', password);
  await m.click('#open');
  await m.fill('#note', 'A'.repeat(70_000));
  await m.click('#save');
  await expect(m.locator('#save-error')).toContainText('too big');
  await expect(m.locator('#save-error')).not.toContainText('server said');
});

test('a plain note downloads as .txt; a .env-style note downloads as .env', async ({ page, browser }) => {
  // The .env case: the shared SECRET has KEY=value lines.
  const env = await sealNote(page);
  const b = await browser.newPage();
  await b.goto(env.link);
  await b.fill('#password', env.password);
  await b.click('#open');
  await expect(b.locator('#download')).toHaveText('Download as .env');
  const [envFile] = await Promise.all([b.waitForEvent('download'), b.click('#download')]);
  expect(envFile.suggestedFilename()).toBe('sealnote.env'); // not env.txt: a leading dot gets renamed

  // A plain message: no .env talk anywhere.
  await page.goto('/');
  await page.fill('#note', 'The Wi-Fi password is correct horse battery staple');
  await page.click('#gen-pw');
  const password = await page.inputValue('#password');
  await page.click('#seal');
  await expect(page.locator('#done')).toBeVisible();
  const link = await page.inputValue('#link');
  const r = await browser.newPage();
  await r.goto(link);
  await r.fill('#password', password);
  await r.click('#open');
  await expect(r.locator('#download')).toHaveText('Download as .txt');
  await expect(r.locator('#file')).toHaveText('note');
  const [txt] = await Promise.all([r.waitForEvent('download'), r.click('#download')]);
  expect(txt.suggestedFilename()).toBe('note.txt');
});

test('the terms page loads cleanly and the header links reach it and the source', async ({ page }) => {
  const errors = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto('/');
  await expect(page.locator('.top .links a[href="https://github.com/jasonsutter87/sealnote"]')).toBeVisible();
  await page.click('.top .links a[href="/terms"]');
  await expect(page).toHaveURL(/\/terms$/);
  await expect(page.locator('h1')).toHaveText('Terms and privacy');
  expect(errors).toEqual([]);
});
