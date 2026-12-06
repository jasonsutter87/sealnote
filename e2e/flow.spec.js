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
  return { link, password };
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
