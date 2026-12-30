/**
 * Per-IP login rate limit: at most 5 attempts per minute per client IP, taken
 * from `CF-Connecting-IP` (set by Cloudflare in production). The 6th attempt
 * is answered with HTTP 429 and the form says so.
 *
 * Each run uses a fresh documentation-range IP so a retry starts clean.
 */
import { test, expect } from '@playwright/test';
import { waitForWasm } from '../fixtures/helpers';

test('6th login attempt from the same IP within a minute gets 429', async ({ browser }) => {
  // Both groups hex (max 4 digits each), or the server rejects the address.
  const hex = (n: number) => (Math.floor(n) % 0x10000).toString(16);
  const ip = `2001:db8::${hex(Math.random() * 0x10000)}:${hex(Date.now())}`;
  // Anonymous context: drop the inherited admin session.
  const ctx = await browser.newContext({
    storageState: { cookies: [], origins: [] },
    extraHTTPHeaders: { 'CF-Connecting-IP': ip },
  });
  const page = await ctx.newPage();
  await page.goto('/login');
  await waitForWasm(page, '.login-card');

  const statuses: number[] = [];
  page.on('response', (r) => {
    if (r.request().method() === 'POST' && r.url().includes('/api/login_user')) statuses.push(r.status());
  });

  for (let attempt = 1; attempt <= 6; attempt++) {
    await page.locator('#l-email').fill(`ratelimit${attempt}@example.com`);
    await page.locator('#l-pass').fill('wrongpassword');
    await page.locator('.login-btn').click();
    await expect.poll(() => statuses.length, { timeout: 10_000 }).toBe(attempt);
    await expect(page.locator('.login-btn--busy')).toHaveCount(0);
  }

  expect(statuses.slice(0, 5).every((s) => s !== 429)).toBe(true);
  expect(statuses[5]).toBe(429);
  await expect(page.locator('.login-error')).toContainText('too many login attempts');

  await ctx.close();
});
