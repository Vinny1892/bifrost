import { test, expect, request as playwrightRequest } from '@playwright/test';
import { readFileSync } from 'fs';
import * as path from 'path';
import { uploadViaApi, waitForWasm } from '../fixtures/helpers';

const FIXTURE_SMALL = path.resolve(__dirname, '../test-fixtures/small.txt');

test.describe('Server upload flow', () => {

  test('home page renders mode selector after WASM hydration', async ({ page }) => {
    await page.goto('/');
    await waitForWasm(page, '.mode-selector');
    await expect(page.locator('.mode-selector')).toBeVisible();
    await expect(page.locator('.mode-btn')).toHaveCount(2);
  });

  test('POST /api/upload returns a valid file_id UUID', async ({ request }) => {
    const content = readFileSync(FIXTURE_SMALL);
    const fileId = await uploadViaApi(request, 'small.txt', content);
    expect(fileId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );
  });

  test('download page shows file card with name and size', async ({ page, request }) => {
    const content = readFileSync(FIXTURE_SMALL);
    const fileId = await uploadViaApi(request, 'small.txt', content);

    await page.goto(`/d/${fileId}`);
    await waitForWasm(page, '.file-card');

    await expect(page.locator('.file-card')).toBeVisible();
    await expect(page.locator('.file-card-name')).toContainText('small.txt');
    await expect(page.locator('.file-meta-value').first()).toBeVisible();
  });

  test('GET /f/:file_id streams correct bytes with Content-Disposition header', async ({
    request,
  }) => {
    const content = readFileSync(FIXTURE_SMALL);
    const originalSize = content.byteLength;
    const fileId = await uploadViaApi(request, 'small.txt', content);

    const response = await request.get(`/f/${fileId}`);
    expect(response.status()).toBe(200);

    const disposition = response.headers()['content-disposition'] ?? '';
    expect(disposition).toMatch(/attachment/i);
    expect(disposition).toMatch(/small\.txt/);

    const body = await response.body();
    expect(body.byteLength).toBe(originalSize);
  });

  test('POST /api/upload without a session is rejected with 401', async ({ baseURL }) => {
    // newContext inherits the project's storageState (the admin cookie): clear it.
    const anon = await playwrightRequest.newContext({ baseURL, storageState: { cookies: [], origins: [] } });
    const response = await anon.post('/api/upload', {
      multipart: { file: { name: 'x.txt', mimeType: 'text/plain', buffer: Buffer.from('x') } },
    });
    expect(response.status()).toBe(401);
    await anon.dispose();
  });

  test('file link requires a session (never works for anyone with the link)', async ({ request, baseURL }) => {
    const fileId = await uploadViaApi(request, 'private.txt', Buffer.from('private bytes'));

    // newContext inherits the project's storageState (the admin cookie): clear it.
    const anon = await playwrightRequest.newContext({ baseURL, storageState: { cookies: [], origins: [] } });
    expect((await anon.get(`/f/${fileId}`)).status()).toBe(401);
    await anon.dispose();

    const authed = await request.get(`/f/${fileId}`);
    expect(authed.status()).toBe(200);
    expect(authed.headers()['x-content-type-options']).toBe('nosniff');
  });

  test('opening a file link logged out goes to login and back', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } }); // no session
    const page = await ctx.newPage();
    await page.goto('/d/00000000-0000-0000-0000-000000000000');
    await page.waitForURL(/\/login\?next=\/d\//, { timeout: 15_000 });
    await ctx.close();
  });

  test('download page for unknown file_id shows error state', async ({ page }) => {
    await page.goto('/d/00000000-0000-0000-0000-000000000000');
    await waitForWasm(page, '.error');
    await expect(page.locator('.error')).toBeVisible();
    await expect(page.locator('.not-found-link')).toBeVisible();
  });
});
