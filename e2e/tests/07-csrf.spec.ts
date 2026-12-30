/**
 * CSRF guard on the real Dioxus server-function routes (pentest finding M1).
 *
 * The UI's own call to `get_session_user` must keep working, while replaying it
 * with a foreign Origin, a sibling-subdomain Sec-Fetch-Site or a `text/plain`
 * body (a CORS "simple request", no preflight) must be refused with 403.
 */
import { test, expect } from '@playwright/test';

test('server functions refuse cross-origin and text/plain calls', async ({ page }) => {
  // Learn the hashed endpoint from the UI's own call (AuthGuard on /).
  const call = page.waitForRequest((r) => r.method() === 'POST' && r.url().includes('/api/get_session_user'));
  await page.goto('/');
  const req = await call;
  const resp = await req.response();
  expect(resp?.status(), 'the normal UI call still works').toBe(200);

  const url = req.url();
  const origin = new URL(url).origin;
  const api = page.request; // carries the signed-in admin cookie

  const sameOrigin = await api.post(url, { headers: { Origin: origin, 'Sec-Fetch-Site': 'same-origin' } });
  expect(sameOrigin.status()).toBe(200);

  const evil = await api.post(url, {
    headers: { Origin: 'https://evil.example', 'Content-Type': 'text/plain' },
    data: '{}',
  });
  expect(evil.status()).toBe(403);

  const sibling = await api.post(url, {
    headers: { Origin: 'https://grafana.example', 'Content-Type': 'application/json' },
    data: '{}',
  });
  expect(sibling.status()).toBe(403);

  const sameSite = await api.post(url, { headers: { 'Sec-Fetch-Site': 'same-site' } });
  expect(sameSite.status()).toBe(403);

  const textPlain = await api.post(url, { headers: { 'Content-Type': 'text/plain' }, data: '{}' });
  expect(textPlain.status()).toBe(403);

  const nullOrigin = await api.post(url, { headers: { Origin: 'null' } });
  expect(nullOrigin.status()).toBe(403);
});
