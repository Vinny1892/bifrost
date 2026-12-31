// Run with: node --test tests/js/*.test.mjs
// Checks assets/passkey.js (base64url <-> ArrayBuffer, mediation, abort) with a
// stubbed browser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../../assets/passkey.js', import.meta.url), 'utf8');
const bytes = (...b) => new Uint8Array(b).buffer;

function browser({ credentials = {}, origin = 'http://localhost:8080', base = origin, pkc } = {}) {
  const window = {
    PublicKeyCredential: pkc === undefined ? {} : pkc,
    location: { origin },
    navigator: { credentials },
  };
  const document = { documentElement: { getAttribute: (n) => (n === 'data-base-url' ? base : null) } };
  vm.runInNewContext(source, {
    window, document, location: window.location, navigator: window.navigator,
    atob, btoa, Uint8Array, AbortController, setTimeout, clearTimeout, JSON,
  });
  return window;
}

test('supported only on the configured origin and with PublicKeyCredential', async () => {
  assert.equal(await browser().bifrostPasskeySupported(), true);
  assert.equal(await browser({ base: 'https://other.example' }).bifrostPasskeySupported(), false);
  assert.equal(await browser({ pkc: null }).bifrostPasskeySupported(), false);
  assert.equal(await browser().bifrostConditionalAvailable(), false);
  const w = browser({ pkc: { isConditionalMediationAvailable: async () => true } });
  assert.equal(await w.bifrostConditionalAvailable(), true);
});

test('create decodes the options and encodes the credential', async () => {
  let seen;
  const w = browser({ credentials: { create: async (o) => {
    seen = o;
    return {
      id: '-_8', type: 'public-key', rawId: bytes(251, 255),
      response: { attestationObject: bytes(1), clientDataJSON: bytes(2), getTransports: () => ['internal'] },
    };
  } } });
  const out = JSON.parse(await w.bifrostCreate(JSON.stringify({ publicKey: {
    challenge: '-_8', user: { id: 'AQI', name: 'a' }, excludeCredentials: [{ type: 'public-key', id: 'Aw' }],
  } })));
  assert.deepEqual([...seen.publicKey.challenge], [251, 255]);
  assert.deepEqual([...seen.publicKey.user.id], [1, 2]);
  assert.deepEqual([...seen.publicKey.excludeCredentials[0].id], [3]);
  assert.deepEqual(out, {
    id: '-_8', rawId: '-_8', type: 'public-key', extensions: {},
    response: { attestationObject: 'AQ', clientDataJSON: 'Ag', transports: ['internal'] },
  });
});

const assertion = {
  id: 'AQ', type: 'public-key', rawId: bytes(1),
  response: { authenticatorData: bytes(2), clientDataJSON: bytes(3), signature: bytes(4), userHandle: bytes(5) },
};
const options = JSON.stringify({ mediation: 'conditional', publicKey: { challenge: 'AQ', allowCredentials: [{ type: 'public-key', id: 'Ag' }] } });

test('get from the button strips mediation and encodes the assertion', async () => {
  let seen;
  const w = browser({ credentials: { get: async (o) => { seen = o; return assertion; } } });
  const out = JSON.parse(await w.bifrostGet(options, false));
  assert.equal('mediation' in seen, false);
  assert.deepEqual([...seen.publicKey.allowCredentials[0].id], [2]);
  assert.deepEqual(out, {
    id: 'AQ', rawId: 'AQ', type: 'public-key', extensions: {},
    response: { authenticatorData: 'Ag', clientDataJSON: 'Aw', signature: 'BA', userHandle: 'BQ' },
  });
});

test('a conditional get is aborted by bifrostAbortConditional or a later get', async () => {
  const calls = [];
  const w = browser({ credentials: { get: (o) => new Promise((resolve, reject) => {
    calls.push(o);
    if (!o.signal) return resolve(assertion);
    o.signal.addEventListener('abort', () => reject(o.signal.reason));
  }) } });
  const first = w.bifrostGet(options, true);
  assert.equal(calls[0].mediation, 'conditional');
  w.bifrostAbortConditional();
  await assert.rejects(first, { name: 'AbortError' });
  const second = w.bifrostGet(options, true);
  const gone = assert.rejects(second, { name: 'AbortError' });
  await w.bifrostGet(options, false);
  await gone;
});

test('a conditional get gives up for re-arming after 4 minutes', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const w = browser({ credentials: { get: (o) => new Promise((_, reject) => {
    o.signal.addEventListener('abort', () => reject(o.signal.reason));
  }) } });
  const pending = assert.rejects(w.bifrostGet(options, true), { name: 'RearmError' });
  t.mock.timers.tick(4 * 60 * 1000);
  await pending;
});
