// Run with: node --test tests/js/*.test.mjs
// Checks src/components/upload.js (slow-upload warning and cancel) with a
// stubbed XHR and clock.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../../src/components/upload.js', import.meta.url), 'utf8');
const MiB = 1024 * 1024;
const CHUNK = 32 * MiB;
const tick = () => new Promise((r) => setImmediate(r));

function browser() {
  const clock = { now: 0, timers: new Set() };
  const xhrs = [];
  const env = {};
  class XHR {
    upload = {};
    open(method, url) { Object.assign(this, { method, url }); }
    setRequestHeader() {}
    send() {
      xhrs.push(this);
      if (this.method === 'POST') {
        const body = this.url.endsWith('/complete') ? { file_id: 'f' } : { upload_id: 'u', chunk_size: CHUNK };
        setImmediate(() => this.answer(200, body));
      }
      if (this.method === 'DELETE' && !env.hangDelete) setImmediate(() => this.answer(204, {}));
    }
    answer(status, body = {}) { this.status = status; this.responseText = JSON.stringify(body); this.onload(); }
    abort() { this.aborted = true; this.onabort(); }
    progress(loaded) { this.upload.onprogress({ lengthComputable: true, loaded }); }
  }
  const window = {};
  vm.runInNewContext(source, {
    window, XMLHttpRequest: XHR, Date: { now: () => clock.now }, setTimeout,
    setInterval: (fn) => { clock.timers.add(fn); return fn; },
    clearInterval: (fn) => clock.timers.delete(fn),
  });
  const advance = (ms) => { clock.now += ms; for (const fn of clock.timers) fn(); };
  return Object.assign(env, { window, xhrs, clock, advance });
}

const file = (size) => ({ name: 'v.mp4', size, type: 'video/mp4', slice: (a, b) => ({ size: b - a }) });

test('slow means a full chunk would take over 8 minutes', () => {
  const { bifrostUploadSpeed: s } = browser().window;
  assert.equal(s.isSlow(CHUNK / 481, CHUNK), true);
  assert.equal(s.isSlow(CHUNK / 479, CHUNK), false);
});

test('time and speed formats', () => {
  const { bifrostUploadSpeed: s } = browser().window;
  assert.equal(s.duration(25 * 60), '25 min');
  assert.equal(s.duration(70 * 60), '1 h 10 min');
  assert.equal(s.duration(120 * 60), '2 h');
  assert.equal(
    s.warning('v.mp4', 40_000, 40 * MiB),
    'v.mp4: Sua internet está enviando a 0,32 Mbit/s. Este arquivo deve levar cerca de 17 min e tem grande chance de falhar.',
  );
});

test('warns after 5 s of a slow upload, and Cancelar aborts and deletes', async () => {
  const b = browser();
  const sent = [];
  const done = b.window.bifrostUpload([file(40 * MiB)], (m) => sent.push(m));
  await tick();
  const put = b.xhrs.at(-1);
  assert.equal(put.method, 'PUT');
  put.progress(160_000);
  b.advance(4000);
  assert.equal(sent.some((m) => m.slow), false);
  put.progress(200_000);
  b.advance(1000);
  const { slow } = sent.find((m) => m.slow);
  assert.match(slow.text, /0,32 Mbit\/s/);

  b.window.bifrostCancelUpload(slow.id);
  await done;
  assert.equal(put.aborted, true);
  assert.deepEqual(b.xhrs.map((x) => x.method), ['POST', 'PUT', 'DELETE']);
  assert.equal(b.xhrs.at(-1).url, '/api/upload/chunked/u');
  assert.equal(sent.some((m) => m.error), false);
  assert.deepEqual(sent.filter((m) => m.slow_end || m.cancelled).map((m) => ({ ...m })), [{ slow_end: slow.id }, { cancelled: 'v.mp4' }]);
  assert.equal(sent.at(-1), 'done');
  assert.equal(b.clock.timers.size, 0);
});

// One progress event and timer tick per second, at `rate` bytes/s.
function sendFor(b, seconds, rate, loaded = 0) {
  for (let i = 0; i < seconds; i++) {
    loaded += rate;
    b.xhrs.at(-1).progress(loaded);
    b.advance(1000);
  }
  return loaded;
}

test('a drop mid-upload warns within the window, with the time left', async () => {
  const b = browser();
  const sent = [];
  b.window.bifrostUpload([file(1024 * MiB)], (m) => sent.push(m));
  await tick();
  // 10 full chunks' worth of fast sending, then 30 KB/s.
  for (let i = 0; i < 10; i++) {
    sendFor(b, 4, 8 * MiB);
    b.xhrs.at(-1).answer(200);
    await tick();
  }
  assert.equal(sent.some((m) => m.slow), false);
  sendFor(b, 31, 30_000);
  // 704 MiB minus what went out of this chunk, at 30 KB/s: about 6 h 50 min.
  assert.match(sent.findLast((m) => m.slow).slow.text, /0,24 Mbit\/s.*6 h \d+ min/);
  sendFor(b, 31, MiB, 31 * 30_000);
  assert.ok(sent.some((m) => m.slow_end));
});

test('a stall says so after 30 s, without a time estimate', async () => {
  const b = browser();
  const sent = [];
  b.window.bifrostUpload([file(40 * MiB)], (m) => sent.push(m));
  await tick();
  for (let i = 0; i < 29; i++) b.advance(1000);
  assert.equal(sent.some((m) => m.slow), false);
  b.advance(1000);
  assert.equal(sent.at(-1).slow.text, 'v.mp4: O envio parou: sua conexão não está mandando dados.');
  b.xhrs.at(-1).progress(10 * MiB);
  b.advance(1000);
  assert.ok(sent.at(-1).slow_end);
});

test('each batch is cancelled by its own id, without waiting for the DELETE', async () => {
  const b = browser();
  const sent = [];
  b.window.bifrostUpload([{ ...file(40 * MiB), name: 'a' }], (m) => sent.push(m));
  const second = b.window.bifrostUpload([{ ...file(40 * MiB), name: 'b' }], (m) => sent.push(m));
  await tick();
  const [putA, putB] = b.xhrs.filter((x) => x.method === 'PUT');
  putA.progress(1000);
  putB.progress(1000);
  b.advance(6000);
  const warnings = sent.filter((m) => m.slow).map((m) => m.slow);
  assert.match(warnings[1].text, /^b: /);
  b.hangDelete = true;
  b.window.bifrostCancelUpload(warnings[1].id);
  await second;
  assert.equal(putB.aborted, true);
  assert.equal(putA.aborted, undefined);
});

test('no warning at a normal speed', async () => {
  const b = browser();
  const sent = [];
  const done = b.window.bifrostUpload([file(40 * MiB)], (m) => sent.push(m));
  await tick();
  b.xhrs.at(-1).progress(10 * MiB);
  b.advance(6000);
  b.xhrs.at(-1).progress(CHUNK);
  // Waiting for the server's answer is not sending time.
  b.advance(600_000);
  b.xhrs.at(-1).answer(200);
  await tick();
  b.advance(1000);
  b.xhrs.at(-1).answer(200);
  await done;
  assert.equal(sent.some((m) => m.slow), false);
  assert.ok(sent.some((m) => m.ok));
});
