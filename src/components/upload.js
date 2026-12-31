// A chunk has 10 min to arrive (server::chunked::CHUNK_TOTAL_TIMEOUT); one
// projected to need more than 8 min is too slow to finish comfortably.
window.bifrostUploadSpeed = {
  MEASURE_AFTER_MS: 5000,
  SLOW_CHUNK_SECONDS: 8 * 60,
  WINDOW_MS: 30000, // send time the speed is averaged over
  STALL_MS: 30000, // without a byte going out: stalled
  isSlow(bytesPerSecond, chunkSize) {
    return chunkSize / bytesPerSecond > this.SLOW_CHUNK_SECONDS;
  },
  duration(seconds) {
    const min = Math.max(1, Math.round(seconds / 60));
    if (min < 60) return `${min} min`;
    return min % 60 ? `${Math.floor(min / 60)} h ${min % 60} min` : `${min / 60} h`;
  },
  warning(name, bytesPerSecond, remainingBytes) {
    const mbit = ((bytesPerSecond * 8) / 1e6).toLocaleString("pt-BR", { minimumFractionDigits: 1, maximumFractionDigits: 2 });
    return `${name}: Sua internet está enviando a ${mbit} Mbit/s. Este arquivo deve levar cerca de ${this.duration(remainingBytes / bytesPerSecond)} e tem grande chance de falhar.`;
  },
  stalled(name) {
    return `${name}: O envio parou: sua conexão não está mandando dados.`;
  },
};

window.bifrostUpload = window.bifrostUpload || function (files, send) {
  const speed = window.bifrostUploadSpeed;
  // Cancel functions of the chunked uploads in flight, by id.
  const cancels = (window.bifrostUploadCancels = window.bifrostUploadCancels || { next: 1, byId: new Map() });
  window.bifrostCancelUpload = (id) => { const c = cancels.byId.get(id); if (c) c(); };
  const SINGLE_MAX = 32 * 1024 * 1024;
  const RETRIES = 3;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  // One XHR; resolves {status, text} (status 0 = network error or abort).
  const request = (method, url, body, type, onprogress, onxhr) => new Promise((resolve) => {
    const xhr = new XMLHttpRequest();
    xhr.open(method, url);
    if (type) xhr.setRequestHeader("Content-Type", type);
    if (onprogress) xhr.upload.onprogress = (e) => { if (e.lengthComputable) onprogress(e.loaded); };
    xhr.onload = () => resolve({ status: xhr.status, text: xhr.responseText });
    xhr.onerror = xhr.onabort = () => resolve({ status: 0, text: "" });
    xhr.send(body);
    if (onxhr) onxhr(xhr);
  });
  const fail = (file, r) => {
    if (r.status === 401) send({ auth: true });
    else send({ error: `${file.name}: ${r.status === 0 ? "network error" : (r.text || ("upload failed (" + r.status + ")"))}` });
  };
  const finish = (file, r) => {
    if (r.status !== 200) return fail(file, r);
    try { send({ ok: JSON.parse(r.text) }); } catch { send({ error: "Invalid server response" }); }
  };
  const percent = (done, total) => send({ progress: total ? Math.round((done / total) * 100) : 100 });

  const single = async (file) => {
    const fd = new FormData();
    fd.append("file", file);
    finish(file, await request("POST", "/api/upload", fd, null, (n) => percent(n, file.size)));
  };

  const chunked = async (file) => {
    const start = await request("POST", "/api/upload/chunked",
      JSON.stringify({ filename: file.name, size: file.size, content_type: file.type || null }),
      "application/json");
    if (start.status !== 200) return fail(file, start);
    let init;
    try { init = JSON.parse(start.text); } catch { return send({ error: "Invalid server response" }); }
    const base = `/api/upload/chunked/${init.upload_id}`;
    const count = Math.ceil(file.size / init.chunk_size);

    const id = cancels.next++;
    let cancelled = false;
    let xhr = null; // the chunk PUT in flight
    let wake = null; // ends a retry wait early
    cancels.byId.set(id, () => {
      cancelled = true;
      if (xhr) xhr.abort();
      if (wake) wake();
    });

    // Speed = bytes sent / time spent sending: retry waits and the wait for
    // the server's answer after a body is out do not count.
    let sentBytes = 0, sentMs = 0; // finished attempts
    let attempt = null; // { since, loaded, size, ms (set once the body is out) }
    // [send ms, bytes sent], oldest first; the first is where the window starts.
    const samples = [[0, 0]];
    let position = 0; // file offset reached, for the time left
    let progressAt = Date.now(); // last time a byte went out
    let warned = false;
    const unwarn = () => { if (warned) { warned = false; send({ slow_end: id }); } };
    const warn = (text) => { warned = true; send({ slow: { id, text } }); };
    const measure = () => {
      if (cancelled) return;
      const ms = sentMs + (attempt ? attempt.ms ?? Date.now() - attempt.since : 0);
      const bytes = sentBytes + (attempt ? attempt.loaded : 0);
      samples.push([ms, bytes]);
      while (samples.length > 1 && samples[1][0] <= ms - speed.WINDOW_MS) samples.shift();
      // Waiting for the answer to a body already out is not a stall.
      if (attempt && attempt.ms !== null) progressAt = Date.now();
      if (Date.now() - progressAt >= speed.STALL_MS) return warn(speed.stalled(file.name));
      const [fromMs, fromBytes] = samples[0];
      if (ms < speed.MEASURE_AFTER_MS || bytes === fromBytes) return;
      const rate = (bytes - fromBytes) / ((ms - fromMs) / 1000);
      if (!speed.isSlow(rate, init.chunk_size)) return unwarn();
      warn(speed.warning(file.name, rate, file.size - position));
    };
    // A timer, not the progress events: a stalled connection fires none.
    const timer = setInterval(measure, 1000);

    const sendChunk = async (i) => {
      const offset = i * init.chunk_size;
      const blob = file.slice(offset, Math.min(offset + init.chunk_size, file.size));
      position = offset;
      progressAt = Date.now();
      let r;
      const started = Date.now();
      for (let tries = 1; !cancelled; tries++) {
        const a = (attempt = { since: Date.now(), loaded: 0, size: blob.size, ms: null });
        r = await request("PUT", `${base}/${i}`, blob, "application/octet-stream",
          (n) => {
            if (n > a.loaded) progressAt = Date.now();
            a.loaded = n;
            position = offset + n;
            if (n >= a.size && a.ms === null) a.ms = Date.now() - a.since;
            percent(offset + n, file.size);
          },
          (x) => { xhr = x; });
        xhr = null;
        sentBytes += a.loaded;
        sentMs += a.ms ?? Date.now() - a.since;
        attempt = null;
        // Only a broken connection, a stalled chunk (408), a rate limit or
        // "previous chunk still in flight" (429) or a proxy/gateway hiccup is
        // retried. Other answers (400/413/500…) are final: on a 500 Bifrost
        // has already dropped the upload.
        if (![0, 408, 429, 502, 503, 504].includes(r.status)) break;
        // 408/429 can last until an old request times out on the server
        // (up to 30 s): keep trying for a minute, waits capped at 5 s.
        // Other errors get RETRIES more tries.
        const patient = r.status === 408 || r.status === 429;
        if (patient ? Date.now() - started >= 60000 : tries > RETRIES) break;
        if (cancelled) break;
        await new Promise((resume) => {
          wake = resume;
          sleep(Math.min(1000 * 2 ** (tries - 1), 5000)).then(resume);
        });
        wake = null;
      }
      return r;
    };

    let failed = null;
    try {
      for (let i = 0; i < count && !cancelled; i++) {
        const r = await sendChunk(i);
        if (!cancelled && r.status !== 200) { failed = r; break; }
      }
    } finally {
      clearInterval(timer);
      cancels.byId.delete(id);
      unwarn();
    }
    if (cancelled) {
      send({ cancelled: file.name });
      request("DELETE", base); // not awaited: a dead connection must not hold the next file
      return;
    }
    if (failed) {
      request("DELETE", base);
      return fail(file, failed);
    }
    const done = await request("POST", `${base}/complete`);
    if (done.status !== 200) request("DELETE", base);
    finish(file, done);
  };

  const one = (file) => (file.size > SINGLE_MAX ? chunked(file) : single(file));
  return (async () => { for (const f of files) await one(f); send("done"); })();
};
