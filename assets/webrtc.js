/**
 * WebRTC P2P file transfer — client-side logic.
 *
 * Exported functions (called from Rust via `eval()`):
 *   startP2pSender(sessionId)      — Peer A. Resolves once the signaling WebSocket is
 *                                    open; rejects (throws) if it fails or closes first.
 *   startP2pTransfer()             — send the file selected in #p2p-file-input.
 *   startP2pTransferWithFile(file) — send a dropped File.
 *   startP2pReceiver(sessionId)    — Peer B. Reports everything through #p2p-status.
 *
 * ICE servers come from `GET /api/ice-config?session=<id>` → `{ iceServers: [...] }`
 * (the server owns the TURN credentials). If that request fails we fall back to public
 * STUN, which cannot traverse symmetric NATs / strict firewalls.
 *
 * Signaling (WebSocket `/ws/signal/<id>?role=sender|receiver`, small JSON text only —
 * file data never goes through the server):
 *   offer {sdp} · answer {sdp} · ice-candidate {candidate}
 *   server → peer: peer-joined (receiver arrived) · bye (the other peer left)
 *
 * DataChannel "bifrost-file" (ordered, reliable, binaryType = "arraybuffer"):
 *   S→R text    { type: "file-start", name, size, mime }
 *   R→S text    { type: "ready" }  |  { type: "reject", reason }
 *   S→R binary  ArrayBuffer chunks of ≤ 64 KB, paced by bufferedAmount
 *   S→R text    { type: "file-end" }
 *   R→S text    { type: "file-received", size }   → sender shows "Transfer complete."
 *   either way  { type: "error", message }        → aborts the current transfer
 *
 * Receiver storage: files ≥ 50 MB are streamed to disk with the File System Access API
 * (`showSaveFilePicker`, needs a click on "Save file"); smaller files — and every file on
 * browsers without that API — are kept in memory and offered as a Blob link, with a
 * 1 GB cap on the in-memory path.
 */

const CHUNK_SIZE = 64 * 1024;              // DataChannel message size
const READ_BLOCK = 1024 * 1024;            // read the File 1 MB at a time
const BUFFER_HIGH = 4 * 1024 * 1024;       // pause sending above this bufferedAmount
const BUFFER_LOW = 1024 * 1024;            // resume at bufferedamountlow
const CONNECT_TIMEOUT_MS = 30_000;         // peer-joined/offer → DataChannel open
const DISCONNECT_GRACE_MS = 10_000;        // "disconnected" may recover on its own
const WS_OPEN_TIMEOUT_MS = 10_000;
const ICE_FETCH_TIMEOUT_MS = 5_000;
const MEMORY_LIMIT = 1024 * 1024 * 1024;   // 1 GB, in-memory receive path
const PICKER_THRESHOLD = 50 * 1024 * 1024; // stream to disk from 50 MB up
const UI_INTERVAL_MS = 250;

const FALLBACK_ICE_SERVERS = [
  { urls: "stun:stun.cloudflare.com:3478" },
  { urls: "stun:stun.l.google.com:19302" },
];

const MSG_NO_DIRECT =
  "Could not connect directly — try another network, or use Server Upload.";

// ── UI helpers ───────────────────────────────────────────────────────────────

function setStatus(msg, state = "info") {
  const el = document.getElementById("p2p-status");
  if (!el) return;
  el.textContent = msg;
  el.dataset.state = state;
}

function setProgress(text) {
  const el = document.getElementById("p2p-progress");
  if (el) el.textContent = text || "";
}

function formatBytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function progressText(done, total, startedAt) {
  const pct = total > 0 ? Math.floor((done / total) * 100) : 100;
  const secs = Math.max((performance.now() - startedAt) / 1000, 0.001);
  return `${pct}% · ${formatBytes(done)} / ${formatBytes(total)} · ${formatBytes(done / secs)}/s`;
}

function parseMessage(raw) {
  try {
    const msg = JSON.parse(raw);
    return msg && typeof msg === "object" && typeof msg.type === "string" ? msg : null;
  } catch {
    console.error("P2P: failed to parse message");
    return null;
  }
}

/** Peer-supplied names only ever go into `download`/`textContent`/`suggestedName`. */
function sanitizeFileName(name) {
  let n = typeof name === "string" ? name : "";
  n = n.replace(/[\u0000-\u001f\u007f<>:"/\\|?*]/g, "_").replace(/^[.\s]+/, "").trim();
  return n.slice(0, 200) || "file";
}

// ── Signaling / ICE helpers ──────────────────────────────────────────────────

function signalUrl(sessionId, role) {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${location.host}/ws/signal/${encodeURIComponent(sessionId)}?role=${role}`;
}

async function fetchIceServers(sessionId) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ICE_FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(`/api/ice-config?session=${encodeURIComponent(sessionId)}`, {
      signal: ctrl.signal,
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = await res.json();
    const servers = Array.isArray(body?.iceServers)
      ? body.iceServers.filter((s) => s && (typeof s.urls === "string" || Array.isArray(s.urls)))
      : [];
    if (!servers.length) throw new Error("no iceServers in response");
    return servers;
  } catch (e) {
    console.warn("P2P: /api/ice-config unavailable, using public STUN:", e?.message ?? e);
    return FALLBACK_ICE_SERVERS;
  } finally {
    clearTimeout(timer);
  }
}

/** Resolves with an open WebSocket; rejects on error, early close or timeout. */
function openSignalingSocket(url) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const ws = new WebSocket(url);
    const fail = (msg) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { ws.close(); } catch { /* ignore */ }
      reject(new Error(msg));
    };
    const timer = setTimeout(() => fail("Signaling server timed out"), WS_OPEN_TIMEOUT_MS);
    ws.onopen = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      ws.onerror = null;
      ws.onclose = null;
      resolve(ws);
    };
    ws.onerror = () => fail("Could not connect to the signaling server (the session may have expired)");
    ws.onclose = () => fail("Signaling connection closed (the session may have expired)");
  });
}

function sendSignal(ws, obj) {
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
}

/** Runs signaling messages one at a time so SDP/ICE operations never interleave. */
function serialHandler(handler) {
  let chain = Promise.resolve();
  return ({ data }) => {
    if (typeof data !== "string") return;
    const msg = parseMessage(data);
    if (!msg) return;
    chain = chain.then(() => handler(msg)).catch((e) => console.error("P2P: signaling error", e));
  };
}

async function addRemoteCandidate(pc, candidate) {
  if (!pc || !candidate) return;
  try {
    await pc.addIceCandidate(candidate);
  } catch (e) {
    console.warn("P2P: addIceCandidate failed", e);
  }
}

/**
 * Calls `onFailed` when the connection fails, or stays "disconnected" for longer than
 * DISCONNECT_GRACE_MS. Watches both connectionState and iceConnectionState (older
 * browsers only implement the latter). Returns a cleanup function.
 */
function watchConnection(pc, onFailed) {
  let grace = null;
  const states = () => [pc.connectionState, pc.iceConnectionState];
  const check = () => {
    const s = states();
    if (s.includes("failed")) {
      clearTimeout(grace);
      grace = null;
      onFailed();
    } else if (s.includes("disconnected")) {
      if (!grace) {
        grace = setTimeout(() => {
          grace = null;
          if (states().some((x) => x === "disconnected" || x === "failed")) onFailed();
        }, DISCONNECT_GRACE_MS);
      }
    } else {
      clearTimeout(grace);
      grace = null;
    }
  };
  pc.addEventListener("connectionstatechange", check);
  pc.addEventListener("iceconnectionstatechange", check);
  return () => clearTimeout(grace);
}

function waitForDrain(channel) {
  return new Promise((resolve) => {
    const done = () => {
      channel.removeEventListener("bufferedamountlow", done);
      channel.removeEventListener("close", done);
      resolve();
    };
    channel.addEventListener("bufferedamountlow", done);
    channel.addEventListener("close", done);
  });
}

// ── Sender (Peer A) ──────────────────────────────────────────────────────────

const sender = {
  ws: null,
  icePromise: null,
  pc: null,
  channel: null,
  channelOpened: false,
  connectTimer: null,
  stopWatch: null,
  pendingFile: null,
  transfer: null,   // { file, aborted: string|null } while a file is in flight
  waiter: null,     // { types, resolve, reject } waiting for a control message
  completed: false, // last file confirmed by the receiver (current peer)
};

window.startP2pSender = async function (sessionId) {
  teardownSenderPeer();
  if (sender.ws) {
    const old = sender.ws;
    sender.ws = null;
    old.onclose = null;
    try { old.close(); } catch { /* ignore */ }
  }
  setStatus("Connecting to signaling server…");
  sender.icePromise = fetchIceServers(sessionId);

  let ws;
  try {
    ws = await openSignalingSocket(signalUrl(sessionId, "sender"));
  } catch (e) {
    setStatus("Error: " + e.message, "error");
    throw e;
  }

  sender.ws = ws;
  ws.onmessage = serialHandler(handleSenderSignal);
  ws.onclose = () => {
    if (sender.ws !== ws) return;
    sender.ws = null;
    // An established DataChannel keeps working without signaling.
    if (!sender.channelOpened) {
      setStatus("Lost connection to the signaling server. Reload the page to start a new session.", "error");
    }
  };
  setStatus("Waiting for receiver to connect…");
};

async function handleSenderSignal(msg) {
  switch (msg.type) {
    case "peer-joined":
      await setupSenderPeer();
      break;
    case "answer":
      if (sender.pc) await sender.pc.setRemoteDescription({ type: "answer", sdp: msg.sdp });
      setStatus("Receiver accepted. Connecting…");
      break;
    case "ice-candidate":
      await addRemoteCandidate(sender.pc, msg.candidate);
      break;
    case "bye":
      endSenderPeer("Transfer interrupted — the receiver left.", "The receiver left. Waiting for a new receiver…");
      break;
    case "error":
      setStatus("Signaling error: " + String(msg.message ?? "unknown"), "error");
      break;
  }
}

async function setupSenderPeer() {
  teardownSenderPeer();
  sender.completed = false;
  setStatus("Receiver joined! Creating offer…");

  const iceServers = await sender.icePromise;
  const pc = new RTCPeerConnection({ iceServers });
  const channel = pc.createDataChannel("bifrost-file", { ordered: true });
  channel.binaryType = "arraybuffer";
  channel.bufferedAmountLowThreshold = BUFFER_LOW;
  sender.pc = pc;
  sender.channel = channel;
  sender.channelOpened = false;

  pc.onicecandidate = ({ candidate }) => {
    if (candidate) sendSignal(sender.ws, { type: "ice-candidate", candidate });
  };

  const fail = () => {
    if (sender.pc !== pc) return;
    if (sender.channelOpened) {
      endSenderPeer(
        "Transfer interrupted — the connection to the receiver was lost.",
        "The receiver disconnected.",
      );
    } else {
      failTransfer(MSG_NO_DIRECT);
      teardownSenderPeer();
      setStatus(MSG_NO_DIRECT, "error");
    }
  };
  sender.stopWatch = watchConnection(pc, fail);
  sender.connectTimer = setTimeout(fail, CONNECT_TIMEOUT_MS);

  channel.onopen = () => {
    if (sender.channel !== channel) return;
    clearTimeout(sender.connectTimer);
    sender.connectTimer = null;
    sender.channelOpened = true;
    setStatus("Connected! Select a file to send.", "ok");
    const file = sender.pendingFile ?? document.getElementById("p2p-file-input")?.files?.[0];
    sender.pendingFile = null;
    if (file) sendFile(file);
  };
  channel.onmessage = ({ data }) => {
    if (typeof data !== "string") return;
    const msg = parseMessage(data);
    if (msg) handleSenderControl(msg);
  };
  channel.onerror = (e) => console.error("P2P Sender: DataChannel error", e?.error ?? e);
  channel.onclose = () => {
    if (sender.channel !== channel) return;
    endSenderPeer("Transfer interrupted — the connection was closed.", "Transfer interrupted — the receiver disconnected.");
  };

  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  sendSignal(sender.ws, { type: "offer", sdp: offer.sdp });
}

/** Closes the peer connection without touching the status line. */
function teardownSenderPeer() {
  clearTimeout(sender.connectTimer);
  sender.connectTimer = null;
  if (sender.stopWatch) sender.stopWatch();
  sender.stopWatch = null;
  const { channel, pc } = sender;
  sender.channel = null;
  sender.pc = null;
  sender.channelOpened = false;
  if (channel) {
    channel.onopen = channel.onmessage = channel.onclose = channel.onerror = null;
    try { channel.close(); } catch { /* ignore */ }
  }
  if (pc) {
    try { pc.close(); } catch { /* ignore */ }
  }
}

/**
 * The receiver went away. If a file was in flight, `sendFile` reports `activeReason`;
 * otherwise keep "Transfer complete." if the last file was confirmed, else `idleMsg`.
 */
function endSenderPeer(activeReason, idleMsg) {
  const active = !!sender.transfer;
  const completed = sender.completed;
  failTransfer(activeReason);
  teardownSenderPeer();
  if (active) return;
  if (completed) setStatus("Transfer complete. The receiver has disconnected.", "ok");
  else setStatus(idleMsg, "error");
}

function waitForControl(types) {
  return new Promise((resolve, reject) => {
    sender.waiter = { types, resolve, reject };
  });
}

function handleSenderControl(msg) {
  if (msg.type === "error") {
    const err = new Error("Transfer failed — receiver reported: " + String(msg.message ?? "unknown error"));
    err.remote = true;
    failTransfer(err);
    return;
  }
  const w = sender.waiter;
  if (w && w.types.includes(msg.type)) {
    sender.waiter = null;
    w.resolve(msg);
  }
}

/** Aborts the in-flight transfer (if any) with `reason` (string or Error). */
function failTransfer(reason) {
  const err = reason instanceof Error ? reason : new Error(reason);
  if (sender.transfer && !sender.transfer.aborted) sender.transfer.aborted = err;
  const w = sender.waiter;
  sender.waiter = null;
  if (w) w.reject(err);
}

/** Called by Rust when a file is selected via the file input. */
window.startP2pTransfer = function () {
  const file = document.getElementById("p2p-file-input")?.files?.[0];
  if (file) sendFile(file);
};

/** Called by Rust when a file is dropped via Drag & Drop. */
window.startP2pTransferWithFile = function (file) {
  if (file) sendFile(file);
};

async function sendFile(file) {
  const channel = sender.channel;
  if (!channel || channel.readyState !== "open") {
    sender.pendingFile = file;
    setStatus("File ready — waiting for the receiver to connect…");
    return;
  }
  if (sender.transfer) {
    console.warn("P2P: a transfer is already in progress; ignoring", file.name);
    return;
  }

  const t = { file, aborted: null };
  sender.transfer = t;
  sender.completed = false;
  const check = () => {
    if (t.aborted) throw t.aborted;
    if (channel.readyState !== "open") throw new Error("Transfer interrupted — the connection was closed.");
  };

  try {
    channel.send(JSON.stringify({
      type: "file-start",
      name: file.name,
      size: file.size,
      mime: file.type || "application/octet-stream",
    }));
    setProgress("");
    setStatus(`Waiting for the receiver to accept ${file.name}…`);

    const reply = await waitForControl(["ready", "reject"]);
    if (reply.type === "reject") {
      const err = new Error("Receiver declined the file: " + String(reply.reason ?? "no reason given"));
      err.remote = true;
      throw err;
    }

    setStatus(`Sending ${file.name}…`);
    const startedAt = performance.now();
    let queued = 0;
    let lastUi = 0;

    for (let off = 0; off < file.size; off += READ_BLOCK) {
      const block = await file.slice(off, off + READ_BLOCK).arrayBuffer();
      for (let i = 0; i < block.byteLength; i += CHUNK_SIZE) {
        check();
        if (channel.bufferedAmount > BUFFER_HIGH) {
          await waitForDrain(channel);
          check();
        }
        const chunk = block.slice(i, i + CHUNK_SIZE);
        channel.send(chunk);
        queued += chunk.byteLength;
        const now = performance.now();
        if (now - lastUi > UI_INTERVAL_MS) {
          lastUi = now;
          setProgress(progressText(Math.max(queued - channel.bufferedAmount, 0), file.size, startedAt));
        }
      }
    }

    check();
    channel.send(JSON.stringify({ type: "file-end" }));
    setStatus(`Waiting for the receiver to confirm ${file.name}…`);

    const ack = await waitForControl(["file-received"]);
    if (Number(ack.size) !== file.size) {
      throw new Error(`Transfer failed — receiver got ${ack.size} bytes, expected ${file.size}.`);
    }
    sender.completed = true;
    setProgress(progressText(file.size, file.size, startedAt));
    setStatus("Transfer complete.", "ok");
  } catch (e) {
    const msg = e?.message ?? String(e);
    if (!e?.remote && channel.readyState === "open") {
      try { channel.send(JSON.stringify({ type: "error", message: msg })); } catch { /* ignore */ }
    }
    setStatus(msg, "error");
  } finally {
    if (sender.transfer === t) sender.transfer = null;
    if (sender.waiter) sender.waiter = null;
  }
}

// ── Receiver (Peer B) ─────────────────────────────────────────────────────────

const receiver = {
  ws: null,
  icePromise: null,
  pc: null,
  channel: null,
  channelOpened: false,
  connectTimer: null,
  stopWatch: null,
  incoming: null,   // file being received
  objectUrl: null,  // Blob URL of the last in-memory file
  completed: false,
};

window.startP2pReceiver = async function (sessionId) {
  setStatus("Connecting to signaling server…");
  receiver.icePromise = fetchIceServers(sessionId);

  let ws;
  try {
    ws = await openSignalingSocket(signalUrl(sessionId, "receiver"));
  } catch (e) {
    setStatus(`Could not join this transfer: ${e.message}. Ask the sender for a new link.`, "error");
    return;
  }

  receiver.ws = ws;
  ws.onmessage = serialHandler(handleReceiverSignal);
  ws.onclose = () => {
    if (receiver.ws !== ws) return;
    receiver.ws = null;
    if (!receiver.channelOpened && !receiver.completed) {
      setStatus("Lost connection to the signaling server. Reload the page to try again.", "error");
    }
  };
  setStatus("Waiting for sender…");
};

async function handleReceiverSignal(msg) {
  switch (msg.type) {
    case "offer": {
      setStatus("Sender found! Preparing connection…");
      const pc = await setupReceiverPeer();
      await pc.setRemoteDescription({ type: "offer", sdp: msg.sdp });
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      sendSignal(receiver.ws, { type: "answer", sdp: answer.sdp });
      break;
    }
    case "ice-candidate":
      await addRemoteCandidate(receiver.pc, msg.candidate);
      break;
    case "bye":
      endReceiverPeer("Transfer interrupted — the sender left.", "The sender left.");
      break;
    case "error":
      setStatus("Signaling error: " + String(msg.message ?? "unknown"), "error");
      break;
  }
}

async function setupReceiverPeer() {
  teardownReceiverPeer();
  const iceServers = await receiver.icePromise;
  const pc = new RTCPeerConnection({ iceServers });
  receiver.pc = pc;
  receiver.channelOpened = false;

  pc.onicecandidate = ({ candidate }) => {
    if (candidate) sendSignal(receiver.ws, { type: "ice-candidate", candidate });
  };

  const fail = () => {
    if (receiver.pc !== pc) return;
    if (receiver.channelOpened) {
      endReceiverPeer(
        "Transfer interrupted — the connection to the sender was lost.",
        "The connection to the sender was lost.",
      );
    } else {
      teardownReceiverPeer();
      setStatus(MSG_NO_DIRECT, "error");
    }
  };
  receiver.stopWatch = watchConnection(pc, fail);
  receiver.connectTimer = setTimeout(fail, CONNECT_TIMEOUT_MS);

  pc.ondatachannel = ({ channel }) => {
    if (receiver.pc !== pc) return;
    receiver.channel = channel;
    channel.binaryType = "arraybuffer";
    const onOpen = () => {
      clearTimeout(receiver.connectTimer);
      receiver.connectTimer = null;
      receiver.channelOpened = true;
      setStatus("Connected! Waiting for file…", "ok");
    };
    if (channel.readyState === "open") onOpen();
    else channel.onopen = onOpen;
    channel.onmessage = ({ data }) => {
      if (typeof data === "string") {
        const msg = parseMessage(data);
        if (msg) handleReceiverControl(msg);
      } else if (data instanceof ArrayBuffer) {
        handleReceiverChunk(data);
      }
    };
    channel.onerror = (e) => console.error("P2P Receiver: DataChannel error", e?.error ?? e);
    channel.onclose = () => {
      if (receiver.channel !== channel) return;
      endReceiverPeer("Transfer interrupted — the connection was closed.", "Transfer interrupted — the sender disconnected.");
    };
  };

  return pc;
}

function teardownReceiverPeer() {
  clearTimeout(receiver.connectTimer);
  receiver.connectTimer = null;
  if (receiver.stopWatch) receiver.stopWatch();
  receiver.stopWatch = null;
  const { channel, pc } = receiver;
  receiver.channel = null;
  receiver.pc = null;
  receiver.channelOpened = false;
  if (channel) {
    channel.onopen = channel.onmessage = channel.onclose = channel.onerror = null;
    try { channel.close(); } catch { /* ignore */ }
  }
  if (pc) {
    try { pc.close(); } catch { /* ignore */ }
  }
}

function endReceiverPeer(activeReason, idleMsg) {
  const inc = receiver.incoming;
  if (inc && inc.finishing) {
    // All bytes are here; let finishIncoming() complete the save.
    teardownReceiverPeer();
    return;
  }
  if (inc) abortIncoming(activeReason, false);
  teardownReceiverPeer();
  if (!inc && !receiver.completed) setStatus(idleMsg, "error");
}

function sendControl(obj) {
  const ch = receiver.channel;
  if (ch && ch.readyState === "open") ch.send(JSON.stringify(obj));
}

function clearDownload() {
  if (receiver.objectUrl) URL.revokeObjectURL(receiver.objectUrl);
  receiver.objectUrl = null;
  document.getElementById("p2p-download")?.replaceChildren();
}

function handleReceiverControl(msg) {
  switch (msg.type) {
    case "file-start":
      beginIncoming(msg);
      break;
    case "file-end":
      finishIncoming();
      break;
    case "error":
      abortIncoming("Transfer failed — sender reported: " + String(msg.message ?? "unknown error"), false);
      break;
  }
}

function beginIncoming(msg) {
  if (receiver.incoming) abortIncoming("The sender started a new file.", false);

  const size = Number(msg.size);
  if (!Number.isSafeInteger(size) || size < 0) {
    sendControl({ type: "reject", reason: "invalid file metadata" });
    setStatus("Rejected a file with invalid metadata.", "error");
    return;
  }
  const name = sanitizeFileName(msg.name);
  const mime = typeof msg.mime === "string" && msg.mime.length <= 200 ? msg.mime : "application/octet-stream";

  clearDownload();
  setProgress("");
  receiver.completed = false;
  const inc = {
    name, size, mime,
    received: 0,
    chunks: [],
    writable: null,
    writeChain: Promise.resolve(),
    accepted: false,
    failed: false,
    finishing: false,
    startedAt: 0,
    lastUi: 0,
  };
  receiver.incoming = inc;

  if (typeof window.showSaveFilePicker === "function" && size >= PICKER_THRESHOLD) {
    showSaveButton(inc);
    setStatus(`Incoming: ${name} (${formatBytes(size)}). Click "Save file" to choose where to save it.`);
    return;
  }
  if (size > MEMORY_LIMIT) {
    const reason =
      `${name} is ${formatBytes(size)}; this browser can only receive files up to 1 GB. ` +
      "Open the link in Chrome or Edge, or ask the sender to use Server Upload.";
    receiver.incoming = null;
    sendControl({ type: "reject", reason });
    setStatus(reason, "error");
    return;
  }
  acceptIncoming(inc);
}

function acceptIncoming(inc) {
  inc.accepted = true;
  inc.startedAt = performance.now();
  sendControl({ type: "ready" });
  setStatus(`Receiving ${inc.name} (${formatBytes(inc.size)})…`);
}

/** Large file + File System Access API: the picker needs a user gesture. */
function showSaveButton(inc) {
  const el = document.getElementById("p2p-download");
  if (!el) return;
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn";
  btn.textContent = "Save file";
  btn.onclick = async () => {
    if (receiver.incoming !== inc || inc.accepted) return;
    let writable;
    try {
      const handle = await window.showSaveFilePicker({ suggestedName: inc.name });
      writable = await handle.createWritable();
    } catch (e) {
      if (e?.name === "AbortError") {
        setStatus(`Choose where to save ${inc.name} to start the transfer.`);
      } else {
        setStatus("Could not open the file for writing: " + (e?.message ?? e), "error");
      }
      return;
    }
    if (receiver.incoming !== inc) {
      writable.abort().catch(() => {});
      return;
    }
    inc.writable = writable;
    el.replaceChildren();
    acceptIncoming(inc);
  };
  el.replaceChildren(btn);
}

function handleReceiverChunk(buf) {
  const inc = receiver.incoming;
  if (!inc || !inc.accepted || inc.failed) return;

  inc.received += buf.byteLength;
  if (inc.received > inc.size) {
    abortIncoming("Transfer failed — received more data than announced.", true);
    return;
  }
  if (inc.writable) {
    const w = inc.writable;
    inc.writeChain = inc.writeChain.then(() => w.write(buf));
    inc.writeChain.catch((e) => abortIncoming("Could not write to disk: " + (e?.message ?? e), true));
  } else {
    inc.chunks.push(buf);
  }

  const now = performance.now();
  if (now - inc.lastUi > UI_INTERVAL_MS) {
    inc.lastUi = now;
    setProgress(progressText(inc.received, inc.size, inc.startedAt));
  }
}

async function finishIncoming() {
  const inc = receiver.incoming;
  if (!inc || !inc.accepted || inc.failed || inc.finishing) return;
  if (inc.received !== inc.size) {
    abortIncoming(`Transfer failed — got ${inc.received} of ${inc.size} bytes.`, true);
    return;
  }
  inc.finishing = true;

  try {
    if (inc.writable) {
      await inc.writeChain;
      await inc.writable.close();
    } else {
      const blob = new Blob(inc.chunks, { type: inc.mime });
      inc.chunks = [];
      receiver.objectUrl = URL.createObjectURL(blob);
      const el = document.getElementById("p2p-download");
      if (el) {
        // createElement + textContent: the peer-supplied name never becomes HTML.
        const a = document.createElement("a");
        a.href = receiver.objectUrl;
        a.download = inc.name;
        a.className = "btn";
        a.textContent = "Save file";
        el.replaceChildren(a);
      }
    }
  } catch (e) {
    inc.finishing = false;
    abortIncoming("Could not save the file: " + (e?.message ?? e), true);
    return;
  }

  if (receiver.incoming === inc) receiver.incoming = null;
  receiver.completed = true;
  sendControl({ type: "file-received", size: inc.received });
  setProgress(progressText(inc.size, inc.size, inc.startedAt));
  setStatus(
    inc.writable ? `File received and saved: ${inc.name}` : "File received successfully.",
    "ok",
  );
}

function abortIncoming(reason, notifyPeer) {
  const inc = receiver.incoming;
  if (!inc || inc.failed) return;
  inc.failed = true;
  receiver.incoming = null;
  inc.chunks = [];
  if (inc.writable) inc.writable.abort().catch(() => {});
  if (notifyPeer) sendControl({ type: "error", message: reason });
  clearDownload();
  setProgress("");
  setStatus(reason, "error");
}
