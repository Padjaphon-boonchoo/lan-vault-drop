import {
  CHUNK_SIZE_BYTES,
  decodeInnerPayload,
  decryptEnvelope,
  deriveSessionKeys,
  encodeChunkPayload,
  encodeControlMessage,
  encryptEnvelope,
  generateECDHKeyPair,
  sha256Hex,
} from '/shared/crypto.js';

const statusBadge = document.getElementById('statusBadge');
const roomInput = document.getElementById('roomInput');
const randomRoomBtn = document.getElementById('randomRoomBtn');
const connectBtn = document.getElementById('connectBtn');
const sasBox = document.getElementById('sasBox');
const sasValue = document.getElementById('sasValue');
const sasConfirmBtn = document.getElementById('sasConfirmBtn');
const sasRejectBtn = document.getElementById('sasRejectBtn');
const fileInput = document.getElementById('fileInput');
const progressText = document.getElementById('progressText');
const progressBar = document.getElementById('progressBar');
const clipInput = document.getElementById('clipInput');
const sendClipBtn = document.getElementById('sendClipBtn');
const receivedList = document.getElementById('receivedList');
const insecureBox = document.getElementById('insecureBox');

const ACK_TIMEOUT_MS = 15000;
const MAX_PENDING_ENCRYPTED_FRAMES = 64;

let ws = null;
let keyPair = null;
let session = null; // { sendKey, recvKey, peerPublicKey, sasFingerprint, sessionId }
let sasConfirmed = false;
let txSeq = 1;
let expectedRxSeq = 1;
let incoming = null;
let rxChain = Promise.resolve();
let txChain = Promise.resolve();
let pendingEncrypted = [];
const ackWaiters = new Map();

// Web Crypto (crypto.subtle) only exists in a secure context: https:// or http://localhost.
// A phone opening http://<LAN-IP>:8787 gets no crypto.subtle, so explain instead of failing.
const cryptoAvailable = Boolean(window.isSecureContext && globalThis.crypto && globalThis.crypto.subtle);
if (!cryptoAvailable) {
  insecureBox.classList.remove('hidden');
  connectBtn.disabled = true;
  setStatus('Needs HTTPS', 'badge-idle');
}

function randomRoomCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(3));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

const urlParams = new URLSearchParams(window.location.search);
roomInput.value = urlParams.get('room') || randomRoomCode();

randomRoomBtn.addEventListener('click', () => {
  roomInput.value = randomRoomCode();
});

function setStatus(label, cssClass) {
  statusBadge.textContent = label;
  statusBadge.className = `badge ${cssClass}`;
}

function updateSendControls() {
  const canSend = Boolean(session && sasConfirmed && ws && ws.readyState === WebSocket.OPEN);
  sendClipBtn.disabled = !canSend;
  fileInput.disabled = !canSend;
}

function reportError(err) {
  console.warn('[lan-vault-drop]', err);
  progressText.textContent = `Error: ${err && err.message ? err.message : err}`;
}

function resetSession(reason, { keepPending = false } = {}) {
  session = null;
  sasConfirmed = false;
  txSeq = 1;
  expectedRxSeq = 1;
  incoming = null;
  if (!keepPending) pendingEncrypted = [];
  for (const [key, waiter] of ackWaiters) {
    ackWaiters.delete(key);
    waiter.reject(reason);
  }
  sasBox.classList.add('hidden');
  updateSendControls();
}

// Encrypt + send strictly in order: the sequence number is taken inside the queue.
function sendEncrypted(innerBytes) {
  const job = txChain.then(async () => {
    if (!session || !ws) throw new Error('Not paired');
    const current = session;
    const seq = txSeq;
    txSeq += 1;
    const packet = await encryptEnvelope(current.sendKey, seq, innerBytes);
    if (current !== session) throw new Error('Peer session changed while sending');
    ws.send(packet);
  });
  txChain = job.catch(() => {});
  return job;
}

function waitForAck(key) {
  const promise = new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      ackWaiters.delete(key);
      reject(new Error(`Timed out waiting for ${key}`));
    }, ACK_TIMEOUT_MS);
    ackWaiters.set(key, {
      resolve: (m) => {
        clearTimeout(timer);
        resolve(m);
      },
      reject: (e) => {
        clearTimeout(timer);
        reject(e);
      },
    });
  });
  promise.catch(() => {});
  return promise;
}

function addReceivedItem(title, detail, downloadUrl = null, fileName = null) {
  const li = document.createElement('li');
  li.className = 'received-item';
  const info = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = title;
  const sub = document.createElement('div');
  sub.className = 'muted';
  sub.textContent = detail;
  info.append(strong, sub);
  li.appendChild(info);

  if (downloadUrl && fileName) {
    const a = document.createElement('a');
    a.href = downloadUrl;
    a.download = fileName;
    a.className = 'btn btn-primary';
    a.textContent = 'Save File';
    li.appendChild(a);
  }
  receivedList.prepend(li);
}

async function handleSignal(room, text) {
  const msg = JSON.parse(text);
  if (!msg || typeof msg !== 'object') return;
  if (msg.type === 'error') {
    setStatus('Relay error', 'badge-idle');
    reportError(new Error(String(msg.detail || 'Relay error')));
  } else if (msg.type === 'joined') {
    setStatus(`Waiting in ${room}`, 'badge-waiting');
    ws.send(JSON.stringify({ type: 'pubkey', publicKey: keyPair.publicKeyB64 }));
  } else if (msg.type === 'peer_joined') {
    ws.send(JSON.stringify({ type: 'pubkey', publicKey: keyPair.publicKeyB64 }));
  } else if (msg.type === 'peer_pubkey') {
    const peerPublicKey = String(msg.publicKey || '');
    // Same key re-announced: keep the session and its counters (resetting would allow replay).
    if (session && session.peerPublicKey === peerPublicKey) return;
    const derived = await deriveSessionKeys(keyPair.privateKey, keyPair.publicKeyB64, peerPublicKey, room);
    resetSession(new Error('Peer session changed'), { keepPending: true });
    session = { ...derived, peerPublicKey };
    sasValue.textContent = derived.sasFingerprint;
    sasBox.classList.remove('hidden');
    sasConfirmBtn.disabled = false;
    setStatus('Paired - compare Safety Code', 'badge-waiting');
    updateSendControls();
    const pending = pendingEncrypted;
    pendingEncrypted = [];
    for (const packet of pending) {
      try {
        await handleEncrypted(packet);
      } catch (err) {
        reportError(err);
      }
    }
  } else if (msg.type === 'peer_left') {
    resetSession(new Error('Peer left'));
    setStatus(`Peer left ${room}`, 'badge-waiting');
  }
}

async function handleEncrypted(packet) {
  const { seq, plaintext } = await decryptEnvelope(session.recvKey, packet);
  if (seq !== expectedRxSeq) {
    throw new Error(`Sequence mismatch: expected ${expectedRxSeq}, got ${seq}`);
  }
  expectedRxSeq += 1;

  const inner = decodeInnerPayload(plaintext);
  if (inner.kind === 'control') {
    const m = inner.message;
    if (m.type === 'clipboard') {
      addReceivedItem(sasConfirmed ? 'Clipboard Snippet' : 'Clipboard Snippet (Safety Code NOT confirmed)', String(m.text));
    } else if (m.type === 'file_start') {
      incoming = {
        transferId: m.transferId,
        fileName: String(m.fileName),
        totalBytes: Number(m.totalBytes),
        expectedSha: m.sha256,
        chunks: [],
        receivedBytes: 0,
      };
      progressBar.value = 0;
      progressText.textContent = `Receiving ${incoming.fileName}...`;
      await sendEncrypted(encodeControlMessage({ type: 'file_start_ack', transferId: m.transferId }));
    } else if (m.type === 'file_end' && incoming && m.transferId === incoming.transferId) {
      const tr = incoming;
      incoming = null;
      const merged = new Uint8Array(tr.receivedBytes);
      let offset = 0;
      for (const c of tr.chunks) {
        merged.set(c, offset);
        offset += c.length;
      }
      const actualSha = await sha256Hex(merged);
      const verified = actualSha === tr.expectedSha && tr.receivedBytes === tr.totalBytes;
      if (verified) {
        const blobUrl = URL.createObjectURL(new Blob([merged]));
        addReceivedItem(
          tr.fileName,
          `${tr.receivedBytes} bytes | SHA-256 VERIFIED${sasConfirmed ? '' : ' | Safety Code NOT confirmed'}`,
          blobUrl,
          tr.fileName
        );
        progressText.textContent = `Received ${tr.fileName}`;
      } else {
        addReceivedItem(tr.fileName, `${tr.receivedBytes} bytes | SHA-256 MISMATCH - discarded`);
        progressText.textContent = `Discarded ${tr.fileName} (integrity check failed)`;
      }
      progressBar.value = 100;
      await sendEncrypted(encodeControlMessage({ type: 'transfer_ack', transferId: tr.transferId, verified }));
    } else if (m.type === 'file_start_ack' || m.type === 'chunk_ack' || m.type === 'transfer_ack') {
      const k =
        m.type === 'chunk_ack'
          ? `chunk:${m.transferId}:${m.index}`
          : m.type === 'file_start_ack'
            ? `start:${m.transferId}`
            : `transfer:${m.transferId}`;
      const w = ackWaiters.get(k);
      if (w) {
        ackWaiters.delete(k);
        w.resolve(m);
      }
    }
  } else if (inner.kind === 'chunk') {
    if (!incoming) throw new Error('File chunk without an active transfer');
    if (incoming.receivedBytes + inner.bytes.length > incoming.totalBytes) {
      incoming = null;
      throw new Error('Transfer exceeded its announced size; aborted');
    }
    incoming.chunks.push(inner.bytes);
    incoming.receivedBytes += inner.bytes.length;
    const idx = incoming.chunks.length - 1;
    const pct = incoming.totalBytes > 0 ? Math.round((incoming.receivedBytes / incoming.totalBytes) * 100) : 100;
    progressBar.value = pct;
    progressText.textContent = `Receiving ${incoming.fileName} (${pct}%)`;
    await sendEncrypted(encodeControlMessage({ type: 'chunk_ack', transferId: incoming.transferId, index: idx }));
  }
}

async function handleFrame(room, data) {
  if (typeof data === 'string') {
    await handleSignal(room, data);
    return;
  }
  const packet = new Uint8Array(data);
  if (!session) {
    // Key derivation still pending: buffer (bounded) instead of silently dropping.
    if (pendingEncrypted.length >= MAX_PENDING_ENCRYPTED_FRAMES) {
      throw new Error('Dropping encrypted frame: no session key yet and buffer is full');
    }
    pendingEncrypted.push(packet);
    return;
  }
  await handleEncrypted(packet);
}

connectBtn.addEventListener('click', async () => {
  if (!cryptoAvailable) return;
  const room = roomInput.value.trim().toUpperCase();
  if (!room) return;
  if (ws) ws.close();

  keyPair = await generateECDHKeyPair();
  resetSession(new Error('Reconnecting'));
  rxChain = Promise.resolve();
  txChain = Promise.resolve();

  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const socket = new WebSocket(`${proto}//${window.location.host}/ws`);
  socket.binaryType = 'arraybuffer';
  ws = socket;
  setStatus('Connecting...', 'badge-waiting');

  socket.addEventListener('open', () => {
    socket.send(JSON.stringify({ type: 'join', room }));
  });

  socket.addEventListener('close', () => {
    if (ws !== socket) return;
    resetSession(new Error('Disconnected'));
    setStatus('Disconnected', 'badge-idle');
  });

  // Process every inbound frame strictly in arrival order (async decrypts cannot overtake).
  socket.addEventListener('message', (ev) => {
    if (ws !== socket) return;
    const data = ev.data;
    rxChain = rxChain.then(() => handleFrame(room, data)).catch(reportError);
  });
});

sasConfirmBtn.addEventListener('click', () => {
  if (!session) return;
  sasConfirmed = true;
  sasConfirmBtn.disabled = true;
  setStatus('E2EE Paired (Safety Code confirmed)', 'badge-paired');
  updateSendControls();
});

sasRejectBtn.addEventListener('click', () => {
  // Codes differ: someone may be in the middle. Drop the session and disconnect.
  resetSession(new Error('Safety Code rejected'));
  if (ws) ws.close();
  setStatus('Safety Code mismatch - disconnected', 'badge-idle');
  progressText.textContent = 'Codes did not match. Do not reuse this room; check your network.';
});

sendClipBtn.addEventListener('click', async () => {
  const text = clipInput.value;
  if (!text || !session || !sasConfirmed) return;
  try {
    await sendEncrypted(encodeControlMessage({ type: 'clipboard', text, sentAt: new Date().toISOString() }));
    clipInput.value = '';
  } catch (err) {
    reportError(err);
  }
});

fileInput.addEventListener('change', async () => {
  const file = fileInput.files?.[0];
  if (!file || !session || !sasConfirmed) return;

  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const sha = await sha256Hex(bytes);
    const transferId = `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;

    const startAck = waitForAck(`start:${transferId}`);
    await sendEncrypted(
      encodeControlMessage({
        type: 'file_start',
        transferId,
        fileName: file.name,
        totalBytes: bytes.length,
        sha256: sha,
      })
    );
    await startAck;

    let idx = 0;
    for (let offset = 0; offset < bytes.length; offset += CHUNK_SIZE_BYTES) {
      const slice = bytes.subarray(offset, Math.min(offset + CHUNK_SIZE_BYTES, bytes.length));
      const ack = waitForAck(`chunk:${transferId}:${idx}`);
      await sendEncrypted(encodeChunkPayload(slice));
      await ack;
      idx += 1;
      const pct = bytes.length > 0 ? Math.round(((offset + slice.length) / bytes.length) * 100) : 100;
      progressBar.value = pct;
      progressText.textContent = `Sending ${file.name} (${pct}%)`;
    }

    const done = waitForAck(`transfer:${transferId}`);
    await sendEncrypted(encodeControlMessage({ type: 'file_end', transferId }));
    const doneAck = await done;
    progressText.textContent = doneAck.verified
      ? `Sent ${file.name} (receiver verified SHA-256)`
      : `Sent ${file.name} but receiver reported a SHA-256 MISMATCH`;
  } catch (err) {
    reportError(err);
  } finally {
    fileInput.value = '';
  }
});
