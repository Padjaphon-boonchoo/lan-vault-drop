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
const fileInput = document.getElementById('fileInput');
const progressText = document.getElementById('progressText');
const progressBar = document.getElementById('progressBar');
const clipInput = document.getElementById('clipInput');
const sendClipBtn = document.getElementById('sendClipBtn');
const receivedList = document.getElementById('receivedList');

let ws = null;
let keyPair = null;
let aesKey = null;
let txSeq = 1;
let expectedRxSeq = 1;
let incoming = null;
const ackWaiters = new Map();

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

async function sendEncrypted(innerBytes) {
  const seq = txSeq;
  txSeq += 1;
  const packet = await encryptEnvelope(aesKey, seq, innerBytes);
  ws.send(packet);
}

function waitForAck(key) {
  return new Promise((resolve) => {
    ackWaiters.set(key, resolve);
  });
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

connectBtn.addEventListener('click', async () => {
  const room = roomInput.value.trim().toUpperCase();
  if (!room) return;
  if (ws) ws.close();

  keyPair = await generateECDHKeyPair();
  aesKey = null;
  txSeq = 1;
  expectedRxSeq = 1;
  sasBox.classList.add('hidden');
  sendClipBtn.disabled = true;

  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  ws = new WebSocket(`${proto}//${window.location.host}/ws`);
  ws.binaryType = 'arraybuffer';
  setStatus('Connecting...', 'badge-waiting');

  ws.addEventListener('open', () => {
    ws.send(JSON.stringify({ type: 'join', room }));
  });

  ws.addEventListener('close', () => {
    setStatus('Disconnected', 'badge-idle');
    sendClipBtn.disabled = true;
  });

  ws.addEventListener('message', async (ev) => {
    if (typeof ev.data === 'string') {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'joined') {
        setStatus(`Waiting in ${room}`, 'badge-waiting');
        ws.send(JSON.stringify({ type: 'pubkey', publicKey: keyPair.publicKeyB64 }));
      } else if (msg.type === 'peer_joined') {
        ws.send(JSON.stringify({ type: 'pubkey', publicKey: keyPair.publicKeyB64 }));
      } else if (msg.type === 'peer_pubkey') {
        const derived = await deriveSessionKeys(keyPair.privateKey, keyPair.publicKeyB64, msg.publicKey, room);
        aesKey = derived.aesKey;
        expectedRxSeq = 1;
        sasValue.textContent = derived.sasFingerprint;
        sasBox.classList.remove('hidden');
        sendClipBtn.disabled = false;
        setStatus('E2EE Paired', 'badge-paired');
      } else if (msg.type === 'peer_left') {
        aesKey = null;
        sendClipBtn.disabled = true;
        sasBox.classList.add('hidden');
        setStatus(`Peer left ${room}`, 'badge-waiting');
      }
      return;
    }

    if (!aesKey) return;
    const { seq, plaintext } = await decryptEnvelope(aesKey, new Uint8Array(ev.data));
    if (seq !== expectedRxSeq) {
      throw new Error(`Sequence mismatch: expected ${expectedRxSeq}, got ${seq}`);
    }
    expectedRxSeq += 1;

    const inner = decodeInnerPayload(plaintext);
    if (inner.kind === 'control') {
      const m = inner.message;
      if (m.type === 'clipboard') {
        addReceivedItem('Clipboard Snippet', m.text);
      } else if (m.type === 'file_start') {
        incoming = {
          transferId: m.transferId,
          fileName: m.fileName,
          totalBytes: m.totalBytes,
          expectedSha: m.sha256,
          chunks: [],
          receivedBytes: 0,
        };
        progressBar.value = 0;
        progressText.textContent = `Receiving ${m.fileName}...`;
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
        const verified = actualSha === tr.expectedSha;
        const blobUrl = URL.createObjectURL(new Blob([merged]));
        addReceivedItem(
          tr.fileName,
          `${tr.receivedBytes} bytes | SHA-256 ${verified ? 'VERIFIED' : 'MISMATCH'}`,
          blobUrl,
          tr.fileName
        );
        progressBar.value = 100;
        progressText.textContent = `Received ${tr.fileName}`;
        await sendEncrypted(encodeControlMessage({ type: 'transfer_ack', transferId: tr.transferId, verified }));
      } else if (m.type === 'chunk_ack' || m.type === 'transfer_ack') {
        const k = m.type === 'chunk_ack' ? `chunk:${m.transferId}:${m.index}` : `transfer:${m.transferId}`;
        const w = ackWaiters.get(k);
        if (w) {
          ackWaiters.delete(k);
          w(m);
        }
      }
    } else if (inner.kind === 'chunk' && incoming) {
      incoming.chunks.push(inner.bytes);
      incoming.receivedBytes += inner.bytes.length;
      const idx = incoming.chunks.length - 1;
      const pct = incoming.totalBytes > 0 ? Math.round((incoming.receivedBytes / incoming.totalBytes) * 100) : 100;
      progressBar.value = pct;
      progressText.textContent = `Receiving ${incoming.fileName} (${pct}%)`;
      await sendEncrypted(encodeControlMessage({ type: 'chunk_ack', transferId: incoming.transferId, index: idx }));
    }
  });
});

sendClipBtn.addEventListener('click', async () => {
  const text = clipInput.value;
  if (!text || !aesKey) return;
  await sendEncrypted(encodeControlMessage({ type: 'clipboard', text, sentAt: new Date().toISOString() }));
  clipInput.value = '';
});

fileInput.addEventListener('change', async () => {
  const file = fileInput.files?.[0];
  if (!file || !aesKey) return;

  const bytes = new Uint8Array(await file.arrayBuffer());
  const sha = await sha256Hex(bytes);
  const transferId = `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;

  await sendEncrypted(
    encodeControlMessage({
      type: 'file_start',
      transferId,
      fileName: file.name,
      totalBytes: bytes.length,
      sha256: sha,
    })
  );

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
  await done;
  progressText.textContent = `Sent ${file.name} (E2EE Verified)`;
  fileInput.value = '';
});
