import assert from 'node:assert/strict';
import test from 'node:test';

import { VaultPeerClient } from '../src/client.js';
import {
  decodeInnerPayload,
  decryptEnvelope,
  deriveSessionKeys,
  encodeControlMessage,
  encryptEnvelope,
  generateECDHKeyPair,
} from '../src/crypto.js';
import { createRelayServer } from '../src/server.js';

async function startRelay() {
  const { server } = createRelayServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { server, url: `ws://127.0.0.1:${server.address().port}/ws` };
}

async function stopRelay(server) {
  server.closeAllConnections?.();
  await new Promise((resolve) => server.close(resolve));
}

/** A hand-driven peer that speaks the wire protocol directly (stands in for a malicious relay/peer). */
async function rawPeer(url, room) {
  const ws = new WebSocket(url);
  ws.binaryType = 'arraybuffer';
  const signals = [];
  const binaries = [];
  const waiters = [];
  ws.addEventListener('message', (ev) => {
    if (typeof ev.data === 'string') signals.push(JSON.parse(ev.data));
    else binaries.push(new Uint8Array(ev.data));
    for (const w of waiters.splice(0)) w();
  });
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', reject, { once: true });
  });
  const waitFor = async (pred) => {
    for (;;) {
      const hit = pred();
      if (hit) return hit;
      await new Promise((r) => waiters.push(r));
    }
  };
  const keyPair = await generateECDHKeyPair();
  ws.send(JSON.stringify({ type: 'join', room }));
  const peerKeyMsg = await waitFor(() => signals.find((m) => m.type === 'peer_pubkey'));
  const session = await deriveSessionKeys(keyPair.privateKey, keyPair.publicKeyB64, peerKeyMsg.publicKey, room);
  return {
    ws,
    keyPair,
    session,
    binaries,
    waitFor,
    sendPubkey: () => ws.send(JSON.stringify({ type: 'pubkey', publicKey: keyPair.publicKeyB64 })),
    envelope: (seq, obj) => encryptEnvelope(session.sendKey, seq, encodeControlMessage(obj)),
  };
}

function collect(emitter, event) {
  const items = [];
  emitter.on(event, (x) => items.push(x));
  return items;
}

async function until(pred, timeoutMs = 3000) {
  const start = Date.now();
  while (!pred()) {
    if (Date.now() - start > timeoutMs) throw new Error('condition not met in time');
    await new Promise((r) => setTimeout(r, 5));
  }
}

test('concurrent sends of mixed sizes arrive in order without sequence errors', async () => {
  const { server, url } = await startRelay();
  const a = new VaultPeerClient(url, 'ORDER1');
  const b = new VaultPeerClient(url, 'ORDER1');
  try {
    const pa = new Promise((r) => a.once('paired', r));
    const pb = new Promise((r) => b.once('paired', r));
    await a.connect();
    await b.connect();
    await Promise.all([pa, pb]);
    a.confirmSas();
    const errors = collect(b, 'error');
    const clips = collect(b, 'clipboard');

    const big = 'B'.repeat(512 * 1024);
    const texts = Array.from({ length: 40 }, (_, i) => (i % 3 === 0 ? `${i}:${big}` : `${i}`));
    await Promise.all(texts.map((t) => a.sendClipboard(t)));
    await until(() => clips.length + errors.length >= texts.length);

    assert.deepEqual(errors, []);
    assert.deepEqual(
      clips.map((c) => c.text),
      texts
    );
  } finally {
    a.close();
    b.close();
    await stopRelay(server);
  }
});

test('encrypted frames arriving before the peer key is derived are buffered, not dropped', async () => {
  const { server, url } = await startRelay();
  const a = new VaultPeerClient(url, 'EARLY1');
  let peer;
  try {
    await a.connect();
    const clips = collect(a, 'clipboard');
    const errors = collect(a, 'error');
    peer = await rawPeer(url, 'EARLY1');
    // Ciphertext goes out BEFORE our public key, so A sees it with no session key yet
    peer.ws.send(await peer.envelope(1, { type: 'clipboard', text: 'early bird' }));
    peer.sendPubkey();
    await until(() => clips.length > 0 || errors.length > 0);
    assert.deepEqual(errors, []);
    assert.equal(clips[0].text, 'early bird');
  } finally {
    peer?.ws.close();
    a.close();
    await stopRelay(server);
  }
});

test('re-announcing the same public key does not reset sequence numbers (no replay)', async () => {
  const { server, url } = await startRelay();
  const a = new VaultPeerClient(url, 'REPLAY1');
  let peer;
  try {
    await a.connect();
    const clips = collect(a, 'clipboard');
    const errors = collect(a, 'error');
    const paired = collect(a, 'paired');
    peer = await rawPeer(url, 'REPLAY1');
    peer.sendPubkey();
    await until(() => paired.length === 1);

    const env1 = await peer.envelope(1, { type: 'clipboard', text: 'pay 10' });
    peer.ws.send(env1);
    await until(() => clips.length === 1);

    // Attacker re-sends the same pubkey, then replays the captured envelope
    peer.sendPubkey();
    peer.ws.send(env1);
    await until(() => errors.length === 1);
    assert.match(errors[0].message, /Out-of-order or replayed/);
    assert.equal(clips.length, 1);
    assert.equal(paired.length, 1);

    // Session continues normally with the next sequence number
    peer.ws.send(await peer.envelope(2, { type: 'clipboard', text: 'next' }));
    await until(() => clips.length === 2);
    assert.equal(clips[1].text, 'next');
  } finally {
    peer?.ws.close();
    a.close();
    await stopRelay(server);
  }
});

test('bad encrypted frame with no error listener is reported, not a process crash', async () => {
  const { server, url } = await startRelay();
  const a = new VaultPeerClient(url, 'CRASH1');
  let peer;
  const warnings = [];
  const origWarn = console.warn;
  console.warn = (msg) => warnings.push(String(msg));
  try {
    await a.connect();
    const paired = collect(a, 'paired');
    peer = await rawPeer(url, 'CRASH1');
    peer.sendPubkey();
    await until(() => paired.length === 1);
    assert.equal(a.listenerCount('error'), 0);
    peer.ws.send(new Uint8Array(64)); // garbage ciphertext
    await until(() => warnings.length > 0);
    assert.match(warnings[0], /lan-vault-drop/);
  } finally {
    console.warn = origWarn;
    peer?.ws.close();
    a.close();
    await stopRelay(server);
  }
});

test('sender waits for file_start_ack before streaming chunk 0', async () => {
  const { server, url } = await startRelay();
  const a = new VaultPeerClient(url, 'ACK1', { ackTimeoutMs: 300 });
  let peer;
  try {
    await a.connect();
    const paired = collect(a, 'paired');
    peer = await rawPeer(url, 'ACK1');
    peer.sendPubkey();
    await until(() => paired.length === 1);
    a.confirmSas();

    // The raw peer never acks file_start, so no chunk may be sent and the send must time out
    await assert.rejects(() => a.sendFile('x.bin', new Uint8Array(1000)), /start:/);
    assert.equal(peer.binaries.length, 1);
    const { plaintext } = await decryptEnvelope(peer.session.recvKey, peer.binaries[0]);
    assert.equal(decodeInnerPayload(plaintext).message.type, 'file_start');
  } finally {
    peer?.ws.close();
    a.close();
    await stopRelay(server);
  }
});
