import assert from 'node:assert/strict';
import test from 'node:test';

import {
  decodeInnerPayload,
  decryptEnvelope,
  deriveSessionKeys,
  encodeControlMessage,
  encryptEnvelope,
  generateECDHKeyPair,
} from '../src/crypto.js';
import { OPCODE, computeAcceptKey, decodeFrames, encodeFrame } from '../src/ws.js';

function maskClientFrame(opcode, payload) {
  const unmasked = encodeFrame(opcode, payload);
  const headerLen = payload.length < 126 ? 2 : payload.length <= 0xffff ? 4 : 10;
  const mask = Buffer.from([0x12, 0x34, 0x56, 0x78]);
  const out = Buffer.allocUnsafe(headerLen + 4 + payload.length);
  unmasked.copy(out, 0, 0, headerLen);
  out[1] |= 0x80; // Set MASK bit
  mask.copy(out, headerLen);
  for (let i = 0; i < payload.length; i += 1) {
    out[headerLen + 4 + i] = payload[i] ^ mask[i & 3];
  }
  return out;
}

test('RFC 6455 accept key matches spec test vector', () => {
  const accept = computeAcceptKey('dGhlIHNhbXBsZSBub25jZQ==');
  assert.equal(accept, 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=');
});

test('decodeFrames handles masked small, 16-bit, 64-bit, and partial TCP buffers', () => {
  const small = maskClientFrame(OPCODE.TEXT, Buffer.from('hello'));
  const medPayload = Buffer.alloc(300, 0x41);
  const med = maskClientFrame(OPCODE.BINARY, medPayload);
  const largePayload = Buffer.alloc(70_000, 0x42);
  const large = maskClientFrame(OPCODE.BINARY, largePayload);

  const combined = Buffer.concat([small, med, large]);
  // Split mid-way to simulate partial TCP chunk delivery
  const part1 = combined.subarray(0, 150);
  const part2 = combined.subarray(150);

  const first = decodeFrames(part1);
  assert.equal(first.frames.length, 1);
  assert.equal(first.frames[0].payload.toString('utf8'), 'hello');

  const second = decodeFrames(Buffer.concat([first.remaining, part2]));
  assert.equal(second.frames.length, 2);
  assert.equal(second.frames[0].payload.length, 300);
  assert.equal(second.frames[1].payload.length, 70_000);
  assert.equal(second.remaining.length, 0);
});

test('ECDH + HKDF derives matching SAS and AES-GCM rejects tampered envelopes', async () => {
  const alice = await generateECDHKeyPair();
  const bob = await generateECDHKeyPair();

  const aliceSession = await deriveSessionKeys(alice.privateKey, alice.publicKeyB64, bob.publicKeyB64, 'ROOM99');
  const bobSession = await deriveSessionKeys(bob.privateKey, bob.publicKeyB64, alice.publicKeyB64, 'ROOM99');

  assert.equal(aliceSession.sasFingerprint, bobSession.sasFingerprint);

  const inner = encodeControlMessage({ type: 'clipboard', text: 'super-secret-pin-9942' });
  const encrypted = await encryptEnvelope(aliceSession.sendKey, 1, inner);
  const decrypted = await decryptEnvelope(bobSession.recvKey, encrypted);
  assert.equal(decrypted.seq, 1);
  assert.equal(decodeInnerPayload(decrypted.plaintext).message.text, 'super-secret-pin-9942');

  // Flip 1 ciphertext byte -> AES-GCM authentication tag must reject
  const tampered = new Uint8Array(encrypted);
  tampered[tampered.length - 1] ^= 0xff;
  await assert.rejects(() => decryptEnvelope(bobSession.recvKey, tampered));

  // Mutate AAD sequence byte -> authentication tag must reject
  const replaySeq = new Uint8Array(encrypted);
  replaySeq[3] += 1;
  await assert.rejects(() => decryptEnvelope(bobSession.recvKey, replaySeq));
});

test('session keys are direction-specific and bound to the key pair epoch', async () => {
  const alice = await generateECDHKeyPair();
  const bob = await generateECDHKeyPair();
  const a = await deriveSessionKeys(alice.privateKey, alice.publicKeyB64, bob.publicKeyB64, 'ROOM99');
  const b = await deriveSessionKeys(bob.privateKey, bob.publicKeyB64, alice.publicKeyB64, 'ROOM99');
  assert.equal(a.sessionId, b.sessionId);

  const env = await encryptEnvelope(a.sendKey, 1, encodeControlMessage({ type: 'clipboard', text: 'x' }));
  // Reflection: Alice must not accept her own envelope bounced back by the relay
  await assert.rejects(() => decryptEnvelope(a.recvKey, env));

  // New epoch (Alice reconnects with a fresh key pair): old envelopes no longer decrypt
  const alice2 = await generateECDHKeyPair();
  const b2 = await deriveSessionKeys(bob.privateKey, bob.publicKeyB64, alice2.publicKeyB64, 'ROOM99');
  assert.notEqual(b2.sessionId, b.sessionId);
  await assert.rejects(() => decryptEnvelope(b2.recvKey, env));

  // Peer announcing our own public key is refused outright
  await assert.rejects(
    () => deriveSessionKeys(alice.privateKey, alice.publicKeyB64, alice.publicKeyB64, 'ROOM99'),
    /reflection/
  );
});
