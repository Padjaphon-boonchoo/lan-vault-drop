import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';

import { VaultPeerClient } from '../src/client.js';
import { sha256Hex } from '../src/crypto.js';
import { createRelayServer } from '../src/server.js';

test('E2EE multi-chunk file & clipboard transfer over live relay with zero plaintext leakage', async () => {
  const observedFrames = [];
  const { server } = createRelayServer({
    onRelayFrame: (frame) => observedFrames.push(frame),
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const wsUrl = `ws://127.0.0.1:${port}/ws`;

  const sender = new VaultPeerClient(wsUrl, 'VAULT1');
  const receiver = new VaultPeerClient(wsUrl, 'VAULT1');

  try {
    const senderPaired = new Promise((r) => sender.once('paired', r));
    const receiverPaired = new Promise((r) => receiver.once('paired', r));

    await sender.connect();
    await receiver.connect();

    const [p1, p2] = await Promise.all([senderPaired, receiverPaired]);
    assert.equal(p1.sasFingerprint, p2.sasFingerprint);

    // Sending is refused until the Safety Code has been compared and confirmed
    await assert.rejects(() => sender.sendClipboard('too early'), /Safety Code not confirmed/);
    assert.throws(() => sender.confirmSas('0000-0000-0000'), /mismatch/);
    sender.confirmSas(p2.sasFingerprint);

    // 1. Test encrypted clipboard sync
    const clipSecret = 'TOP_SECRET_CLIPBOARD_TOKEN_XYZ123';
    const clipPromise = new Promise((r) => receiver.once('clipboard', r));
    await sender.sendClipboard(clipSecret);
    const receivedClip = await clipPromise;
    assert.equal(receivedClip.text, clipSecret);

    // 2. Test 160 KiB multi-chunk binary file transfer (3 chunks)
    const fileBytes = new Uint8Array(randomBytes(160 * 1024));
    const expectedSha = await sha256Hex(fileBytes);
    const filePromise = new Promise((r) => receiver.once('file_received', r));

    const sendRes = await sender.sendFile('backup_archive.bin', fileBytes);
    const recvRes = await filePromise;

    assert.equal(sendRes.chunksSent, 3);
    assert.equal(sendRes.verified, true);
    assert.equal(recvRes.verified, true);
    assert.equal(recvRes.fileName, 'backup_archive.bin');
    assert.equal(recvRes.sha256, expectedSha);
    assert.deepEqual(recvRes.bytes, fileBytes);

    // 3. Verify relay server NEVER observed plaintext clipboard secret or file name
    for (const frame of observedFrames) {
      if (!frame.isBinary) {
        assert.ok(!frame.data.includes(clipSecret));
        assert.ok(!frame.data.includes('backup_archive.bin'));
      } else {
        const asText = frame.data.toString('utf8');
        assert.ok(!asText.includes(clipSecret));
        assert.ok(!asText.includes('backup_archive.bin'));
      }
    }

    // 4. Verify 3rd eavesdropper cannot join full 2-peer room
    const intruder = new VaultPeerClient(wsUrl, 'VAULT1');
    await assert.rejects(() => intruder.connect(), /already has 2 paired peers/);
    intruder.close();
  } finally {
    sender.close();
    receiver.close();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});
