/**
 * E2EE Peer Client with sequence-checked AES-256-GCM envelopes and ACK-paced chunk streaming.
 */

import { EventEmitter } from 'node:events';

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
} from './crypto.js';

export class VaultPeerClient extends EventEmitter {
  /**
   * @param {string} wsUrl
   * @param {string} roomCode
   */
  constructor(wsUrl, roomCode) {
    super();
    this.wsUrl = wsUrl;
    this.roomCode = roomCode.trim().toUpperCase();
    this.ws = null;
    this.keyPair = null;
    this.aesKey = null;
    this.sasFingerprint = null;
    this._txSeq = 1;
    this._expectedRxSeq = 1;
    this._incomingTransfer = null;
    this._ackWaiters = new Map();
  }

  async connect() {
    this.keyPair = await generateECDHKeyPair();

    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      ws.binaryType = 'arraybuffer';
      this.ws = ws;
      let settled = false;

      ws.addEventListener('open', () => {
        ws.send(JSON.stringify({ type: 'join', room: this.roomCode }));
      });

      ws.addEventListener('error', (ev) => {
        const err = new Error(`WebSocket error: ${ev.message || 'connection failed'}`);
        if (!settled) {
          settled = true;
          reject(err);
        } else {
          this.emit('error', err);
        }
      });

      ws.addEventListener('message', async (ev) => {
        try {
          if (typeof ev.data === 'string') {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'error') {
              const err = new Error(msg.detail);
              if (!settled) {
                settled = true;
                reject(err);
              } else {
                this.emit('error', err);
              }
              return;
            }
            if (msg.type === 'joined') {
              settled = true;
              ws.send(JSON.stringify({ type: 'pubkey', publicKey: this.keyPair.publicKeyB64 }));
              this.emit('joined', msg);
              resolve(msg);
              return;
            }
            if (msg.type === 'peer_joined') {
              ws.send(JSON.stringify({ type: 'pubkey', publicKey: this.keyPair.publicKeyB64 }));
              return;
            }
            if (msg.type === 'peer_pubkey') {
              const { aesKey, sasFingerprint } = await deriveSessionKeys(
                this.keyPair.privateKey,
                this.keyPair.publicKeyB64,
                msg.publicKey,
                this.roomCode
              );
              this.aesKey = aesKey;
              this.sasFingerprint = sasFingerprint;
              this._expectedRxSeq = 1;
              this.emit('paired', { peerId: msg.peerId, sasFingerprint });
              return;
            }
            if (msg.type === 'peer_left') {
              this.aesKey = null;
              this.sasFingerprint = null;
              this.emit('peer_left', msg);
            }
            return;
          }

          if (!this.aesKey) return;
          const packet = new Uint8Array(ev.data);
          const { seq, plaintext } = await decryptEnvelope(this.aesKey, packet);
          if (seq !== this._expectedRxSeq) {
            throw new Error(`Out-of-order or replayed packet (expected seq ${this._expectedRxSeq}, got ${seq})`);
          }
          this._expectedRxSeq += 1;

          const inner = decodeInnerPayload(plaintext);
          if (inner.kind === 'control') {
            await this._handleControl(inner.message);
          } else if (inner.kind === 'chunk') {
            this._handleChunk(inner.bytes);
          }
        } catch (err) {
          this.emit('error', err);
        }
      });
    });
  }

  async _sendEncrypted(innerBytes) {
    if (!this.aesKey || !this.ws) {
      throw new Error('Peer session is not paired yet');
    }
    const seq = this._txSeq;
    this._txSeq += 1;
    const envelope = await encryptEnvelope(this.aesKey, seq, innerBytes);
    this.ws.send(envelope);
    return seq;
  }

  async _handleControl(msg) {
    if (msg.type === 'clipboard') {
      this.emit('clipboard', { text: msg.text, sentAt: msg.sentAt });
      return;
    }

    if (msg.type === 'file_start') {
      this._incomingTransfer = {
        transferId: msg.transferId,
        fileName: msg.fileName,
        totalBytes: msg.totalBytes,
        expectedSha256: msg.sha256,
        chunks: [],
        receivedBytes: 0,
      };
      this.emit('file_progress', { fileName: msg.fileName, receivedBytes: 0, totalBytes: msg.totalBytes });
      return;
    }

    if (msg.type === 'file_end' && this._incomingTransfer && msg.transferId === this._incomingTransfer.transferId) {
      const tr = this._incomingTransfer;
      this._incomingTransfer = null;
      const merged = new Uint8Array(tr.receivedBytes);
      let offset = 0;
      for (const chunk of tr.chunks) {
        merged.set(chunk, offset);
        offset += chunk.length;
      }
      const actualSha = await sha256Hex(merged);
      const verified = actualSha === tr.expectedSha256;
      this.emit('file_received', {
        fileName: tr.fileName,
        bytes: merged,
        sha256: actualSha,
        verified,
      });
      await this._sendEncrypted(encodeControlMessage({ type: 'transfer_ack', transferId: tr.transferId, verified }));
      return;
    }

    if (msg.type === 'chunk_ack' || msg.type === 'transfer_ack') {
      const key = msg.type === 'chunk_ack' ? `chunk:${msg.transferId}:${msg.index}` : `transfer:${msg.transferId}`;
      const waiter = this._ackWaiters.get(key);
      if (waiter) {
        this._ackWaiters.delete(key);
        waiter(msg);
      }
    }
  }

  async _handleChunk(bytes) {
    if (!this._incomingTransfer) return;
    this._incomingTransfer.chunks.push(bytes);
    this._incomingTransfer.receivedBytes += bytes.length;
    const index = this._incomingTransfer.chunks.length - 1;
    this.emit('file_progress', {
      fileName: this._incomingTransfer.fileName,
      receivedBytes: this._incomingTransfer.receivedBytes,
      totalBytes: this._incomingTransfer.totalBytes,
    });
    await this._sendEncrypted(
      encodeControlMessage({ type: 'chunk_ack', transferId: this._incomingTransfer.transferId, index })
    );
  }

  _waitForAck(key, timeoutMs = 10000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._ackWaiters.delete(key);
        reject(new Error(`Timed out waiting for ${key}`));
      }, timeoutMs);
      this._ackWaiters.set(key, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
    });
  }

  async sendClipboard(text) {
    await this._sendEncrypted(encodeControlMessage({ type: 'clipboard', text, sentAt: new Date().toISOString() }));
  }

  /**
   * Stream a binary file in 64 KiB encrypted chunks with ACK-based backpressure.
   * @param {string} fileName
   * @param {Uint8Array} fileBytes
   */
  async sendFile(fileName, fileBytes) {
    const sha = await sha256Hex(fileBytes);
    const transferId = `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;

    await this._sendEncrypted(
      encodeControlMessage({
        type: 'file_start',
        transferId,
        fileName,
        totalBytes: fileBytes.length,
        sha256: sha,
      })
    );

    let chunkIndex = 0;
    for (let offset = 0; offset < fileBytes.length; offset += CHUNK_SIZE_BYTES) {
      const slice = fileBytes.subarray(offset, Math.min(offset + CHUNK_SIZE_BYTES, fileBytes.length));
      const ackPromise = this._waitForAck(`chunk:${transferId}:${chunkIndex}`);
      await this._sendEncrypted(encodeChunkPayload(slice));
      await ackPromise;
      chunkIndex += 1;
    }

    const donePromise = this._waitForAck(`transfer:${transferId}`);
    await this._sendEncrypted(encodeControlMessage({ type: 'file_end', transferId }));
    const doneAck = await donePromise;
    return { transferId, sha256: sha, verified: Boolean(doneAck.verified), chunksSent: chunkIndex };
  }

  close() {
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
  }
}
