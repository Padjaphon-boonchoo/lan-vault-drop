/**
 * E2EE Peer Client with sequence-checked AES-256-GCM envelopes and ACK-paced chunk streaming.
 *
 * Inbound frames (signaling and encrypted) are processed strictly in arrival order through a
 * promise queue, and outbound envelopes are encrypted+sent through a second queue, so async
 * Web Crypto calls can never reorder sequence numbers.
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
  normalizeSas,
  sha256Hex,
} from './crypto.js';

/** Max encrypted frames buffered while the session key is still being derived. */
export const MAX_PENDING_ENCRYPTED_FRAMES = 64;

export class VaultPeerClient extends EventEmitter {
  /**
   * @param {string} wsUrl
   * @param {string} roomCode
   * @param {{ requireSasConfirmation?: boolean, ackTimeoutMs?: number }} [options]
   *   requireSasConfirmation (default true): sendClipboard/sendFile refuse to run until
   *   confirmSas() was called for the current pairing.
   */
  constructor(wsUrl, roomCode, { requireSasConfirmation = true, ackTimeoutMs = 10000 } = {}) {
    super();
    this.wsUrl = wsUrl;
    this.roomCode = roomCode.trim().toUpperCase();
    this.requireSasConfirmation = requireSasConfirmation;
    this.ackTimeoutMs = ackTimeoutMs;
    this.ws = null;
    this.keyPair = null;
    this.sendKey = null;
    this.recvKey = null;
    this.peerPublicKey = null;
    this.sessionId = null;
    this.sasFingerprint = null;
    this.sasConfirmed = false;
    this._txSeq = 1;
    this._expectedRxSeq = 1;
    this._incomingTransfer = null;
    this._ackWaiters = new Map();
    this._rxChain = Promise.resolve();
    this._txChain = Promise.resolve();
    this._pendingEncrypted = [];
    this._settle = null;
  }

  /** True once a session key exists for the current peer. */
  get paired() {
    return Boolean(this.sendKey && this.recvKey);
  }

  /**
   * Report a non-fatal error. Emitting 'error' with no listener would throw inside an
   * async handler and crash the process, so fall back to a console warning.
   * @param {Error} err
   */
  _reportError(err) {
    if (this.listenerCount('error') > 0) {
      this.emit('error', err);
    } else {
      console.warn(`[lan-vault-drop] ${err && err.message ? err.message : err}`);
    }
  }

  async connect() {
    this.keyPair = await generateECDHKeyPair();

    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      ws.binaryType = 'arraybuffer';
      this.ws = ws;
      let settled = false;
      this._settle = {
        resolve: (v) => {
          if (settled) return false;
          settled = true;
          resolve(v);
          return true;
        },
        reject: (e) => {
          if (settled) return false;
          settled = true;
          reject(e);
          return true;
        },
      };

      ws.addEventListener('open', () => {
        ws.send(JSON.stringify({ type: 'join', room: this.roomCode }));
      });

      ws.addEventListener('error', (ev) => {
        const err = new Error(`WebSocket error: ${ev.message || 'connection failed'}`);
        if (!this._settle.reject(err)) this._reportError(err);
      });

      ws.addEventListener('close', () => {
        this._settle.reject(new Error('WebSocket closed before joining'));
        this._resetSession(new Error('Connection closed'));
        this.emit('disconnected');
      });

      ws.addEventListener('message', (ev) => {
        const data = ev.data;
        this._rxChain = this._rxChain
          .then(() => this._handleFrame(data))
          .catch((err) => this._reportError(err));
      });
    });
  }

  async _handleFrame(data) {
    if (typeof data === 'string') {
      await this._handleSignal(data);
      return;
    }

    const packet = new Uint8Array(data);
    if (!this.recvKey) {
      if (this._pendingEncrypted.length >= MAX_PENDING_ENCRYPTED_FRAMES) {
        throw new Error('Dropping encrypted frame: session key not derived yet and buffer is full');
      }
      this._pendingEncrypted.push(packet);
      return;
    }
    await this._handleEncrypted(packet);
  }

  async _handleSignal(text) {
    let msg;
    try {
      msg = JSON.parse(text);
    } catch {
      throw new Error('Relay sent invalid JSON');
    }
    if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) {
      throw new Error('Relay sent a non-object signaling message');
    }

    if (msg.type === 'error') {
      const err = new Error(String(msg.detail || 'Relay error'));
      if (!this._settle.reject(err)) throw err;
      return;
    }
    if (msg.type === 'joined') {
      this.ws.send(JSON.stringify({ type: 'pubkey', publicKey: this.keyPair.publicKeyB64 }));
      this.emit('joined', msg);
      this._settle.resolve(msg);
      return;
    }
    if (msg.type === 'peer_joined') {
      this.ws.send(JSON.stringify({ type: 'pubkey', publicKey: this.keyPair.publicKeyB64 }));
      return;
    }
    if (msg.type === 'peer_pubkey') {
      const publicKey = String(msg.publicKey || '');
      // Same key re-announced: keep the running session and its sequence counters.
      // Resetting here would let a relay replay already-accepted envelopes.
      if (publicKey === this.peerPublicKey && this.paired) return;

      const derived = await deriveSessionKeys(
        this.keyPair.privateKey,
        this.keyPair.publicKeyB64,
        publicKey,
        this.roomCode
      );
      this._resetSession(new Error('Peer session changed'), { keepPending: true });
      this.peerPublicKey = publicKey;
      this.sendKey = derived.sendKey;
      this.recvKey = derived.recvKey;
      this.sessionId = derived.sessionId;
      this.sasFingerprint = derived.sasFingerprint;
      this.emit('paired', { peerId: msg.peerId, sasFingerprint: derived.sasFingerprint, sessionId: derived.sessionId });

      const pending = this._pendingEncrypted;
      this._pendingEncrypted = [];
      for (const packet of pending) {
        try {
          await this._handleEncrypted(packet);
        } catch (err) {
          this._reportError(err);
        }
      }
      return;
    }
    if (msg.type === 'peer_left') {
      this._resetSession(new Error('Peer left the room'));
      this.emit('peer_left', msg);
    }
  }

  /**
   * Drop all per-session state (keys, counters, transfers, waiters).
   * @param {Error} reason
   * @param {{ keepPending?: boolean }} [opts]
   */
  _resetSession(reason, { keepPending = false } = {}) {
    this.sendKey = null;
    this.recvKey = null;
    this.peerPublicKey = null;
    this.sessionId = null;
    this.sasFingerprint = null;
    this.sasConfirmed = false;
    this._txSeq = 1;
    this._expectedRxSeq = 1;
    this._incomingTransfer = null;
    if (!keepPending) this._pendingEncrypted = [];
    for (const [key, waiter] of this._ackWaiters) {
      this._ackWaiters.delete(key);
      waiter.reject(reason);
    }
  }

  async _handleEncrypted(packet) {
    const { seq, plaintext } = await decryptEnvelope(this.recvKey, packet);
    if (seq !== this._expectedRxSeq) {
      throw new Error(`Out-of-order or replayed packet (expected seq ${this._expectedRxSeq}, got ${seq})`);
    }
    this._expectedRxSeq += 1;

    const inner = decodeInnerPayload(plaintext);
    if (inner.kind === 'control') {
      await this._handleControl(inner.message);
    } else if (inner.kind === 'chunk') {
      await this._handleChunk(inner.bytes);
    }
  }

  /**
   * Encrypt and send in strict order: sequence numbers are assigned inside the queue, so
   * concurrent callers can never put envelopes on the wire out of order.
   * @param {Uint8Array} innerBytes
   */
  _sendEncrypted(innerBytes) {
    const job = this._txChain.then(async () => {
      if (!this.sendKey || !this.ws) {
        throw new Error('Peer session is not paired yet');
      }
      const key = this.sendKey;
      const seq = this._txSeq;
      this._txSeq += 1;
      const envelope = await encryptEnvelope(key, seq, innerBytes);
      if (key !== this.sendKey) {
        throw new Error('Peer session changed while sending');
      }
      this.ws.send(envelope);
      return seq;
    });
    this._txChain = job.catch(() => {});
    return job;
  }

  async _handleControl(msg) {
    if (!msg || typeof msg !== 'object') {
      throw new Error('Malformed control message');
    }

    if (msg.type === 'clipboard') {
      this.emit('clipboard', { text: String(msg.text ?? ''), sentAt: msg.sentAt });
      return;
    }

    if (msg.type === 'file_start') {
      const totalBytes = Number(msg.totalBytes);
      if (
        typeof msg.transferId !== 'string' ||
        typeof msg.fileName !== 'string' ||
        !Number.isSafeInteger(totalBytes) ||
        totalBytes < 0 ||
        typeof msg.sha256 !== 'string'
      ) {
        throw new Error('Malformed file_start message');
      }
      this._incomingTransfer = {
        transferId: msg.transferId,
        fileName: msg.fileName,
        totalBytes,
        expectedSha256: msg.sha256,
        chunks: [],
        receivedBytes: 0,
      };
      this.emit('file_progress', { fileName: msg.fileName, receivedBytes: 0, totalBytes });
      await this._sendEncrypted(encodeControlMessage({ type: 'file_start_ack', transferId: msg.transferId }));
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
      const verified = actualSha === tr.expectedSha256 && tr.receivedBytes === tr.totalBytes;
      this.emit('file_received', {
        fileName: tr.fileName,
        bytes: merged,
        sha256: actualSha,
        verified,
      });
      await this._sendEncrypted(encodeControlMessage({ type: 'transfer_ack', transferId: tr.transferId, verified }));
      return;
    }

    if (msg.type === 'file_start_ack' || msg.type === 'chunk_ack' || msg.type === 'transfer_ack') {
      const key =
        msg.type === 'chunk_ack'
          ? `chunk:${msg.transferId}:${msg.index}`
          : msg.type === 'file_start_ack'
            ? `start:${msg.transferId}`
            : `transfer:${msg.transferId}`;
      const waiter = this._ackWaiters.get(key);
      if (waiter) {
        this._ackWaiters.delete(key);
        waiter.resolve(msg);
      }
    }
  }

  async _handleChunk(bytes) {
    const tr = this._incomingTransfer;
    if (!tr) {
      throw new Error('Received file chunk without an active transfer');
    }
    if (tr.receivedBytes + bytes.length > tr.totalBytes) {
      this._incomingTransfer = null;
      throw new Error(`Transfer ${tr.transferId} exceeded its announced size; aborted`);
    }
    tr.chunks.push(bytes);
    tr.receivedBytes += bytes.length;
    const index = tr.chunks.length - 1;
    this.emit('file_progress', {
      fileName: tr.fileName,
      receivedBytes: tr.receivedBytes,
      totalBytes: tr.totalBytes,
    });
    await this._sendEncrypted(encodeControlMessage({ type: 'chunk_ack', transferId: tr.transferId, index }));
  }

  _waitForAck(key, timeoutMs = this.ackTimeoutMs) {
    const promise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._ackWaiters.delete(key);
        reject(new Error(`Timed out waiting for ${key}`));
      }, timeoutMs);
      this._ackWaiters.set(key, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
    });
    // Callers await this later; if the send in between throws, the waiter must not
    // turn into an unhandled rejection (which would crash the process).
    promise.catch(() => {});
    return promise;
  }

  /**
   * Mark the current pairing's Safety Code as verified out-of-band.
   * @param {string} [expectedCode] if given, must equal the derived code or this throws.
   */
  confirmSas(expectedCode) {
    if (!this.sasFingerprint) {
      throw new Error('Not paired yet: no Safety Code to confirm');
    }
    if (expectedCode !== undefined && normalizeSas(expectedCode) !== normalizeSas(this.sasFingerprint)) {
      throw new Error(`Safety Code mismatch: expected ${expectedCode}, session shows ${this.sasFingerprint}`);
    }
    this.sasConfirmed = true;
    this.emit('sas_confirmed', { sasFingerprint: this.sasFingerprint, sessionId: this.sessionId });
  }

  _assertCanSend() {
    if (!this.paired) {
      throw new Error('Peer session is not paired yet');
    }
    if (this.requireSasConfirmation && !this.sasConfirmed) {
      throw new Error('Safety Code not confirmed: compare it on both devices and call confirmSas() first');
    }
  }

  async sendClipboard(text) {
    this._assertCanSend();
    await this._sendEncrypted(encodeControlMessage({ type: 'clipboard', text, sentAt: new Date().toISOString() }));
  }

  /**
   * Stream a binary file in 64 KiB encrypted chunks with ACK-based backpressure.
   * @param {string} fileName
   * @param {Uint8Array} fileBytes
   */
  async sendFile(fileName, fileBytes) {
    this._assertCanSend();
    const sha = await sha256Hex(fileBytes);
    const transferId = `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;

    const startAck = this._waitForAck(`start:${transferId}`);
    await this._sendEncrypted(
      encodeControlMessage({
        type: 'file_start',
        transferId,
        fileName,
        totalBytes: fileBytes.length,
        sha256: sha,
      })
    );
    await startAck;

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
