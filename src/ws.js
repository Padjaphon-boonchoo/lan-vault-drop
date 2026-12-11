/**
 * Zero-dependency RFC 6455 WebSocket frame parser, encoder, and connection handler.
 */

import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';

const WS_MAGIC_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
export const MAX_FRAME_BYTES = 16 * 1024 * 1024; // 16 MiB DoS cap

export const OPCODE = {
  CONTINUATION: 0x0,
  TEXT: 0x1,
  BINARY: 0x2,
  CLOSE: 0x8,
  PING: 0x9,
  PONG: 0xa,
};

/**
 * Compute RFC 6455 Sec-WebSocket-Accept header value.
 * @param {string} clientKey
 * @returns {string}
 */
export function computeAcceptKey(clientKey) {
  return createHash('sha1')
    .update(clientKey.trim() + WS_MAGIC_GUID)
    .digest('base64');
}

/**
 * Encode a server-to-client (unmasked) RFC 6455 WebSocket frame.
 * @param {number} opcode
 * @param {Buffer | Uint8Array} payload
 * @returns {Buffer}
 */
export function encodeFrame(opcode, payload = Buffer.alloc(0)) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const len = data.length;
  let header;

  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len <= 0xffff) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }

  return Buffer.concat([header, data]);
}

/**
 * Decode as many complete RFC 6455 frames as possible from ``buffer``.
 * Supports masked (client->server) and unmasked frames.
 * @param {Buffer} buffer
 * @returns {{ frames: Array<{ fin: boolean, opcode: number, payload: Buffer }>, remaining: Buffer }}
 */
export function decodeFrames(buffer) {
  const frames = [];
  let offset = 0;

  while (offset + 2 <= buffer.length) {
    const b0 = buffer[offset];
    const b1 = buffer[offset + 1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let payloadLen = b1 & 0x7f;
    let headerLen = 2;

    if (payloadLen === 126) {
      if (offset + 4 > buffer.length) break;
      payloadLen = buffer.readUInt16BE(offset + 2);
      headerLen = 4;
    } else if (payloadLen === 127) {
      if (offset + 10 > buffer.length) break;
      const bigLen = buffer.readBigUInt64BE(offset + 2);
      if (bigLen > BigInt(MAX_FRAME_BYTES)) {
        throw new RangeError(`WebSocket frame exceeds ${MAX_FRAME_BYTES} bytes`);
      }
      payloadLen = Number(bigLen);
      headerLen = 10;
    }

    if (payloadLen > MAX_FRAME_BYTES) {
      throw new RangeError(`WebSocket frame exceeds ${MAX_FRAME_BYTES} bytes`);
    }

    const maskOffset = offset + headerLen;
    const dataOffset = maskOffset + (masked ? 4 : 0);
    const frameEnd = dataOffset + payloadLen;
    if (frameEnd > buffer.length) break;

    let payload;
    if (masked) {
      const mask = buffer.subarray(maskOffset, maskOffset + 4);
      payload = Buffer.allocUnsafe(payloadLen);
      for (let i = 0; i < payloadLen; i += 1) {
        payload[i] = buffer[dataOffset + i] ^ mask[i & 3];
      }
    } else {
      payload = Buffer.from(buffer.subarray(dataOffset, frameEnd));
    }

    frames.push({ fin, opcode, payload });
    offset = frameEnd;
  }

  return { frames, remaining: buffer.subarray(offset) };
}

/**
 * Stateful WebSocket connection handling fragmentation and control frames.
 */
export class WebSocketConnection extends EventEmitter {
  /**
   * @param {import('node:net').Socket} socket
   * @param {Buffer} [head]
   */
  constructor(socket, head = Buffer.alloc(0)) {
    super();
    this.socket = socket;
    this.closed = false;
    this._buffer = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
    this._fragOpcode = null;
    this._fragChunks = [];

    this.socket.on('data', (chunk) => this._onData(chunk));
    this.socket.on('close', () => this._markClosed());
    this.socket.on('error', (err) => {
      this.emit('error', err);
      this._markClosed();
    });

    if (this._buffer.length > 0) {
      this._processBuffer();
    }
  }

  _markClosed() {
    if (this.closed) return;
    this.closed = true;
    this.emit('close');
  }

  _onData(chunk) {
    this._buffer = Buffer.concat([this._buffer, chunk]);
    this._processBuffer();
  }

  _processBuffer() {
    let decoded;
    try {
      decoded = decodeFrames(this._buffer);
    } catch (err) {
      this.close(1009, 'Frame too large');
      this.emit('error', err);
      return;
    }

    this._buffer = decoded.remaining;
    for (const frame of decoded.frames) {
      if (frame.opcode === OPCODE.CLOSE) {
        if (!this.closed && this.socket.writable) {
          this.socket.write(encodeFrame(OPCODE.CLOSE, frame.payload.subarray(0, 2)));
        }
        this.socket.end();
        this._markClosed();
        return;
      }

      if (frame.opcode === OPCODE.PING) {
        if (!this.closed && this.socket.writable) {
          this.socket.write(encodeFrame(OPCODE.PONG, frame.payload));
        }
        continue;
      }

      if (frame.opcode === OPCODE.PONG) {
        continue;
      }

      if (frame.opcode === OPCODE.CONTINUATION) {
        if (this._fragOpcode === null) continue;
        this._fragChunks.push(frame.payload);
        if (frame.fin) {
          const full = Buffer.concat(this._fragChunks);
          const op = this._fragOpcode;
          this._fragOpcode = null;
          this._fragChunks = [];
          this._dispatchMessage(op, full);
        }
        continue;
      }

      if (!frame.fin) {
        this._fragOpcode = frame.opcode;
        this._fragChunks = [frame.payload];
      } else {
        this._dispatchMessage(frame.opcode, frame.payload);
      }
    }
  }

  _dispatchMessage(opcode, payload) {
    if (opcode === OPCODE.TEXT) {
      this.emit('message', { isBinary: false, data: payload.toString('utf8') });
    } else if (opcode === OPCODE.BINARY) {
      this.emit('message', { isBinary: true, data: payload });
    }
  }

  sendText(text) {
    if (this.closed || !this.socket.writable) return false;
    return this.socket.write(encodeFrame(OPCODE.TEXT, Buffer.from(text, 'utf8')));
  }

  sendBinary(bytes) {
    if (this.closed || !this.socket.writable) return false;
    return this.socket.write(encodeFrame(OPCODE.BINARY, bytes));
  }

  close(code = 1000, reason = '') {
    if (this.closed) return;
    const reasonBuf = Buffer.from(reason, 'utf8');
    const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
    payload.writeUInt16BE(code, 0);
    reasonBuf.copy(payload, 2);
    if (this.socket.writable) {
      this.socket.write(encodeFrame(OPCODE.CLOSE, payload));
    }
    this.socket.end();
    this._markClosed();
  }
}

/**
 * Upgrade an incoming HTTP request to a WebSocketConnection.
 * @param {import('node:http').IncomingMessage} req
 * @param {import('node:net').Socket} socket
 * @param {Buffer} head
 * @returns {WebSocketConnection | null}
 */
export function acceptWebSocketUpgrade(req, socket, head) {
  const upgrade = String(req.headers.upgrade || '').toLowerCase();
  const key = req.headers['sec-websocket-key'];
  if (upgrade !== 'websocket' || !key) {
    socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return null;
  }

  const accept = computeAcceptKey(String(key));
  const headers = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${accept}`,
    '',
    '',
  ];
  socket.write(headers.join('\r\n'));
  return new WebSocketConnection(socket, head);
}
