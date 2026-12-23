import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';

import { OPCODE, WebSocketConnection, bytesNeededForNextFrame, encodeFrame } from '../src/ws.js';

class FakeSocket extends EventEmitter {
  constructor() {
    super();
    this.writable = true;
    this.written = [];
    this.ended = false;
  }

  write(buf) {
    this.written.push(Buffer.from(buf));
    return true;
  }

  end() {
    this.ended = true;
    this.writable = false;
  }
}

function frame(opcode, payload, fin = true) {
  const f = encodeFrame(opcode, payload);
  if (!fin) f[0] &= 0x7f;
  return f;
}

test('large frame delivered in many small TCP chunks is reassembled once', () => {
  const socket = new FakeSocket();
  const ws = new WebSocketConnection(socket);
  const received = [];
  ws.on('message', (m) => received.push(m));

  const payload = Buffer.alloc(1024 * 1024, 0x5a);
  const wire = frame(OPCODE.BINARY, payload);
  for (let i = 0; i < wire.length; i += 1000) {
    socket.emit('data', wire.subarray(i, Math.min(i + 1000, wire.length)));
  }

  assert.equal(received.length, 1);
  assert.equal(received[0].isBinary, true);
  assert.ok(received[0].data.equals(payload));
  assert.equal(ws._bufferedBytes, 0);
});

test('bytesNeededForNextFrame reports header and full-frame sizes', () => {
  assert.equal(bytesNeededForNextFrame(Buffer.alloc(0)), 2);
  const wire = frame(OPCODE.BINARY, Buffer.alloc(300));
  assert.equal(bytesNeededForNextFrame(wire.subarray(0, 2)), 4);
  assert.equal(bytesNeededForNextFrame(wire.subarray(0, 4)), wire.length);
});

test('fragmented message exceeding the total cap closes the connection with 1009', () => {
  const socket = new FakeSocket();
  const ws = new WebSocketConnection(socket, Buffer.alloc(0), { maxMessageBytes: 1000 });
  const received = [];
  const errors = [];
  ws.on('message', (m) => received.push(m));
  ws.on('error', (e) => errors.push(e));

  socket.emit('data', frame(OPCODE.BINARY, Buffer.alloc(600), false));
  socket.emit('data', frame(OPCODE.CONTINUATION, Buffer.alloc(600), false));
  socket.emit('data', frame(OPCODE.CONTINUATION, Buffer.alloc(10), true));

  assert.equal(received.length, 0);
  assert.equal(ws.closed, true);
  assert.equal(errors.length, 1);
  assert.match(errors[0].message, /exceeds 1000 bytes/);
  const closeFrame = socket.written.at(-1);
  assert.equal(closeFrame[0] & 0x0f, OPCODE.CLOSE);
  assert.equal(closeFrame.readUInt16BE(2), 1009);
});

test('fragmented message within the cap is delivered', () => {
  const socket = new FakeSocket();
  const ws = new WebSocketConnection(socket, Buffer.alloc(0), { maxMessageBytes: 1000 });
  const received = [];
  ws.on('message', (m) => received.push(m));
  socket.emit('data', frame(OPCODE.TEXT, Buffer.from('hel'), false));
  socket.emit('data', frame(OPCODE.CONTINUATION, Buffer.from('lo'), true));
  assert.deepEqual(received, [{ isBinary: false, data: 'hello' }]);
});

test('a throwing message listener does not escape and no error listener is required', () => {
  const socket = new FakeSocket();
  const ws = new WebSocketConnection(socket);
  ws.on('message', () => {
    throw new Error('handler bug');
  });
  assert.doesNotThrow(() => socket.emit('data', frame(OPCODE.TEXT, Buffer.from('x'))));
  assert.equal(ws.closed, true);
});

test('peer FIN without a close frame ends our side instead of lingering half-open', () => {
  const socket = new FakeSocket();
  const ws = new WebSocketConnection(socket);
  let closed = 0;
  ws.on('close', () => (closed += 1));
  socket.emit('end');
  assert.equal(socket.ended, true);
  assert.equal(ws.closed, true);
  assert.equal(closed, 1);
});
