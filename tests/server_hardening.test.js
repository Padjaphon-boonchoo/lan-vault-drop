import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { createRelayServer, isAllowedOrigin, parseSignal } from '../src/server.js';

const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return server.address().port;
}

async function shutdown(server) {
  server.closeAllConnections?.();
  await new Promise((resolve) => server.close(resolve));
}

function openWs(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const inbox = [];
    const waiters = [];
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      const w = waiters.shift();
      if (w) w(msg);
      else inbox.push(msg);
    });
    ws.next = () => (inbox.length ? Promise.resolve(inbox.shift()) : new Promise((r) => waiters.push(r)));
    ws.addEventListener('open', () => resolve(ws), { once: true });
    ws.addEventListener('error', reject, { once: true });
  });
}

function rawUpgrade(port, extraHeaders = '') {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1', () => {
      sock.write(
        'GET /ws HTTP/1.1\r\n' +
          `Host: 127.0.0.1:${port}\r\n` +
          'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
          'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n' +
          extraHeaders +
          '\r\n'
      );
    });
    let data = '';
    sock.on('data', (c) => {
      data += c.toString('latin1');
      if (data.includes('\r\n\r\n')) {
        sock.destroy();
        resolve(data.split('\r\n')[0]);
      }
    });
    sock.on('error', reject);
    sock.on('close', () => resolve(data.split('\r\n')[0]));
  });
}

test('parseSignal rejects non-object JSON values', () => {
  for (const bad of ['null', '42', '"str"', '[]', 'true', '{bad']) {
    assert.equal(parseSignal(bad), null, bad);
  }
  assert.deepEqual(parseSignal('{"type":"join"}'), { type: 'join' });
});

test('relay survives null / primitive / array signaling frames and keeps serving', async () => {
  const { server } = createRelayServer();
  const port = await listen(server);
  try {
    const ws = await openWs(`ws://127.0.0.1:${port}/ws`);
    for (const bad of ['null', '0', '"x"', '[]', 'not json']) {
      ws.send(bad);
      const reply = await ws.next();
      assert.equal(reply.type, 'error');
    }
    ws.send(JSON.stringify({ type: 'pubkey', publicKey: null }));
    ws.send(JSON.stringify({ type: 'join', room: 'SAFE1' }));
    const joined = await ws.next();
    assert.equal(joined.type, 'joined');
    ws.close();

    // Relay still accepts brand-new clients afterwards
    const ws2 = await openWs(`ws://127.0.0.1:${port}/ws`);
    ws2.send(JSON.stringify({ type: 'join', room: 'SAFE2' }));
    assert.equal((await ws2.next()).type, 'joined');
    ws2.close();
  } finally {
    await shutdown(server);
  }
});

test('isAllowedOrigin only accepts same-host browser origins', () => {
  assert.equal(isAllowedOrigin({ host: '192.168.1.5:8787' }), true);
  assert.equal(isAllowedOrigin({ host: '192.168.1.5:8787', origin: 'http://192.168.1.5:8787' }), true);
  assert.equal(isAllowedOrigin({ host: '192.168.1.5:8787', origin: 'https://192.168.1.5:8787' }), true);
  assert.equal(isAllowedOrigin({ host: '192.168.1.5:8787', origin: 'http://evil.example' }), false);
  assert.equal(isAllowedOrigin({ host: '192.168.1.5:8787', origin: 'null' }), false);
});

test('WebSocket upgrade from a cross-site Origin is refused with 403', async () => {
  const { server } = createRelayServer();
  const port = await listen(server);
  try {
    assert.match(await rawUpgrade(port, 'Origin: http://evil.example\r\n'), /403/);
    assert.match(await rawUpgrade(port, `Origin: http://127.0.0.1:${port}\r\n`), /101/);
    assert.match(await rawUpgrade(port), /101/);
  } finally {
    await shutdown(server);
  }
});

test('HTTPS mode serves the UI and advertises https LAN URLs', async () => {
  const tls = {
    cert: readFileSync(path.join(FIXTURES, 'test-only-cert.pem')),
    key: readFileSync(path.join(FIXTURES, 'test-only-key.pem')),
  };
  const { server } = createRelayServer({ tls });
  const port = await listen(server);
  const get = (p) =>
    new Promise((resolve, reject) => {
      https
        .get({ host: '127.0.0.1', port, path: p, ca: tls.cert, servername: 'localhost' }, (res) => {
          let body = '';
          res.on('data', (c) => (body += c));
          res.on('end', () => resolve({ status: res.statusCode, body }));
        })
        .on('error', reject);
    });
  try {
    const index = await get('/');
    assert.equal(index.status, 200);
    assert.match(index.body, /LAN Vault Drop/);
    const health = JSON.parse((await get('/health')).body);
    for (const url of health.lanUrls) assert.match(url, /^https:\/\//);
  } finally {
    await shutdown(server);
  }
});
