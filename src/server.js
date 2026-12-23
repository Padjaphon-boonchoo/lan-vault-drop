/**
 * Zero-knowledge HTTP static server + 1-to-1 encrypted WebSocket room relay.
 */

import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { acceptWebSocketUpgrade } from './ws.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

/**
 * Discover non-internal IPv4 LAN addresses for easy phone-to-Mac pairing.
 * @returns {string[]}
 */
export function getLanAddresses() {
  const ifaces = os.networkInterfaces();
  const urls = [];
  for (const entries of Object.values(ifaces)) {
    for (const info of entries || []) {
      if (info.family === 'IPv4' && !info.internal) {
        urls.push(info.address);
      }
    }
  }
  return urls;
}

/**
 * Decide whether a WebSocket upgrade is allowed based on its Origin header.
 * Browsers always send Origin; it must match the Host the page was served from
 * (blocks cross-site pages from silently joining rooms). Non-browser clients
 * (the Node CLI) send no Origin and are allowed.
 * @param {import('node:http').IncomingHttpHeaders} headers
 * @returns {boolean}
 */
export function isAllowedOrigin(headers) {
  const origin = headers.origin;
  if (origin === undefined) return true;
  const host = String(headers.host || '').toLowerCase();
  if (!host) return false;
  try {
    const parsed = new URL(String(origin));
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    return parsed.host.toLowerCase() === host;
  } catch {
    return false;
  }
}

/**
 * Parse a text signaling frame. Returns null for anything that is not a plain
 * JSON object (e.g. ``null``, numbers, strings, arrays, invalid JSON).
 * @param {string} data
 * @returns {Record<string, unknown> | null}
 */
export function parseSignal(data) {
  let msg;
  try {
    msg = JSON.parse(data);
  } catch {
    return null;
  }
  if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) return null;
  return msg;
}

/**
 * Create the LAN Vault Drop HTTP(S) + WebSocket relay server.
 * Server inspects ONLY room IDs and never sees plaintext files or ECDH private keys.
 *
 * Pass ``tls: { cert, key }`` (PEM strings/Buffers) to serve over HTTPS/WSS.
 * Browsers only expose ``crypto.subtle`` in a secure context, so HTTPS is
 * required for any browser that is not on localhost (e.g. a phone on the LAN).
 */
export function createRelayServer({ publicDir = PUBLIC_DIR, onRelayFrame = null, tls = null } = {}) {
  /** @type {Map<string, Set<{ id: string, ws: import('./ws.js').WebSocketConnection, publicKey: string | null }>>} */
  const rooms = new Map();
  const scheme = tls ? 'https' : 'http';

  const handler = async (req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://localhost');

    if (req.method === 'GET' && reqUrl.pathname === '/health') {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      const lanIps = getLanAddresses();
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(
        JSON.stringify({
          status: 'ok',
          activeRooms: rooms.size,
          lanUrls: lanIps.map((ip) => `${scheme}://${ip}:${port}`),
        })
      );
      return;
    }

    if (req.method !== 'GET') {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Method Not Allowed');
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/shared/crypto.js') {
      try {
        const data = await readFile(path.resolve(__dirname, 'crypto.js'));
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end(data);
      } catch {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Internal Server Error');
      }
      return;
    }

    const relPath = reqUrl.pathname === '/' ? 'index.html' : reqUrl.pathname.replace(/^\/+/, '');
    const resolved = path.resolve(publicDir, relPath);
    if (!resolved.startsWith(publicDir + path.sep) && resolved !== path.join(publicDir, 'index.html')) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }

    try {
      const data = await readFile(resolved);
      const ext = path.extname(resolved).toLowerCase();
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      res.end(data);
    } catch {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
    }
  };

  const server = tls
    ? https.createServer({ cert: tls.cert, key: tls.key }, handler)
    : http.createServer(handler);

  server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => {});
    const reqUrl = new URL(req.url || '/', 'http://localhost');
    if (reqUrl.pathname !== '/ws') {
      socket.destroy();
      return;
    }
    if (!isAllowedOrigin(req.headers)) {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      socket.destroy();
      return;
    }

    const ws = acceptWebSocketUpgrade(req, socket, head);
    if (!ws) return;

    const peerId = randomBytes(6).toString('hex');
    let currentRoom = null;
    let peerRecord = null;

    const leaveRoom = () => {
      if (!currentRoom || !peerRecord) return;
      const members = rooms.get(currentRoom);
      if (members) {
        members.delete(peerRecord);
        for (const other of members) {
          other.ws.sendText(JSON.stringify({ type: 'peer_left', peerId }));
        }
        if (members.size === 0) {
          rooms.delete(currentRoom);
        }
      }
      currentRoom = null;
      peerRecord = null;
    };

    const sendError = (detail) => ws.sendText(JSON.stringify({ type: 'error', detail }));

    const handleMessage = ({ isBinary, data }) => {
      if (onRelayFrame) {
        onRelayFrame({ isBinary, data, room: currentRoom });
      }

      if (isBinary) {
        if (!currentRoom) return;
        const members = rooms.get(currentRoom);
        if (!members) return;
        for (const other of members) {
          if (other.id !== peerId) {
            other.ws.sendBinary(data);
          }
        }
        return;
      }

      const msg = parseSignal(data);
      if (!msg) {
        sendError('Invalid signaling message: expected a JSON object');
        return;
      }

      if (msg.type === 'join') {
        const roomCode = String(msg.room || '')
          .trim()
          .toUpperCase()
          .replace(/[^A-Z0-9_-]/g, '');
        if (!roomCode || roomCode.length > 24) {
          ws.sendText(JSON.stringify({ type: 'error', detail: 'Invalid room code' }));
          return;
        }
        leaveRoom();

        let members = rooms.get(roomCode);
        if (!members) {
          members = new Set();
          rooms.set(roomCode, members);
        }
        if (members.size >= 2) {
          ws.sendText(JSON.stringify({ type: 'error', detail: 'Room already has 2 paired peers' }));
          return;
        }

        currentRoom = roomCode;
        peerRecord = { id: peerId, ws, publicKey: null };
        members.add(peerRecord);

        ws.sendText(
          JSON.stringify({
            type: 'joined',
            room: roomCode,
            peerId,
            peersInRoom: members.size,
          })
        );

        // Notify existing peer and exchange any already-registered public key
        for (const other of members) {
          if (other.id !== peerId) {
            other.ws.sendText(JSON.stringify({ type: 'peer_joined', peerId }));
            if (other.publicKey) {
              ws.sendText(JSON.stringify({ type: 'peer_pubkey', peerId: other.id, publicKey: other.publicKey }));
            }
          }
        }
        return;
      }

      if (msg.type === 'pubkey' && currentRoom && peerRecord) {
        const pub = String(msg.publicKey || '');
        if (!pub || pub.length > 512 || !/^[A-Za-z0-9+/=]+$/.test(pub)) {
          sendError('Invalid public key');
          return;
        }
        peerRecord.publicKey = pub;
        const members = rooms.get(currentRoom);
        if (!members) return;
        for (const other of members) {
          if (other.id !== peerId) {
            other.ws.sendText(JSON.stringify({ type: 'peer_pubkey', peerId, publicKey: pub }));
          }
        }
      }
    };

    ws.on('message', (frame) => {
      // One misbehaving client must never be able to crash the shared relay.
      try {
        handleMessage(frame);
      } catch {
        sendError('Internal relay error');
      }
    });

    ws.on('close', leaveRoom);
    ws.on('error', leaveRoom);
  });

  return { server, rooms };
}
