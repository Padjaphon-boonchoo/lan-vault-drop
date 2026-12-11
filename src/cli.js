#!/usr/bin/env node
/**
 * CLI entrypoint for LAN Vault Drop server and peer file transfer.
 */

import { randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

import { VaultPeerClient } from './client.js';
import { createRelayServer, getLanAddresses } from './server.js';

function printUsage() {
  console.log(`Usage:
  lan-vault-drop serve [--port 8787] [--host 0.0.0.0]
  lan-vault-drop send --url ws://127.0.0.1:8787/ws --room ROOM12 --file /path/to/file
  lan-vault-drop receive --url ws://127.0.0.1:8787/ws --room ROOM12 [--out ./received_files]`);
}

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i].startsWith('--')) {
      const key = argv[i].slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = 'true';
      }
    }
  }
  return flags;
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  const flags = parseFlags(rest);

  if (!command || command === 'help' || command === '--help') {
    printUsage();
    return;
  }

  if (command === 'serve') {
    const port = Number(flags.port || 8787);
    const host = flags.host || '0.0.0.0';
    const { server } = createRelayServer();
    server.listen(port, host, () => {
      const sampleRoom = randomBytes(3).toString('hex').toUpperCase();
      console.log(`LAN Vault Drop relay listening on http://127.0.0.1:${port}`);
      for (const ip of getLanAddresses()) {
        console.log(`LAN Pairing URL: http://${ip}:${port}/?room=${sampleRoom}`);
      }
    });
    return;
  }

  if (command === 'send') {
    const url = flags.url || 'ws://127.0.0.1:8787/ws';
    const room = flags.room;
    const filePath = flags.file;
    if (!room || !filePath) {
      throw new Error('--room and --file are required for send');
    }

    const bytes = new Uint8Array(await readFile(filePath));
    const peer = new VaultPeerClient(url, room);
    await peer.connect();
    console.log(`Joined room ${room}. Waiting for receiving peer...`);

    await new Promise((resolve) => peer.once('paired', resolve));
    console.log(`Paired! Safety Fingerprint: ${peer.sasFingerprint}`);
    const result = await peer.sendFile(path.basename(filePath), bytes);
    console.log('Transfer complete:', JSON.stringify(result));
    peer.close();
    return;
  }

  if (command === 'receive') {
    const url = flags.url || 'ws://127.0.0.1:8787/ws';
    const room = flags.room;
    const outDir = flags.out || './received_files';
    if (!room) {
      throw new Error('--room is required for receive');
    }

    await mkdir(outDir, { recursive: true });
    const peer = new VaultPeerClient(url, room);
    await peer.connect();
    console.log(`Listening in room ${room}...`);

    peer.on('paired', ({ sasFingerprint }) => {
      console.log(`Paired! Safety Fingerprint: ${sasFingerprint}`);
    });
    peer.on('clipboard', ({ text }) => {
      console.log(`[CLIPBOARD] ${text}`);
    });
    peer.on('file_received', async ({ fileName, bytes, sha256, verified }) => {
      const safeName = path.basename(fileName);
      const dest = path.join(outDir, safeName);
      await writeFile(dest, bytes);
      console.log(`Saved ${dest} (sha256=${sha256}, verified=${verified})`);
    });
    return;
  }

  printUsage();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
