#!/usr/bin/env node
/**
 * CLI entrypoint for LAN Vault Drop server and peer file transfer.
 */

import { randomBytes } from 'node:crypto';
import { mkdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';

import { VaultPeerClient } from './client.js';
import { saveReceivedFile } from './save.js';
import { createRelayServer, getLanAddresses } from './server.js';

function printUsage() {
  console.log(`Usage:
  lan-vault-drop serve [--port 8787] [--host 0.0.0.0] [--cert cert.pem --key key.pem]
  lan-vault-drop send --url ws://127.0.0.1:8787/ws --room ROOM12 --file /path/to/file [--insecure-skip-sas]
  lan-vault-drop receive --url ws://127.0.0.1:8787/ws --room ROOM12 [--out ./received_files] [--insecure-skip-sas]

Safety Code (SAS): after pairing, both sides print the same XXXX-XXXX-XXXX code.
In a terminal you are asked to confirm it matches the other device before anything
is sent (send) or saved (receive). Without a terminal (scripts, CI) you must pass
--insecure-skip-sas, which disables MITM protection for that run.`);
}

/**
 * Ask the user whether the Safety Code matches the other device.
 * @param {string} code
 * @returns {Promise<boolean>}
 */
async function askSasMatches(code) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = await rl.question(`Does the other device show Safety Code ${code}? [y/N] `);
    return /^y(es)?$/i.test(answer.trim());
  } finally {
    rl.close();
  }
}

/**
 * Decide how SAS confirmation works for this run; exits early if it cannot be done safely.
 * @param {Record<string, string>} flags
 * @returns {'prompt' | 'skip'}
 */
function sasMode(flags) {
  if (flags['insecure-skip-sas'] === 'true') {
    console.warn('WARNING: --insecure-skip-sas given; Safety Code is NOT verified (no MITM protection).');
    return 'skip';
  }
  if (!process.stdin.isTTY) {
    throw new Error(
      'Safety Code confirmation needs an interactive terminal. ' +
        'Run in a terminal, or pass --insecure-skip-sas to explicitly accept the MITM risk.'
    );
  }
  return 'prompt';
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
    if (Boolean(flags.cert) !== Boolean(flags.key)) {
      throw new Error('--cert and --key must be given together');
    }
    const tls = flags.cert ? { cert: await readFile(flags.cert), key: await readFile(flags.key) } : null;
    const scheme = tls ? 'https' : 'http';
    const { server } = createRelayServer({ tls });
    server.listen(port, host, () => {
      const sampleRoom = randomBytes(3).toString('hex').toUpperCase();
      console.log(`LAN Vault Drop relay listening on ${scheme}://127.0.0.1:${port}`);
      for (const ip of getLanAddresses()) {
        console.log(`LAN Pairing URL: ${scheme}://${ip}:${port}/?room=${sampleRoom}`);
      }
      if (!tls) {
        console.log(
          'Note: browsers only allow Web Crypto on https:// or localhost. For phones/other devices, ' +
            'restart with --cert/--key (see README).'
        );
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

    const mode = sasMode(flags);
    const bytes = new Uint8Array(await readFile(filePath));
    const peer = new VaultPeerClient(url, room);
    peer.on('error', (err) => console.warn(`Warning: ${err.message}`));
    const pairedP = new Promise((resolve) => peer.once('paired', resolve));
    await peer.connect();
    console.log(`Joined room ${room}. Waiting for receiving peer...`);

    const { sasFingerprint } = await pairedP;
    console.log(`Paired! Safety Code: ${sasFingerprint}`);
    if (mode === 'prompt' && !(await askSasMatches(sasFingerprint))) {
      peer.close();
      throw new Error('Safety Code not confirmed; nothing was sent.');
    }
    peer.confirmSas(sasFingerprint);
    try {
      const result = await peer.sendFile(path.basename(filePath), bytes);
      console.log('Transfer complete:', JSON.stringify(result));
    } finally {
      peer.close();
    }
    return;
  }

  if (command === 'receive') {
    const url = flags.url || 'ws://127.0.0.1:8787/ws';
    const room = flags.room;
    const outDir = flags.out || './received_files';
    if (!room) {
      throw new Error('--room is required for receive');
    }

    const mode = sasMode(flags);
    await mkdir(outDir, { recursive: true });
    const peer = new VaultPeerClient(url, room);

    // Items received before the Safety Code is confirmed are held in memory and only
    // printed/saved after confirmation; they are discarded if the user rejects the code.
    let held = [];
    let sessionConfirmed = false;
    const handle = async (item) => {
      if (item.kind === 'clipboard') {
        console.log(`[CLIPBOARD] ${item.text}`);
        return;
      }
      try {
        const dest = await saveReceivedFile(outDir, item.fileName, item.bytes, item.verified);
        console.log(`Saved ${dest} (sha256=${item.sha256}, verified=${item.verified})`);
      } catch (err) {
        console.error(`Not saved: ${err.message}`);
      }
    };
    const accept = (item) => {
      if (sessionConfirmed) handle(item);
      else held.push(item);
    };

    peer.on('error', (err) => console.warn(`Warning: ${err.message}`));
    peer.on('peer_left', () => {
      sessionConfirmed = false;
      held = [];
      console.log('Peer left; waiting for a new peer...');
    });
    const onPaired = async ({ sasFingerprint, sessionId }) => {
      sessionConfirmed = false;
      held = [];
      console.log(`Paired! Safety Code: ${sasFingerprint}`);
      const ok = mode === 'skip' || (await askSasMatches(sasFingerprint));
      if (peer.sessionId !== sessionId) return; // a newer pairing replaced this one
      if (!ok) {
        console.error('Safety Code rejected; discarding received data and disconnecting.');
        held = [];
        peer.close();
        process.exitCode = 1;
        return;
      }
      peer.confirmSas(sasFingerprint);
      sessionConfirmed = true;
      const queued = held;
      held = [];
      for (const item of queued) await handle(item);
    };
    peer.on('paired', (info) => {
      onPaired(info).catch((err) => console.error(`Pairing error: ${err.message}`));
    });
    peer.on('clipboard', ({ text }) => accept({ kind: 'clipboard', text }));
    peer.on('file_received', ({ fileName, bytes, sha256, verified }) =>
      accept({ kind: 'file', fileName, bytes, sha256, verified })
    );

    await peer.connect();
    console.log(`Listening in room ${room}...`);
    return;
  }

  printUsage();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
