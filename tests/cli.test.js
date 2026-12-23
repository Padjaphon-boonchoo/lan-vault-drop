import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { createRelayServer } from '../src/server.js';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'cli.js');

function run(args) {
  const child = spawn(process.execPath, [CLI, ...args], { stdio: ['pipe', 'pipe', 'pipe'] });
  child.out = '';
  child.stdout.on('data', (c) => (child.out += c));
  child.stderr.on('data', (c) => (child.out += c));
  child.done = new Promise((resolve) => child.on('exit', (code) => resolve(code)));
  return child;
}

async function until(pred, timeoutMs = 8000) {
  const start = Date.now();
  while (!(await pred())) {
    if (Date.now() - start > timeoutMs) throw new Error('condition not met in time');
    await new Promise((r) => setTimeout(r, 25));
  }
}

test('CLI refuses to run without a terminal unless --insecure-skip-sas is given', async () => {
  const child = run(['receive', '--room', 'NOTTY1', '--url', 'ws://127.0.0.1:9/ws']);
  child.stdin.end();
  assert.equal(await child.done, 1);
  assert.match(child.out, /--insecure-skip-sas/);
});

test('CLI send/receive end to end saves without overwriting existing files', async () => {
  const { server } = createRelayServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `ws://127.0.0.1:${server.address().port}/ws`;
  const dir = await mkdtemp(path.join(os.tmpdir(), 'lvd-cli-'));
  const outDir = path.join(dir, 'out');
  const src = path.join(dir, 'hello.txt');
  await writeFile(src, 'hello from sender');
  const receiver = run(['receive', '--url', url, '--room', 'CLI1', '--out', outDir, '--insecure-skip-sas']);
  try {
    await until(() => receiver.out.includes('Listening in room'));
    for (let i = 0; i < 2; i += 1) {
      const sender = run(['send', '--url', url, '--room', 'CLI1', '--file', src, '--insecure-skip-sas']);
      assert.equal(await sender.done, 0, sender.out);
      assert.match(sender.out, /"verified":true/);
    }
    await until(async () => (await readdir(outDir).catch(() => [])).length === 2);
    assert.deepEqual((await readdir(outDir)).sort(), ['hello (1).txt', 'hello.txt']);
    assert.equal(await readFile(path.join(outDir, 'hello.txt'), 'utf8'), 'hello from sender');
    assert.equal(receiver.exitCode, null, 'receiver must still be running');
  } finally {
    receiver.kill();
    await receiver.done;
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});
