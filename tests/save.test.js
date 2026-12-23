import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { saveReceivedFile, sanitizeFileName } from '../src/save.js';

test('sanitizeFileName strips paths and refuses dot / empty names', () => {
  assert.equal(sanitizeFileName('report.pdf'), 'report.pdf');
  assert.equal(sanitizeFileName('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFileName('..\\..\\win.ini'), 'win.ini');
  assert.equal(sanitizeFileName('a\u0000b?.txt'), 'a_b_.txt');
  for (const bad of ['', '.', '..', '...', '/', 'dir/', '  ', null, 42]) {
    assert.equal(sanitizeFileName(bad), null, JSON.stringify(bad));
  }
  assert.ok(sanitizeFileName(`${'x'.repeat(500)}.bin`).length <= 200);
});

test('saveReceivedFile never overwrites, refuses unverified data and bad names', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'lvd-save-'));
  try {
    await writeFile(path.join(dir, 'notes.txt'), 'original');
    const p1 = await saveReceivedFile(dir, 'notes.txt', new TextEncoder().encode('new'), true);
    assert.equal(path.basename(p1), 'notes (1).txt');
    assert.equal(await readFile(path.join(dir, 'notes.txt'), 'utf8'), 'original');
    const p2 = await saveReceivedFile(dir, '../notes.txt', new Uint8Array([1]), true);
    assert.equal(path.basename(p2), 'notes (2).txt');

    await assert.rejects(() => saveReceivedFile(dir, '.', new Uint8Array([1]), true), /unusable name/);
    await assert.rejects(() => saveReceivedFile(dir, '..', new Uint8Array([1]), true), /unusable name/);
    await assert.rejects(() => saveReceivedFile(dir, 'evil.bin', new Uint8Array([1]), false), /verification failed/);
    assert.deepEqual((await readdir(dir)).sort(), ['notes (1).txt', 'notes (2).txt', 'notes.txt']);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
