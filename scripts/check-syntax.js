#!/usr/bin/env node
/**
 * Syntax-only check: runs `node --check` on every JS file in src/, public/, tests/, scripts/.
 * (`node --check a.js b.js` only checks the FIRST file, so each file is checked separately.)
 * This is NOT a linter: it catches parse errors only, not style or logic issues.
 */

import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const files = ['src', 'public', 'tests', 'scripts'].flatMap((dir) =>
  readdirSync(path.join(root, dir))
    .filter((name) => name.endsWith('.js'))
    .map((name) => path.join(dir, name))
);

let failed = 0;
for (const file of files) {
  const res = spawnSync(process.execPath, ['--check', path.join(root, file)], { stdio: 'inherit' });
  if (res.status !== 0) failed += 1;
}
console.log(`Syntax check: ${files.length - failed}/${files.length} files OK`);
process.exitCode = failed ? 1 : 0;
