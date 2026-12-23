/**
 * Safe persistence of received files: sanitized names, no overwrites, verified data only.
 */

import { open } from 'node:fs/promises';
import path from 'node:path';

const MAX_NAME_LENGTH = 200;

/**
 * Reduce an untrusted, peer-supplied file name to a single safe path component.
 * Returns null when nothing usable is left (empty, '.', '..', only dots).
 * @param {unknown} name
 * @returns {string | null}
 */
export function sanitizeFileName(name) {
  if (typeof name !== 'string') return null;
  // Treat both separators as path separators and keep only the last component
  const last = name.replace(/\\/g, '/').split('/').pop() || '';
  let clean = last
    .replace(/[\u0000-\u001f\u007f<>:"|?*]/g, '_')
    .trim();
  if (!clean || /^\.+$/.test(clean)) return null;
  if (clean.length > MAX_NAME_LENGTH) {
    const ext = path.extname(clean).slice(0, 20);
    clean = clean.slice(0, MAX_NAME_LENGTH - ext.length) + ext;
  }
  return clean;
}

/**
 * Write a received file into ``outDir`` without ever overwriting an existing file.
 * If ``name`` exists, ``name (1).ext``, ``name (2).ext`` ... are tried.
 * @param {string} outDir
 * @param {string} fileName untrusted name from the peer
 * @param {Uint8Array} bytes
 * @param {boolean} verified SHA-256 verification result; unverified data is refused
 * @returns {Promise<string>} path written
 */
export async function saveReceivedFile(outDir, fileName, bytes, verified) {
  if (!verified) {
    throw new Error(`Refusing to save "${fileName}": SHA-256 verification failed`);
  }
  const safeName = sanitizeFileName(fileName);
  if (!safeName) {
    throw new Error(`Refusing to save file with unusable name ${JSON.stringify(fileName)}`);
  }
  const ext = path.extname(safeName);
  const stem = ext ? safeName.slice(0, -ext.length) : safeName;

  for (let n = 0; n < 10000; n += 1) {
    const candidate = path.join(outDir, n === 0 ? safeName : `${stem} (${n})${ext}`);
    let handle;
    try {
      handle = await open(candidate, 'wx');
    } catch (err) {
      if (err.code === 'EEXIST') continue;
      throw err;
    }
    try {
      await handle.writeFile(bytes);
    } finally {
      await handle.close();
    }
    return candidate;
  }
  throw new Error(`Could not find a free file name for "${safeName}" in ${outDir}`);
}
