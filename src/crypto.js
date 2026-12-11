/**
 * Shared E2EE cryptography module (Web Crypto API: ECDH P-256 + HKDF-SHA-256 + AES-256-GCM).
 * Runs identically in Node.js >=22 and modern browsers with zero third-party dependencies.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const CHUNK_SIZE_BYTES = 64 * 1024; // 64 KiB encrypted streaming chunks

/**
 * Convert Uint8Array to base64 string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function toBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Convert base64 string to Uint8Array.
 * @param {string} b64
 * @returns {Uint8Array}
 */
export function fromBase64(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Compute SHA-256 hex digest using Web Crypto SubtleCrypto.
 * @param {Uint8Array} bytes
 * @returns {Promise<string>}
 */
export async function sha256Hex(bytes) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Generate ephemeral ECDH P-256 keypair and export SPKI public key as base64.
 */
export async function generateECDHKeyPair() {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const spki = await globalThis.crypto.subtle.exportKey('spki', pair.publicKey);
  return {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyB64: toBase64(new Uint8Array(spki)),
  };
}

/**
 * Derive AES-256-GCM session key and deterministic 12-char SAS safety fingerprint.
 * @param {CryptoKey} privateKey
 * @param {string} localPublicKeyB64
 * @param {string} peerPublicKeyB64
 * @param {string} roomCode
 */
export async function deriveSessionKeys(privateKey, localPublicKeyB64, peerPublicKeyB64, roomCode) {
  const peerSpki = fromBase64(peerPublicKeyB64);
  const peerPublicKey = await globalThis.crypto.subtle.importKey(
    'spki',
    peerSpki,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const sharedBits = await globalThis.crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerPublicKey },
    privateKey,
    256
  );

  const hkdfBase = await globalThis.crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, [
    'deriveKey',
    'deriveBits',
  ]);

  const salt = textEncoder.encode(`lan-vault-drop:${roomCode}`);
  const aesKey = await globalThis.crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: textEncoder.encode('aes-256-gcm-session'),
    },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  // Sort public keys lexically so both peers compute the exact same Safety Code
  const orderedKeys = [localPublicKeyB64, peerPublicKeyB64].sort().join('|');
  const sasRaw = await globalThis.crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: textEncoder.encode(`sas:${orderedKeys}`),
    },
    hkdfBase,
    48
  );
  const hex = Array.from(new Uint8Array(sasRaw))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join('');
  const sasFingerprint = `${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}`;

  return { aesKey, sasFingerprint };
}

/**
 * Encrypt a binary payload with AES-256-GCM and bind sequence number via AAD.
 * Wire layout: [seq: 4B uint32BE][iv: 12B][ciphertext+tag]
 * @param {CryptoKey} aesKey
 * @param {number} seq
 * @param {Uint8Array} plaintext
 * @returns {Promise<Uint8Array>}
 */
export async function encryptEnvelope(aesKey, seq, plaintext) {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const aad = new Uint8Array(4);
  new DataView(aad.buffer).setUint32(0, seq, false);

  const encrypted = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    plaintext
  );
  const cipherBytes = new Uint8Array(encrypted);
  const packet = new Uint8Array(16 + cipherBytes.length);
  packet.set(aad, 0);
  packet.set(iv, 4);
  packet.set(cipherBytes, 16);
  return packet;
}

/**
 * Decrypt and authenticate a binary envelope, returning sequence number and plaintext.
 * @param {CryptoKey} aesKey
 * @param {Uint8Array} packet
 * @returns {Promise<{ seq: number, plaintext: Uint8Array }>}
 */
export async function decryptEnvelope(aesKey, packet) {
  if (packet.length < 32) {
    throw new Error('Encrypted envelope too short');
  }
  const aad = packet.subarray(0, 4);
  const seq = new DataView(aad.buffer, aad.byteOffset, 4).getUint32(0, false);
  const iv = packet.subarray(4, 16);
  const cipherBytes = packet.subarray(16);

  const decrypted = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    cipherBytes
  );
  return { seq, plaintext: new Uint8Array(decrypted) };
}

/**
 * Encode a structured JSON message (clipboard, file_start, file_end, ack) into bytes.
 */
export function encodeControlMessage(obj) {
  const jsonBytes = textEncoder.encode(JSON.stringify(obj));
  const out = new Uint8Array(1 + jsonBytes.length);
  out[0] = 0x01; // Envelope type: JSON control/clipboard
  out.set(jsonBytes, 1);
  return out;
}

/**
 * Wrap a raw file chunk into binary envelope payload.
 */
export function encodeChunkPayload(chunkBytes) {
  const out = new Uint8Array(1 + chunkBytes.length);
  out[0] = 0x02; // Envelope type: Binary file chunk
  out.set(chunkBytes, 1);
  return out;
}

/**
 * Decode inner decrypted payload into either control JSON or binary chunk.
 * @param {Uint8Array} plaintext
 */
export function decodeInnerPayload(plaintext) {
  if (plaintext.length < 1) {
    throw new Error('Empty inner payload');
  }
  const kind = plaintext[0];
  const body = plaintext.subarray(1);
  if (kind === 0x01) {
    return { kind: 'control', message: JSON.parse(textDecoder.decode(body)) };
  }
  if (kind === 0x02) {
    return { kind: 'chunk', bytes: body };
  }
  throw new Error(`Unknown inner envelope kind: ${kind}`);
}
