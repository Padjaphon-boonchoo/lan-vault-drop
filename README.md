# LAN Vault Drop

Zero-dependency **End-to-End Encrypted (E2EE) LAN File & Clipboard Transfer** built in pure JavaScript (Node.js ESM + Browser Web Crypto API + custom RFC 6455 WebSocket relay).

[![CI](https://github.com/Padjaphon-boonchoo/lan-vault-drop/actions/workflows/ci.yml/badge.svg)](https://github.com/Padjaphon-boonchoo/lan-vault-drop/actions/workflows/ci.yml)

## Why Zero-Cloud E2EE Matters

- **Custom RFC 6455 WebSocket Server (`src/ws.js`)**: Implements HTTP upgrade handshake, masked/unmasked framing (7-bit, 16-bit, and 64-bit payload lengths), Ping/Pong, and fragmented frame reassembly with **zero npm dependencies**.
- **True End-to-End Encryption (`src/crypto.js`)**: Both Browser (`window.crypto.subtle`) and Node.js CLI peers derive ephemeral **ECDH P-256 + HKDF-SHA-256** session keys and encrypt every 64 KiB file chunk and clipboard snippet with **AES-256-GCM**, binding packet sequence numbers via AAD to block replay/reordering attacks.
- **Zero-Knowledge Relay + SAS Verification (`src/server.js`)**: The relay server enforces 1-to-1 room pairing (max 2 peers), never observes plaintext files or private keys, and peers display a deterministic **Safety Fingerprint** (`XXXX-XXXX-XXXX`) to detect MITM tampering.

## Protocol Flow

```mermaid
sequenceDiagram
    participant A as Peer A (Mac Browser / CLI)
    participant S as Zero-Knowledge WS Relay
    participant B as Peer B (Phone / Peer CLI)
    A->>S: join(room) + ECDH P-256 pubkeyA
    B->>S: join(room) + ECDH P-256 pubkeyB
    S-->>A: pubkeyB
    S-->>B: pubkeyA
    Note over A,B: Both derive identical AES-256-GCM key & SAS Fingerprint
    A->>S: Binary [seq=1 | 12B IV | AES-GCM(file_start + SHA-256)]
    S-->>B: Relays opaque ciphertext
    A->>S: Binary [seq=2..N | 12B IV | AES-GCM(64 KiB chunks)]
    S-->>B: Relays opaque ciphertext
    B-->>A: Encrypted chunk_ack + SHA-256 transfer_ack
```

## Quickstart

```zsh
# 1. Start the LAN relay & web UI (no npm install required)
npm start

# 2. Open http://127.0.0.1:8787 on Mac and the printed LAN URL on your phone
#    Or transfer via CLI between two terminals:
node src/cli.js receive --url ws://127.0.0.1:8787/ws --room VAULT9 --out ./received_files
node src/cli.js send --url ws://127.0.0.1:8787/ws --room VAULT9 --file ./secret.pdf
```

## Verification

```zsh
npm run lint
npm test
```
