# LAN Vault Drop

Zero-dependency **End-to-End Encrypted (E2EE) LAN File & Clipboard Transfer** built in pure JavaScript (Node.js ESM + Browser Web Crypto API + custom RFC 6455 WebSocket relay).

[![CI](https://github.com/Padjaphon-boonchoo/lan-vault-drop/actions/workflows/ci.yml/badge.svg)](https://github.com/Padjaphon-boonchoo/lan-vault-drop/actions/workflows/ci.yml)

## Why Zero-Cloud E2EE Matters

- **Custom RFC 6455 WebSocket Server (`src/ws.js`)**: Implements HTTP upgrade handshake, masked/unmasked framing (7-bit, 16-bit, and 64-bit payload lengths), Ping/Pong, and fragmented frame reassembly with **zero npm dependencies**.
- **End-to-End Encryption (`src/crypto.js`)**: Both Browser (`window.crypto.subtle`) and Node.js CLI peers derive ephemeral **ECDH P-256 + HKDF-SHA-256** session keys and encrypt every 64 KiB file chunk and clipboard snippet with **AES-256-GCM**. Each direction has its own key, both public keys are bound into the HKDF info (so envelopes from an earlier pairing never decrypt), and the packet sequence number is bound via AAD to reject replayed or reordered packets.
- **Relay that never sees plaintext + SAS Verification (`src/server.js`)**: The relay enforces 1-to-1 room pairing (max 2 peers) and never sees plaintext files or private keys. The ECDH exchange itself is **not authenticated**, so both peers show a **Safety Code** (`XXXX-XXXX-XXXX`) that the users must compare. Sending stays disabled until the code is confirmed.

## Security Model (read this)

- **Room codes are not secrets.** They only pick which two peers meet on the relay. Anyone on the LAN who can guess or see a room code can try to join it.
- **The Safety Code is what protects you from a man-in-the-middle.** Whoever runs the relay (or anyone on the network path when not using HTTPS) could swap public keys. If that happens, the two devices show **different** Safety Codes. Always compare the code on both screens before confirming:
  - Browser: click **Codes match** (or **Different** to disconnect). File and clipboard sending stay disabled until you confirm.
  - CLI: you are asked `Does the other device show Safety Code XXXX-XXXX-XXXX? [y/N]`. `send` sends nothing and `receive` saves or prints nothing until you answer `y`.
  - In scripts (no terminal) the CLI refuses to run unless you pass `--insecure-skip-sas`. This flag turns off MITM protection for that run, so only use it on a network you trust.
- The relay only accepts browser WebSocket connections whose `Origin` matches its own host, so other websites cannot join rooms from your browser.
- Received files are only saved when their SHA-256 matches. Names are reduced to a single safe file name, and existing files are never overwritten (`name (1).ext` is used instead).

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
    Note over A,B: Both derive per-direction AES-256-GCM keys & the same Safety Code
    Note over A,B: Users compare the Safety Code and confirm on both devices
    A->>S: Binary [seq=1 | 12B IV | AES-GCM(file_start + SHA-256)]
    S-->>B: Relays opaque ciphertext
    B-->>A: Encrypted file_start_ack
    A->>S: Binary [seq=2..N | 12B IV | AES-GCM(64 KiB chunks)]
    S-->>B: Relays opaque ciphertext
    B-->>A: Encrypted chunk_ack + SHA-256 transfer_ack
```

## Quickstart

### Same computer (HTTP is fine on localhost)

```zsh
# Start the relay & web UI (no npm install required)
npm start
# Open http://127.0.0.1:8787 in two browser tabs/windows, join the same room,
# compare the Safety Code, click "Codes match" on both.

# Or transfer via CLI between two terminals (each asks you to confirm the Safety Code):
node src/cli.js receive --url ws://127.0.0.1:8787/ws --room VAULT9 --out ./received_files
node src/cli.js send --url ws://127.0.0.1:8787/ws --room VAULT9 --file ./secret.pdf
```

### Phone or another device on the LAN (HTTPS required)

Browsers only expose Web Crypto (`crypto.subtle`) in a **secure context**: `https://` or `http://localhost`.
Opening `http://<LAN-IP>:8787` on a phone **will not work**. The page shows a "Secure connection required"
message. Serve over HTTPS with your own certificate instead:

```zsh
# Option A: mkcert (trusted locally after `mkcert -install`; install the mkcert root CA on the phone too)
mkcert 192.168.1.23 localhost 127.0.0.1        # use your Mac's LAN IP
node src/cli.js serve --cert ./192.168.1.23+2.pem --key ./192.168.1.23+2-key.pem

# Option B: plain self-signed certificate with OpenSSL (the phone will show a warning you must accept)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
  -subj "/CN=lan-vault-drop" -addext "subjectAltName=IP:192.168.1.23,DNS:localhost" \
  -keyout key.pem -out cert.pem
node src/cli.js serve --cert cert.pem --key key.pem
```

Then open the printed `https://<LAN-IP>:8787/?room=...` URL on the phone. Keep private keys out of git.

The Node CLI does not trust a self-signed certificate by default. Point it at your certificate:

```zsh
NODE_EXTRA_CA_CERTS=./cert.pem node src/cli.js send --url wss://192.168.1.23:8787/ws --room VAULT9 --file ./a.pdf
```

## Verification

```zsh
npm run lint   # syntax check only: runs `node --check` on every JS file (no style/lint rules)
npm test       # node:test unit, protocol, relay and CLI end-to-end tests
```
