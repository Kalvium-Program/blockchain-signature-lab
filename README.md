# Signature Lab · Registrar's Desk

Browser-only starter for **Sign and Verify Digital Messages** (Blockchain and Cryptocurrencies, Module 1). Generate a practice key pair, sign a certificate message, verify it with only the public key, then change one character and verify again.

## Open the lab

Use the [hosted lab](https://kalvium-program.github.io/blockchain-signature-lab/). You need no account or wallet, and you don't edit any code.

**Offline:** click **Code → Download ZIP**, extract it, and open `index.html` in a current browser. Everything runs locally in plain JavaScript.

## How it works

- **Keys:** a random 256-bit private key; the public key is the compressed secp256k1 point (33 bytes, starts `02`/`03`). These are the same keys Bitcoin uses.
- **Sign:** ECDSA over the SHA-256 hash of the message text (UTF-8). The nonce is deterministic (RFC 6979), so signing the same message with the same key gives the same signature. The signature is `r ‖ s`, 64 bytes, shown as 128 hex digits.
- **Verify:** uses only the message, the public key and the signature.

This is a teaching tool. Bitcoin signs transaction data (and its `signmessage` adds a prefix and a different encoding), but the maths is the same.

**Practice keys only.** Never type a real private key or recovery phrase into any website. Nothing is saved when you reload, so take each screenshot before you switch tasks.
