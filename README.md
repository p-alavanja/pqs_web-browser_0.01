# PQ Security Browser Encryption Prototype

A standalone proof-of-concept for browser-side post-quantum secure file sending. The repository intentionally excludes the former blockchain notary, commercial SaaS, billing, dashboard, and administrative product surfaces.

## What this prototype demonstrates

- Hybrid recipient key establishment: **X25519 + ML-KEM-1024**.
- Key derivation with **HKDF-SHA-256**.
- Authenticated encryption with **AES-256-GCM**.
- Separate sender signatures with **ML-DSA-65**.
- Web Worker isolation for cryptographic execution and session key custody.
- An encrypted browser key vault using PBKDF2-SHA-256 / AES-256-GCM and an explicit WebAuthn-PRF integration profile.
- A ciphertext-only Express API for recipient public-key lookup and encrypted-package storage/retrieval.
- Typed staging contracts for identity claims, device policy, rate limiting, replay protection, KMS/BYOK boundaries, and redacted audit events.

The server receives serialized ciphertext, public keys, signatures, and non-secret metadata only. It must never receive plaintext, private keys, or shared symmetric keys.

## Local development

```bash
pnpm install
pnpm dev
```

The application opens at `/` and `/encrypt-prototype`. The default development server uses port 3000, or the first available port after it.

## Validation

```bash
pnpm test
pnpm check
pnpm build
```

The database schema is included as an integration boundary for `encryptedPackages` and `encryptionKeyVersions`. No migration is applied automatically, and this repository must never be pointed at a production database during evaluation.

## Main directories

```text
client/src/lib/browserEncryption.ts       Cryptographic package and signature primitives
client/src/lib/encryptionWorker.ts        Worker-side secret custody and operations
client/src/lib/encryptionWorkerClient.ts  UI-to-worker bridge
client/src/lib/keyVault.ts                 Encrypted local vault primitives
client/src/lib/encryptionApplication.ts   Application and transport adapters
client/src/pages/EncryptionPrototypePage.tsx  Demonstration UI
server/encryptedPayload.ts                Ciphertext-only REST routes
server/enterpriseSecurity.ts              Enterprise/staging security contracts
drizzle/schema.ts                         Minimal persistence schema
BROWSER_ENCRYPTION_PROTOTYPE.md           Detailed technical specification
```

## Scope and limitations

This is a prototype foundation, not a production secure-messaging service or an independent security certification. Production use still requires authenticated identity binding, durable key custody, key rotation and revocation operations, shared replay/rate-limit storage, a real OIDC/SAML integration, KMS/HSM or BYOK integration, CSP and supply-chain review, operational monitoring, and an independent cryptographic/security audit.

No blockchain anchoring, Algorand transaction, paid subscription, billing flow, customer dashboard, or admin platform is part of this repository.
