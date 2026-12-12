# PQ Security Browser Encryption Prototype

A TypeScript/React/Vite prototype exploring browser-side encryption and sender authentication for secure file and payload exchange. The design keeps plaintext and private key material on the client while a backend stores and transports only serialized encrypted packages, public keys, signatures, and explicitly non-secret metadata.

## Why this project exists

Conventional upload-and-send workflows often require an intermediary service to receive plaintext before storage or delivery. This prototype explores a different boundary: encrypt the payload in the browser before it leaves the user's device, allow only the intended recipient to decrypt it, and add a separate sender signature so tampering can be detected.

The project is intentionally presented as an engineering prototype. It demonstrates a cryptographic application boundary and integration contracts; it is not a production-ready secure-messaging service or a security certification.

## What it demonstrates

- **Hybrid key establishment:** X25519 combined with ML-KEM-1024.
- **Key derivation:** HKDF-SHA-256 binds the combined shared secret to the versioned protocol profile and payload context.
- **Authenticated encryption:** AES-256-GCM protects the payload and authenticates its package metadata.
- **Separate sender authentication:** ML-DSA-65 signs a canonical serialized encrypted package. Signature verification demonstrates integrity and possession of a signing key; trusted identity binding remains an external directory responsibility.
- **Worker-isolated key handling:** Web Worker operations generate and hold session encryption/signing secrets, while the UI receives public identifiers and operation results through a typed bridge with timeouts and error restoration.
- **Encrypted browser key vault:** The prototype includes a password-based vault and a WebAuthn-PRF integration profile for protecting exported session key material. These are integration foundations, not a substitute for production key custody.
- **Ciphertext-only backend contracts:** Express routes support recipient public-key lookup and encrypted-package storage/retrieval. The server is designed not to receive plaintext, private keys, or shared symmetric keys.
- **Enterprise-oriented boundaries:** Typed contracts cover tenant context, identity/device policy, key lifecycle, rate limiting, replay protection, KMS/BYOK integration points, and redacted audit events. Staging adapters are explicitly test-oriented and are not presented as live enterprise integrations.

### Binary file workflow

The `/encrypt-prototype` page now demonstrates real client-side protection for PDFs and other binary files up to 25 MB. Choose **Encrypt PDF / protect a file** to create a downloadable `.pqs` envelope, or choose **Decrypt `.pqs` / open a protected file** to verify its ML-DSA-65 signature and restore the original file locally. The `.pqs` format uses `PQS1`, version 1, a big-endian header length, canonical JSON routing fields, and raw encrypted bytes. The filename, MIME type, and file size are protected inside the encrypted payload rather than exposed in the header.

The file object is passed to the Web Worker, which performs reading, packing, hybrid encryption, signing, parsing, signature verification, and decryption. The page receives only public key IDs and operation results. The current demo does not make network requests; it uses an offline worker session and real browser `Blob` downloads. The exact user-facing limit is: `This browser prototype supports files up to 25 MB.`

## High-level architecture

```text
┌──────────────────────────────┐
│ React UI                     │
│ File selection, status, UX   │
└──────────────┬───────────────┘
               │ typed postMessage bridge
┌──────────────▼───────────────┐
│ Web Worker                   │
│ Encrypt / decrypt / sign     │
│ Verify / vault operations    │
│ Session secret custody       │
└──────────────┬───────────────┘
               │ serialized package,
               │ public keys, signature,
               │ non-secret metadata
┌──────────────▼───────────────┐
│ Backend and storage contract │
│ Key directory + package API  │
│ Ciphertext-only persistence  │
└──────────────────────────────┘
```

The backend can validate package structure, enforce tenant and key-lifecycle policy, apply size/rate/replay controls, and store encrypted records. It is not part of the decryption boundary: the design does not send the plaintext or private key material to the server.

## Local setup

Requirements: Node.js, pnpm 10.x, and a development environment capable of running TypeScript, Vite, and Express.

```bash
pnpm install --frozen-lockfile
pnpm run build
pnpm run start
```

For development with file watching:

```bash
pnpm dev
```

The main prototype UI is available at `/encrypt-prototype`. Environment names used by the codebase are listed in [`.env.example`](.env.example); keep all real values in deployment or local secret management and never commit them.

## Live demo

A deployed prototype is available at:

**https://pqs-web-browser-0-01.onrender.com**

Availability and configuration of the hosted demo may change. The live deployment should be treated as a demonstration environment, not as a place to send confidential files or production data.

## Repository map

```text
client/src/lib/browserEncryption.ts          Versioned encryption and signature primitives
client/src/lib/encryptionWorker.ts           Worker-side secret custody and operations
client/src/lib/encryptionWorkerClient.ts     UI-to-worker bridge
client/src/lib/keyVault.ts                    Encrypted local vault primitives
client/src/lib/encryptionApplication.ts      Application and transport adapters
client/src/pages/EncryptionPrototypePage.tsx Demonstration UI
server/encryptedPayload.ts                    Ciphertext-only HTTP routes
server/enterpriseSecurity.ts                  Enterprise/staging contracts
server/_core/                                Express application and runtime configuration
drizzle/schema.ts                             Persistence schema boundary
BROWSER_ENCRYPTION_PROTOTYPE.md               Detailed technical specification
```

## Validation commands

```bash
pnpm test
pnpm check
pnpm run build
```

The database schema is included as an integration boundary. Evaluation should use an isolated environment; no production migration or production database access is implied by this repository.

## Scope and security status

This is an experimental prototype implementation. It has not undergone an independent cryptographic review, penetration test, formal threat-model validation, or compliance assessment. Before any production use, the system would require, at minimum:

- independent cryptographic and application-security review;
- authenticated identity and organizational key-directory integration;
- durable key custody with carefully designed rotation and revocation procedures;
- production-grade KMS/HSM/BYOK, OIDC/SAML, audit, replay, and distributed rate-limit integrations;
- browser hardening, CSP and supply-chain review, operational monitoring, and incident-response procedures;
- deployment-specific secret management with no secrets committed to Git.

No fabricated benchmark, customer, institution, protected-value, performance, or compliance claims are made here. The algorithms and architecture described above identify the intended prototype design, not a guarantee of production security.

## License

MIT
