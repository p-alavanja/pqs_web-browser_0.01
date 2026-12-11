# Encryption-only product specification

## Product decision

The application will contain one product: secure file sending with browser-side post-quantum encryption and sender-signature verification.

The blockchain notary product is removed from the application. The unfinished paid SaaS platform is also removed from the application and server entry point. The remaining product is the `/encrypt-prototype` flow and the server contracts required to store and retrieve encrypted packages.

This specification defines the target scope for branch `pqc-browser-prototype`.

## Product purpose

A sender selects a file in the browser. The browser encrypts the file before any package leaves the device. The recipient can later decrypt the package with the matching private key. The server stores only the encrypted package, the public signed envelope, and non-sensitive metadata.

The sender can sign the canonical encrypted package with a separate ML-DSA-65 signing key. The recipient-side flow verifies the signature before decryption. The interface reports whether the package is validly signed, invalidly signed, or unsigned.

The signature proves integrity and possession of the signing key at signing time. A trusted organization or identity directory is required to associate a signer key with a person or tenant.

## Included product scope

### Browser encryption

The browser uses package version 2 with this fixed profile:

- Hybrid key agreement: X25519 plus ML-KEM-1024
- Key derivation: HKDF-SHA-256
- Content encryption and authentication: AES-256-GCM
- Sender signature: ML-DSA-65
- Secret-key execution and session custody: Web Worker
- Optional encrypted browser key vault with password protection and WebAuthn PRF support
- Versioned recipient encryption-key and signer-key lifecycle states

Private encryption and signing keys remain inside the worker-backed application session. The React component receives public identifiers, operation results, signature status, and user-facing errors. Plaintext and private keys are not sent to the server.

### Application flow

The supported flow is:

1. The user selects a file.
2. The worker encrypts the file for the recipient public key.
3. The application serializes the versioned encrypted package.
4. The worker signs the canonical serialized package when signing is requested.
5. The transport stores the serialized ciphertext, signed envelope, and safe metadata.
6. The recipient retrieves the package and optional signed envelope.
7. The worker verifies the signature before decryption.
8. A valid package is decrypted inside the worker.
9. An invalid signature blocks decryption and displays an explicit warning.
10. An unsigned package can be marked as unsigned and is handled according to the selected policy.

### Server API

The retained server API is isolated in `server/encryptedPayload.ts`.

```text
GET  /v1/recipients/:recipientId/encryption-keys/current
POST /v1/encrypted-packages
GET  /v1/encrypted-packages/:packageId
POST /v1/recipients/:recipientId/encryption-keys/rotate
POST /v1/recipients/:recipientId/encryption-keys/:keyId/revoke
```

The key endpoint returns the active public recipient key and its algorithm metadata. It never returns private key material.

The package write endpoint accepts a canonical serialized encrypted package, an optional ML-DSA signed envelope, non-sensitive metadata, and an optional expiry. It validates package structure, package identity, key lifecycle, signature binding, size limits, expiry, and replay state.

The package read endpoint returns the serialized ciphertext, fingerprint, expiry, metadata, and stored signed envelope. The returned envelope must bind exactly to the returned ciphertext.

The server never accepts or stores plaintext, private encryption keys, private signing keys, or shared symmetric keys.

### Staging security contracts

The enterprise security contracts remain as preparation for a controlled staging environment. They include tenant identity claims, device policy, KMS/HSM/BYOK boundaries, distributed rate limiting, replay storage, audit sinks, audit trails, and signing-key lifecycle checks.

`createStagingEnterpriseAdapters()` validates that required staging providers were injected. `createStagingEncryptedPayloadOptions()` composes those providers into the encrypted-payload route configuration.

These factories do not create production secrets or live integrations. A staging deployment must supply real non-production implementations for identity, device, key custody, rate limiting, replay protection, and audit export.

## Removed scope

### Blockchain notary product

Remove the following product behavior from the active application:

- The root route that opens the file anchoring page.
- The `/verify/:txid` route and blockchain verification interface.
- Browser calls to `/api/anchor`.
- Algorand and Falcon anchoring UI and active server registration.
- Blockchain transaction receipts and explorer-link workflows.
- Marketing or product claims about permanent public-chain proof.
- Proof-of-existence dashboards and anchor statistics.

The removed product is not part of the encryption-only user journey. Existing historical blockchain records, if any, are external records and are not modified by this change.

### Paid business platform

Remove the unfinished account and commercial platform surface from the active application:

- Dashboard and admin pages.
- Login, signup, account, and tenant-management screens.
- API-key management and API documentation pages.
- Billing, payments, subscription, and plan pages.
- Usage, audit-log, reporting, and customer-success pages.
- Case-study, institutional, proof-of-reserve, and marketing pages that describe the removed platform.
- tRPC application routing used only by those pages.
- OAuth, Stripe, storage-proxy, webhook, and platform-only route registration.
- Platform-only server routers, billing logic, API-key logic, and related page components.

The retained encrypted-payload API may keep tenant and identity contracts because they are part of the future enterprise security boundary. Those contracts are not presented as an active paid account system.

## Frontend routing

The application exposes one functional route:

```text
/encrypt-prototype
```

The root route and unknown routes redirect to `/encrypt-prototype` so users cannot enter a removed product surface.

The frontend bootstrap must not initialize tRPC, dashboard authentication, subscription queries, or platform navigation. The retained page must initialize only the worker-backed encryption session and the local transport used by the prototype.

## Data handling rules

The browser may hold plaintext while the user selects and encrypts a file. The worker performs encryption, signing, verification, and decryption operations.

The server may store:

- Serialized encrypted packages
- Public recipient-key identifiers
- Public signer envelopes
- Package fingerprints
- Expiry values
- Non-sensitive metadata
- Redacted audit events

The server must not store or log:

- Plaintext file content
- Private recipient keys
- Private signer keys
- Derived symmetric keys
- Unredacted ciphertext in audit records
- Passwords, vault secrets, or WebAuthn PRF output

## Security requirements

The implementation must preserve these behaviors:

- Unsupported package versions and algorithm identifiers are rejected.
- Wrong recipient keys fail with typed cryptographic errors.
- Modified ciphertext fails AES-GCM authentication.
- Modified signed envelopes return an invalid signature status.
- Invalid signatures prevent decryption in the receive helper.
- Unknown signer-key status returns `503` for new signed submissions.
- Rotated or revoked signer keys return `409` for new signed submissions.
- Missing active recipient keys return `503`.
- Identity and device policy failures return `403`.
- Rate-limit failures return `429`.
- Replay and duplicate submissions return `409`.
- Tenant context mismatches are rejected before key lookup or package access.
- Audit events contain redacted references and no sensitive payload values.

## Acceptance criteria

The change is complete when all of the following are true:

1. `/encrypt-prototype` opens directly and is the only product route.
2. `/` redirects to `/encrypt-prototype`.
3. No active client route renders the blockchain notary, verification, dashboard, billing, API-key, login, signup, or admin product.
4. The frontend no longer initializes tRPC or platform authentication for the retained flow.
5. The server entry point registers the encrypted-payload API and static/Vite serving only.
6. The secure file-sending demo can encrypt, sign, store, retrieve, verify, and decrypt through the existing worker-backed application helpers.
7. Invalid signatures are visible and block decryption.
8. The focused encryption and enterprise tests pass.
9. The production build passes.
10. Protected historical blockchain records are not changed, and no blockchain transaction is submitted.
11. No production database migration is applied.

## Non-goals

This release does not provide a paid subscription service, customer billing, public blockchain notarization, legal notarization, organizational identity proof, production SSO, production KMS/HSM custody, or a public multi-tenant SaaS deployment.

The HTTP adapter and enterprise contracts are preparation for controlled staging. They do not claim that a production network, identity provider, KMS, Redis service, or SIEM has been connected.

## Test plan

Run the focused suites first:

```bash
pnpm vitest run \
  client/src/lib/browserEncryption.test.ts \
  client/src/lib/encryptionApplication.test.ts \
  client/src/lib/encryptionWorker.test.ts \
  client/src/lib/keyVault.test.ts \
  server/encryptedPayload.test.ts \
  server/enterpriseSecurity.test.ts
```

Then run the production build:

```bash
pnpm build
```

The test evidence must include successful coverage for the complete send-to-receive path, invalid signature blocking, wrong-key rejection, replay rejection, tenant isolation, device policy enforcement, signer lifecycle, recipient-key lifecycle, rate limiting, and audit redaction.

## Implementation boundary

The retained product is a secure file-sending prototype. Its next engineering milestone is controlled staging with a real non-production identity provider, device policy, distributed replay and rate-limit store, non-production KMS/BYOK custody, and append-only audit export. Independent security and cryptographic review must happen before production enterprise claims.
