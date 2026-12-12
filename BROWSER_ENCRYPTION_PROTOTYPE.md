## Browser PQC encryption foundation

The browser package is version 2 and uses the hybrid profile `X25519 + ML-KEM-1024`, `HKDF-SHA-256`, and `AES-256-GCM`. The serialized package is canonical JSON with explicit type, version, algorithm identifiers, recipient key ID, payload ID, metadata, nonce, KEM ciphertext, ephemeral X25519 public key, and authenticated ciphertext. Unsupported profiles, downgrade attempts, malformed packages, wrong recipients, tampering, and size violations are rejected explicitly.

## Binary file envelope (`.pqs`)

The file workflow uses a binary envelope rather than serializing the file as JSON:

```text
[PQS1 magic: 4 bytes]
[format version: 1 byte, value 1]
[header length: uint32 big-endian]
[canonical UTF-8 JSON header]
[raw AES-GCM ciphertext payload]
```

The header contains only cryptographic routing and verification fields: payload ID, recipient key ID, algorithm profile, KEM ciphertext, ephemeral X25519 public key, nonce, signer key ID/public key, and ML-DSA-65 signature. File name, MIME type, and file size are packed into the encrypted plaintext metadata and are not exposed in the clear header. The signature covers `canonicalHeaderWithEmptySignature || rawCiphertext`; the receiver validates framing and fields, verifies that signature, and only then derives the hybrid content key and decrypts.

The browser prototype accepts non-empty PDF and other binary files up to 25 MB and shows the exact limit message `This browser prototype supports files up to 25 MB.` The base64 representation used internally while reusing the version-2 hybrid primitive can be larger than 25 MB; the 25 MB limit applies to the original file, not to the encoded envelope. File reads, metadata packing/unpacking, signing, verification, encryption, and decryption for this workflow occur in `client/src/lib/encryptionWorker.ts`. The UI passes `File` objects to the worker and receives only public identifiers or result buffers. Downloads use real `Blob` objects and revoke their object URLs after starting the download.

The `/encrypt-prototype` page has two explicit modes: **Encrypt PDF / protect a file** and **Decrypt `.pqs` / open a protected file**. The current demo is offline and uses no HTTP request; a future transport may store the binary package, but it must never receive plaintext, private keys, or shared secrets.

## Enterprise Phase 1: worker-owned secrets and sender signatures

`client/src/lib/encryptionWorker.ts` owns the in-memory recipient `RecipientKeyPair` and ML-DSA `SigningKeyPair`. The UI-facing bridge in `client/src/lib/encryptionWorkerClient.ts` exposes only public IDs, operation results, signed envelopes, and verification results. Private ML-KEM, X25519, and ML-DSA secret bytes are generated and retained inside the worker rather than in React state or the DOM thread. Requests use `postMessage`, response IDs, timeouts, and serialized errors. Node/Vitest uses a clearly identified local fallback because `Worker` is unavailable there.

### Phase 2 encrypted browser key vault

The worker can export its key material into an encrypted vault blob and import that blob into a fresh worker. The browser-facing storage layer persists only the JSON envelope in local storage/backup files; the plaintext key material exists temporarily inside the worker during export/import and is zeroized after use. Vault deletion removes the blob and clears the worker secrets. The password fallback uses PBKDF2-SHA-256 with 600,000 iterations and AES-256-GCM. Wrong passwords, tampering, malformed fields, unsupported versions, and invalid key lengths fail closed with typed authentication or format errors.

An optional `WebAuthn-PRF-SHA-256` vault profile is represented separately and is opened only through `openEncryptedKeyVaultWithPrf()` after a real platform WebAuthn PRF ceremony supplies the PRF output. This prototype does not perform a ceremony, does not claim universal PRF support, and never substitutes a password for missing PRF output. Production use still needs credential registration, user-verification policy, recovery, device loss handling, and browser capability testing.

Worker isolation does not defeat XSS, malicious dependencies, hostile extensions, compromised worker code, stolen credentials, malicious files, or device compromise. CSP, dependency pinning, supply-chain review, secure deployment, and endpoint authentication remain required.

### Separate ML-DSA sender authenticity

The signing layer uses `ML-DSA-65` from `@noble/post-quantum`, separately from recipient encryption keys. The signed envelope binds the canonical serialized encrypted package, signature profile, signer key ID, and embedded signer public key. Verification distinguishes `not-signed`, `valid`, and `invalid`. A signature proves package integrity and possession of the signing key at signing time; it does not establish trusted identity without an authenticated signer-key directory and does not prevent replay.

## Server-side encrypted-payload API

The isolated module `server/encryptedPayload.ts` registers these REST routes without modifying the existing proof/anchoring routes:

```text
GET  /v1/recipients/:recipientId/encryption-keys/current
POST /v1/encrypted-packages
GET  /v1/encrypted-packages/:packageId
```

The routes require an authenticated session, resolve the current tenant, and enforce tenant-scoped authorization. An explicit authorization hook is available for future user/device/SSO policy enforcement. A bounded per-process rate limiter is included as a baseline; production deployments should replace it with a shared Redis or gateway limiter.

### Public-key lookup

The key endpoint returns only the active public profile:

```json
{
  "publicKey": {
    "keyId": "…",
    "kemAlgorithm": "ML-KEM-1024",
    "classicalAlgorithm": "X25519",
    "keyEncoding": "hex",
    "kemBytes": "…",
    "classicalBytes": "…",
    "status": "active",
    "rotatedAt": "…"
  }
}
```

Recipient IDs are tenant-scoped in this first server contract. The server binds the package recipient key ID to the current active tenant key, so stale or revoked keys are rejected. Phase 2 adds an `encryptionKeyVersions` directory with `active`, `rotated`, and `revoked` statuses, creation/rotation/revocation timestamps, revocation reasons, and optional signer public-key metadata. New encryption targets only an active version; historical packages retain their key ID so operators can distinguish them after rotation or revocation. A revoked version is not accepted for new package storage or current-key lookup.

### Ciphertext storage

`POST /v1/encrypted-packages` accepts a canonical serialized package, matching `packageId`/`payloadId`, an optional ML-DSA signed envelope, non-secret metadata, and an optional bounded expiry. The server validates the package profile, canonical serialization, component lengths, size limits, recipient key status, signed-envelope binding, expiry window, and duplicate `payloadId`/fingerprint. Duplicate submissions are rejected as replay/duplicates.

When a `SigningKeyDirectory` is configured, a signed submission must also reference a tenant-owned `ML-DSA-65` signer whose lifecycle status is `active`. `rotated` and `revoked` signer keys are rejected for new packages, and an unknown signer status returns `503` rather than being treated as trusted. This check is separate from recipient encryption-key rotation/revocation and is fail-closed; historical packages are not silently re-signed.

`GET /v1/encrypted-packages/:packageId` returns the serialized ciphertext, fingerprint, metadata, expiry, and the stored `signedPackage` envelope. The browser HTTP adapter now exposes `retrieveEncryptedPackageWithEnvelope()` and rejects a returned envelope that does not bind exactly to the retrieved ciphertext. The legacy `retrieveEncryptedPackage()` method remains available for callers that only need the serialized ciphertext.

`receiveAndVerifyPackageWithWorker()` uses the envelope-aware retrieval method when available, derives the envelope's public signer key without exposing any private key, and calls the worker verification operation before decryption. It returns `valid`, `invalid`, or `not-signed` plus metadata. Invalid signatures are explicit and do not fall through to decryption; legacy transports remain supported as `not-signed`. The embedded public key proves possession and package integrity only—an enterprise signer directory is still required to bind it to a person or organization.

The `/encrypt-prototype` page is wired to this receive path. Retrieval displays the signature status and preserves the signed envelope; `valid` packages may be decrypted in the worker, `invalid` packages are not decrypted, and `not-signed` packages show a visible warning that sender integrity/key possession was not verified. The page continues to label its in-memory transport as local/offline and does not activate HTTP traffic.

The `encryptedPackages` table stores ciphertext and public envelope data only. It does not contain plaintext, private keys, or shared symmetric keys. Audit events contain tenant/action/outcome and safe descriptions; they never include payload content, key material, signatures, or ciphertext bodies. Migrations `drizzle/0007_amused_blackheart.sql` and `drizzle/0008_whole_maggott.sql` were generated for review and were not applied to production.

The completed application sequence is: the worker encrypts for the recipient's public key, the worker signs the canonical serialized ciphertext, the transport stores ciphertext plus the public signed envelope and safe metadata, retrieval returns the same envelope, the worker verifies it, and only a valid signature proceeds to worker decryption. A tampered or invalid envelope is reported explicitly and is never silently decrypted.

### Security hooks and limitations

The server module includes explicit structures for:

- authentication and tenant authorization through the existing session plus an injectable user/device authorization hook;
- active-key binding, rotation/revocation rejection, and key metadata;
- expiry validation with a seven-day maximum retention window;
- replay protection using tenant-scoped payload ID and ciphertext fingerprint uniqueness;
- package, metadata, content-component, and request-size limits;
- baseline rate limiting;
- structured, redacted audit events.

The current baseline is not a complete enterprise security service. The in-process rate limiter is not sufficient for a multi-instance deployment, database uniqueness should be backed by operational retry handling, and a production directory needs historical key versions, explicit revocation records, device enrollment, authorization claims, and durable audit retention.

## HTTP adapter with signed submissions

`createHttpEncryptedPayloadTransport()` sends only serialized ciphertext, optional public signed envelopes, and non-secret metadata. It separates `NETWORK`, `HTTP`, and `PROTOCOL` failures from cryptographic errors. It does not send plaintext, recipient private keys, sender signing private keys, or shared secrets.

The application-level `signAndSendEncryptedPackageWithWorker()` helper is the canonical send path. It parses and signs the canonical package inside the worker, then calls `storeEncryptedPackage(packageId, serializedPackage, { signedPackage, metadata })`. Its result contains the package ID, serialized ciphertext, public signed envelope, and non-secret metadata. The older `signAndSendPackageWithWorker()` helper remains as a compatibility wrapper that returns only the envelope. Both in-memory transports preserve the complete serialized package, optional envelope, and metadata, allowing local tests and `/encrypt-prototype` to exercise the same send/receive contract as the HTTP adapter.

The current `/encrypt-prototype` page intentionally uses an in-memory ciphertext adapter and makes no network request. The HTTP adapter is ready for connection after authentication, authorization, CORS/CSRF policy, rate limiting, retention, and key-directory behavior are configured.

## Next enterprise gates

1. Move key custody to a durable design: Passkeys/WebCrypto-backed recovery for browser sessions and KMS/HSM or a dedicated vault for server-held organizational keys. Never place raw private keys in ordinary database columns.
2. Add versioned organizational key directories, signer trust relationships, device enrollment, rotation, revocation, and recovery workflows.
3. Add SSO/OIDC/SAML, tenant claims, service-to-service credentials, and authorization policy tests.
4. Replace the process-local limiter with a shared limiter and add operational idempotency/unique-constraint handling.
5. Add immutable audit retention, alerting, legal/compliance review, and documented data-retention/deletion policy.
6. Keep unrelated integrity/notary systems separate from encryption and signing. This repository performs no external anchoring.

### Recommended Phase 3

Phase 3 now defines the application boundary for organization-grade identity and custody. `server/enterpriseSecurity.ts` provides explicit contracts for:

- OIDC/SAML/session identity claims: `tenantId`, `actorId`, `sessionId`, `deviceId`, `authMethod`, roles, and scopes;
- tenant policy enforcement for permitted authentication methods, required scopes, package TTL, size limits, and future device posture rules;
- an external rate-limit hook suitable for Redis or an API gateway in a multi-instance deployment;
- `KmsKeyProvider` for KMS/HSM/BYOK/Vault references and versioned organizational custody without returning raw secret material to this application;
- `SigningKeyDirectory` for tenant-scoped ML-DSA signer status (`active`, `rotated`, `revoked`) before accepting new signed packages;
- append-only `AuditTrail` events with tenant, actor, session, device, authentication method, action, outcome, reason code, and safe metadata, plus filtered export for SIEM ingestion.

For controlled staging, the module also includes a `KeyValueStore` contract (`get`, TTL `set`, and atomic `setIfAbsent`) with an in-memory TTL implementation. `createKeyValueReplayStore()` and `createKeyValueDistributedRateLimiter()` are Redis-compatible adapter shapes, not claims of a production Redis integration. `createStagingIdentityClaimsValidator()` checks issuer, audience, expiration, tenant/actor/session/device presence, authentication method, and scopes; it is a deterministic test helper, not an OIDC/SAML signature validator. `formatAuditEvent()` emits safe JSON or NDJSON with hashed actor/session/device/key/package references and deliberately excludes arbitrary details, plaintext, private keys, and ciphertext.

`createStagingEnterpriseAdapters()` is the explicit staging composition boundary. It requires injected identity, device, KMS, distributed rate-limit, replay, and audit-sink contracts and rejects incomplete configuration before a route is created. `createStagingEncryptedPayloadOptions()` maps that validated bundle to `createEncryptedPayloadRouter()` while preserving optional audit trail, signer directory, policy, and context resolver hooks. These factories do not create network clients, mint secrets, validate real OIDC/SAML signatures, or claim production KMS/Redis/SIEM behavior; the external implementations must be supplied by the staging deployment and must fail closed when unavailable.

The default prototype context is deliberately a compatibility context for local tests. It is not an SSO integration. Production must resolve and validate claims from a real OIDC/SAML identity provider, bind the session and device to the request, enforce tenant membership server-side, and use a real external KMS/HSM/BYOK implementation. The memory KMS and memory audit trail exist only as deterministic test adapters.

## Security and compliance checklist

### Threat model

**Assets:** plaintext before encryption, worker-held private keys, vault recovery material, public-key directory integrity, ciphertext metadata, identity claims, audit evidence, and production anchoring keys. **Trust boundaries:** browser DOM to worker, browser to HTTP API, tenant to tenant, application to KMS/HSM, and application to SIEM/audit storage. **Primary adversaries:** XSS or dependency compromise, stolen session/device, malicious tenant user, cross-tenant authorization bugs, replay/duplicate submission, revoked-key use, compromised signing key, database operator, and unauthorized audit reader.

**Controls in this prototype:** hybrid X25519 + ML-KEM-1024 encryption, AES-GCM integrity, separate ML-DSA-65 signatures, worker-owned session secrets, encrypted vault backups, tenant-scoped package/key lookups, explicit claim and scope hooks, package expiry and replay checks, lifecycle status checks, bounded input sizes, redacted structured events, and no plaintext/private-key transport to the server. **Not solved here:** browser compromise, trusted identity without an organizational signer directory, real SSO verification, device attestation, KMS/HSM policy enforcement, distributed rate limiting, immutable production audit storage, key recovery governance, and independent cryptographic review.

### Audit readiness checklist

- [ ] Threat model reviewed and signed by security owner.
- [ ] Independent review of `browserEncryption.ts`, worker protocol, vault format, and zeroization assumptions.
- [ ] OIDC/SAML issuer, audience, signature, nonce, session, tenant, role, and device claims validated by production middleware.
- [ ] Tenant isolation tests cover every read, write, rotate, revoke, and audit-export path.
- [ ] Production KMS/HSM/BYOK provider is selected, access-controlled, monitored, and tested for rotation/revocation failure modes.
- [ ] No raw private keys or plaintext appear in logs, metrics, traces, database rows, backups, or SIEM payloads.
- [ ] Audit storage is append-only or tamper-evident, access-controlled, time-synchronized, retained, exported, and alertable.
- [ ] Distributed rate limiting, idempotency, database uniqueness, replay handling, and abuse response are tested under multi-instance load.
- [ ] CSP, dependency pinning, build provenance, vulnerability scanning, secret scanning, and incident response are operational.
- [ ] SOC 2 / ISO 27001 control mapping, evidence owners, retention policy, deletion policy, and vendor reviews are documented.
- [ ] Independent security and cryptographic audit completed before production enterprise claims or broad rollout.

Phase 3 does not activate an external identity provider, KMS/HSM, SIEM, or production migration. The recommended next action is a controlled staging integration with one real OIDC provider and a non-production KMS/BYOK tenant, followed by an independent security audit before production rollout.

## Controlled staging runbook

This runbook is for a non-production environment only. It must not reuse production mnemonics, vault backups, KMS keys, cookies, or audit destinations.

1. **Create isolated staging resources.** Use a separate database, object storage namespace, OIDC/SAML application, KMS/HSM/BYOK tenant, Redis/rate-limit namespace, and SIEM/append-only sink. Use test identities and non-sensitive payloads.
2. **Review migrations before applying them to staging.** The generated files are `drizzle/0007_amused_blackheart.sql` and `drizzle/0008_whole_maggott.sql`. They are ready for review but remain unapplied here and must not be applied to production as part of this task. Take a staging backup and apply only through the normal reviewed migration process.
3. **Wire the real adapters.** Supply real staging implementations to `createStagingEnterpriseAdapters()` and pass the result through `createStagingEncryptedPayloadOptions()`; do not silently fall back to memory adapters. Replace the in-memory `DistributedRateLimiter`, `ReplayStore`, `AuditEventSink`, `IdentityClaimsValidator`, `DevicePolicy`, and `KmsKeyProvider` adapters with staging implementations. The `KeyValueStore` adapter must provide atomic `setIfAbsent` semantics across instances. The application must fail closed if any required provider is unavailable.
4. **Validate identity and tenant isolation.** Test valid OIDC and SAML claims, issuer/audience/signature/nonce validation, expired sessions, wrong tenant claims, missing scopes, unenrolled devices, disabled devices, and cross-tenant package/key IDs.
5. **Validate lifecycle and replay.** Exercise recipient key creation, rotation, active lookup, revocation, no-active-key `503`, ML-DSA signer `active` acceptance, `rotated`/`revoked` rejection, unknown signer status `503`, historical package distinction, duplicate payload/fingerprint rejection, expiry, distributed rate limits, and concurrent duplicate claims. Retrieve signed packages through the UI and confirm verification occurs before decryption.
6. **Validate audit export.** Confirm successful, blocked, replay, revoked-key, authorization, rotation, and retrieval events arrive at the staging sink with tenant/actor/session/device context but without plaintext, private keys, shared secrets, full ciphertext, or sensitive request bodies.
7. **Run security gates.** Run focused tests, the full non-network suite, production build, dependency and secret scans, CSP checks, worker-boundary review, migration review, and a staging smoke test on a mobile-sized browser viewport.
8. **Pilot only after sign-off.** Use a small internal tenant cohort, documented rollback, incident contacts, retention/deletion controls, and monitoring. Do not claim production enterprise readiness until the independent security/cryptographic audit is complete.

### Staging exit criteria

- [ ] All external adapters are real staging integrations, not memory implementations.
- [ ] Tenant isolation and device policy tests pass under concurrent requests.
- [ ] No-active-key and revoked-key behavior fail closed.
- [ ] Replay claims are atomic across multiple application instances.
- [ ] SIEM/append-only export is monitored and access-controlled.
- [ ] Staging migration backup and rollback procedure are tested.
- [ ] Independent audit scope, evidence owners, and remediation tracking are approved.
