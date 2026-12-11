import { describe, expect, it } from "vitest";
import { generateRecipientKeyPair, generateSigningKeyPair, encryptPayload, serializeEncryptedPayload, signEncryptedPayload } from "../client/src/lib/browserEncryption";
import { createEncryptedPayloadRouter, createStagingEncryptedPayloadOptions, type EncryptedPayloadRecord, type EncryptedPayloadRepository, type KeyDirectoryRepository } from "./encryptedPayload";
import { createMemoryAuditEventSink, createMemoryAuditTrail, createMemoryDistributedRateLimiter, createMemoryKmsKeyProvider, createMemoryReplayStore, createMemorySigningKeyDirectory, createStagingDevicePolicy, createStagingIdentityClaimsValidator } from "./enterpriseSecurity";
import type { Tenant } from "../drizzle/schema";

function responseMock() {
  return {
    statusCode: 200,
    body: undefined as unknown,
    status(code: number) { this.statusCode = code; return this; },
    json(value: unknown) { this.body = value; return this; },
  };
}

function tenantFor(recipient: ReturnType<typeof generateRecipientKeyPair>): Tenant {
  return {
    id: 42, userId: 7, name: "Test tenant", status: "active",
    kemPublicKey: Buffer.from(recipient.publicKey.kemBytes).toString("hex"),
    x25519PublicKey: Buffer.from(recipient.publicKey.classicalBytes).toString("hex"),
    createdAt: new Date("2026-01-01T00:00:00.000Z"), updatedAt: new Date("2026-01-01T00:00:00.000Z"),
  };
}

function memoryRepository() {
  const records = new Map<string, EncryptedPayloadRecord>();
  const repository: EncryptedPayloadRepository = {
    async insert(record) { records.set(record.packageId, record); },
    async get(tenantId, packageId) { const record = records.get(packageId); return record?.tenantId === tenantId ? record : undefined; },
    async hasPayloadOrFingerprint(tenantId, payloadId, fingerprint) { return [...records.values()].some((record) => record.tenantId === tenantId && (record.payloadId === payloadId || record.fingerprint === fingerprint)); },
  };
  return repository;
}

function memoryKeyDirectory() {
  type KeyRecord = { tenantId: number; keyId: string; kemAlgorithm: string; classicalAlgorithm: string; kemPublicKey: string; classicalPublicKey: string; status: "active" | "rotated" | "revoked"; createdAt: Date; rotatedAt: Date | null; revokedAt: Date | null; revocationReason: string | null };
  const records = new Map<string, KeyRecord>();
  const repository: KeyDirectoryRepository = {
    async current(tenantId) { return [...records.values()].find((record) => record.status === "active" && record.tenantId === tenantId); },
    async hasAny(tenantId) { return [...records.values()].some((record) => record.tenantId === tenantId); },
    async rotate(tenantId, value) {
      for (const [key, record] of records) if (record?.tenantId === tenantId && record.status === "active") records.set(key, { ...record, status: "rotated", rotatedAt: new Date() });
      records.set(value.keyId, { ...value, tenantId, status: "active", createdAt: new Date(), rotatedAt: null, revokedAt: null, revocationReason: null });
    },
    async revoke(tenantId, keyId, reason) {
      const record = records.get(keyId);
      if (!record || record.tenantId !== tenantId || record.status !== "active") throw new Error("Key is not active");
      records.set(keyId, { ...record, status: "revoked", revokedAt: new Date(), revocationReason: reason });
    },
  };
  return repository;
}

function request(params: Record<string, string> = {}, body: unknown = {}) { return { params, body } as never; }

describe("encrypted payload REST contract", () => {
  it("returns the current ML-KEM and X25519 public key without secret material", async () => {
    const recipient = generateRecipientKeyPair();
    const tenant = tenantFor(recipient);
    const routes = createEncryptedPayloadRouter({ repository: memoryRepository(), keyDirectory: memoryKeyDirectory(), authenticate: async () => tenant });
    const response = responseMock();
    await routes.currentKey(request({ recipientId: "42" }), response as never);
    expect(response.statusCode).toBe(200);
    const body = response.body as { publicKey: Record<string, unknown> };
    expect(body.publicKey.kemAlgorithm).toBe("ML-KEM-1024");
    expect(body.publicKey.classicalAlgorithm).toBe("X25519");
    expect(body.publicKey.keyId).toBe(recipient.publicKey.keyId);
    expect(JSON.stringify(body)).not.toContain("Secret");
    expect(JSON.stringify(body)).not.toContain("kemSecret");
  });

  it("stores and retrieves ciphertext together with its signed envelope", async () => {
    const recipient = generateRecipientKeyPair();
    const signer = generateSigningKeyPair();
    const tenant = tenantFor(recipient);
    const repository = memoryRepository();
    const routes = createEncryptedPayloadRouter({ repository, keyDirectory: memoryKeyDirectory(), authenticate: async () => tenant });
    const pkg = encryptPayload(new TextEncoder().encode("server ciphertext"), recipient.publicKey, { contentType: "text/plain" });
    const serializedPackage = serializeEncryptedPayload(pkg);
    const signedPackage = signEncryptedPayload(pkg, signer);
    const postResponse = responseMock();
    await routes.store(request({}, { packageId: pkg.payloadId, serializedPackage, signedPackage, metadata: { purpose: "test" } }), postResponse as never);
    expect(postResponse.statusCode).toBe(201);
    const getResponse = responseMock();
    await routes.retrieve(request({ packageId: pkg.payloadId }), getResponse as never);
    expect(getResponse.statusCode).toBe(200);
    expect((getResponse.body as { serializedPackage: string }).serializedPackage).toBe(serializedPackage);
    expect((getResponse.body as { signedPackage: typeof signedPackage }).signedPackage).toEqual(signedPackage);
  });

  it("rejects replay and packages bound to a stale recipient key", async () => {
    const recipient = generateRecipientKeyPair();
    const tenant = tenantFor(recipient);
    const repository = memoryRepository();
    const routes = createEncryptedPayloadRouter({ repository, keyDirectory: memoryKeyDirectory(), authenticate: async () => tenant });
    const pkg = encryptPayload(new TextEncoder().encode("replay"), recipient.publicKey);
    const serializedPackage = serializeEncryptedPayload(pkg);
    const first = responseMock();
    await routes.store(request({}, { packageId: pkg.payloadId, serializedPackage }), first as never);
    expect(first.statusCode).toBe(201);
    const replay = responseMock();
    await routes.store(request({}, { packageId: pkg.payloadId, serializedPackage }), replay as never);
    expect(replay.statusCode).toBe(409);
    const stale = { ...pkg, recipientKeyId: "00000000000000000000000000000000" };
    const staleResponse = responseMock();
    await routes.store(request({}, { packageId: pkg.payloadId, serializedPackage: JSON.stringify(stale) + "\n" }), staleResponse as never);
    expect(staleResponse.statusCode).toBe(400);
  });

  it("rotates the active public key and immediately rejects the revoked version", async () => {
    const oldRecipient = generateRecipientKeyPair();
    const newRecipient = generateRecipientKeyPair();
    const tenant = tenantFor(oldRecipient);
    const keyDirectory = memoryKeyDirectory();
    const routes = createEncryptedPayloadRouter({ repository: memoryRepository(), keyDirectory, authenticate: async () => tenant });
    const rotateResponse = responseMock();
    await routes.rotateKey(request({ recipientId: "42" }, { kemBytes: Buffer.from(newRecipient.publicKey.kemBytes).toString("hex"), classicalBytes: Buffer.from(newRecipient.publicKey.classicalBytes).toString("hex") }), rotateResponse as never);
    expect(rotateResponse.statusCode).toBe(201);
    const currentResponse = responseMock();
    await routes.currentKey(request({ recipientId: "42" }), currentResponse as never);
    expect((currentResponse.body as { publicKey: { keyId: string } }).publicKey.keyId).toBe(newRecipient.publicKey.keyId);
    const revokeResponse = responseMock();
    await routes.revokeKey(request({ recipientId: "42", keyId: newRecipient.publicKey.keyId }, { reason: "test compromise" }), revokeResponse as never);
    expect(revokeResponse.statusCode).toBe(200);
    const afterRevoke = responseMock();
    await routes.currentKey(request({ recipientId: "42" }), afterRevoke as never);
    expect(afterRevoke.statusCode).toBe(503);

    const revokedPackage = encryptPayload(new TextEncoder().encode("must not store"), newRecipient.publicKey);
    const revokedResponse = responseMock();
    await routes.store(request({}, { packageId: revokedPackage.payloadId, serializedPackage: serializeEncryptedPayload(revokedPackage) }), revokedResponse as never);
    expect(revokedResponse.statusCode).toBe(503);
  });

  it("rejects a cross-tenant identity claim before key lookup", async () => {
    const recipient = generateRecipientKeyPair();
    const tenant = tenantFor(recipient);
    const audit = createMemoryAuditTrail();
    const routes = createEncryptedPayloadRouter({
      repository: memoryRepository(),
      keyDirectory: memoryKeyDirectory(),
      authenticate: async () => tenant,
      resolveContext: async () => ({ tenantId: 999, actorId: "actor", sessionId: "session", deviceId: "device", authMethod: "oidc", roles: [], scopes: ["keys:read"] }),
      auditTrail: audit,
    });
    const response = responseMock();
    await routes.currentKey(request({ recipientId: "42" }), response as never);
    expect(response.statusCode).toBe(403);
    expect((await audit.export({ outcome: "blocked" }))[0]?.reasonCode).toBe("TENANT_CONTEXT_MISMATCH");
  });

  it("honors the authorization hook for a key rotation", async () => {
    const recipient = generateRecipientKeyPair();
    const tenant = tenantFor(recipient);
    const routes = createEncryptedPayloadRouter({
      repository: memoryRepository(),
      keyDirectory: memoryKeyDirectory(),
      authenticate: async () => tenant,
      authorize: async (_req, _tenant, action) => { if (action === "key.rotate") throw new Error("operator approval required"); },
    });
    const response = responseMock();
    await routes.rotateKey(request({ recipientId: "42" }, { kemBytes: Buffer.from(recipient.publicKey.kemBytes).toString("hex"), classicalBytes: Buffer.from(recipient.publicKey.classicalBytes).toString("hex") }), response as never);
    expect(response.statusCode).toBe(403);
  });

  it("accepts only active tenant ML-DSA signer keys for new signed packages", async () => {
    const recipient = generateRecipientKeyPair();
    const signer = generateSigningKeyPair();
    const tenant = tenantFor(recipient);
    const signingKeys = createMemorySigningKeyDirectory();
    signingKeys.set(tenant.id, signer.publicKey.keyId);
    const routes = createEncryptedPayloadRouter({ repository: memoryRepository(), keyDirectory: memoryKeyDirectory(), signingKeyDirectory: signingKeys, authenticate: async () => tenant });
    const makeSubmission = (text: string) => {
      const pkg = encryptPayload(new TextEncoder().encode(text), recipient.publicKey);
      return { packageId: pkg.payloadId, serializedPackage: serializeEncryptedPayload(pkg), signedPackage: signEncryptedPayload(pkg, signer) };
    };
    const active = responseMock();
    await routes.store(request({}, makeSubmission("active signer")), active as never);
    expect(active.statusCode).toBe(201);
    signingKeys.rotate(tenant.id, signer.publicKey.keyId);
    const rotated = responseMock();
    await routes.store(request({}, makeSubmission("rotated signer")), rotated as never);
    expect(rotated.statusCode).toBe(409);
    signingKeys.revoke(tenant.id, signer.publicKey.keyId);
    const revoked = responseMock();
    await routes.store(request({}, makeSubmission("revoked signer")), revoked as never);
    expect(revoked.statusCode).toBe(409);
  });

  it("fails closed when a signed package has no tenant signer-key status", async () => {
    const recipient = generateRecipientKeyPair();
    const signer = generateSigningKeyPair();
    const tenant = tenantFor(recipient);
    const routes = createEncryptedPayloadRouter({ repository: memoryRepository(), keyDirectory: memoryKeyDirectory(), signingKeyDirectory: createMemorySigningKeyDirectory(), authenticate: async () => tenant });
    const pkg = encryptPayload(new TextEncoder().encode("unknown signer"), recipient.publicKey);
    const response = responseMock();
    await routes.store(request({}, { packageId: pkg.payloadId, serializedPackage: serializeEncryptedPayload(pkg), signedPackage: signEncryptedPayload(pkg, signer) }), response as never);
    expect(response.statusCode).toBe(503);
  });

  it("composes staging identity, device, rate, replay, and audit adapters with fail-closed statuses", async () => {
    const recipient = generateRecipientKeyPair();
    const tenant = tenantFor(recipient);
    const auditSink = createMemoryAuditEventSink();
    const stagingOptions = createStagingEncryptedPayloadOptions({
      identityClaimsValidator: createStagingIdentityClaimsValidator("oidc"),
      devicePolicy: createStagingDevicePolicy(new Set(["enrolled-device"])),
      kms: createMemoryKmsKeyProvider(),
      distributedRateLimiter: createMemoryDistributedRateLimiter(0),
      replayStore: createMemoryReplayStore(),
      auditSink,
      auditTrail: createMemoryAuditTrail(),
      resolveContext: async () => ({
        tenantId: tenant.id,
        actorId: "oidc:actor-7",
        sessionId: "staging-session:abc",
        deviceId: "unknown-device",
        authMethod: "oidc" as const,
        issuer: "oidc",
        roles: ["tenant-member"],
        scopes: ["keys:read", "packages:write", "packages:read"],
      }),
    });
    const deniedRoutes = createEncryptedPayloadRouter({ repository: memoryRepository(), keyDirectory: memoryKeyDirectory(), authenticate: async () => tenant, ...stagingOptions });
    const denied = responseMock();
    await deniedRoutes.currentKey(request({ recipientId: "42" }), denied as never);
    expect(denied.statusCode).toBe(403);
    expect(auditSink.events.some((event) => event.outcome === "blocked" && event.reasonCode === "DEVICE_NOT_ENROLLED")).toBe(true);

    const limitedOptions = createStagingEncryptedPayloadOptions({
      identityClaimsValidator: createStagingIdentityClaimsValidator("oidc"),
      devicePolicy: createStagingDevicePolicy(new Set(["enrolled-device"])),
      kms: createMemoryKmsKeyProvider(),
      distributedRateLimiter: createMemoryDistributedRateLimiter(0),
      replayStore: createMemoryReplayStore(),
      auditSink,
      resolveContext: async () => ({ tenantId: tenant.id, actorId: "oidc:actor-7", sessionId: "staging-session:abc", deviceId: "enrolled-device", authMethod: "oidc" as const, issuer: "oidc", roles: ["tenant-member"], scopes: ["keys:read"] }),
    });
    const limitedRoutes = createEncryptedPayloadRouter({ repository: memoryRepository(), keyDirectory: memoryKeyDirectory(), authenticate: async () => tenant, ...limitedOptions });
    const limited = responseMock();
    await limitedRoutes.currentKey(request({ recipientId: "42" }), limited as never);
    expect(limited.statusCode).toBe(429);
  });
});
