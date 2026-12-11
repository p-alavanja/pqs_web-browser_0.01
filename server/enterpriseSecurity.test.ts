import { describe, expect, it } from "vitest";
import { assertEnterpriseContext, createKeyValueDistributedRateLimiter, createKeyValueReplayStore, createMemoryAuditEventSink, createMemoryAuditTrail, createMemoryDistributedRateLimiter, createMemoryKeyValueStore, createMemoryKmsKeyProvider, createMemoryReplayStore, createMemorySigningKeyDirectory, createStagingDevicePolicy, createStagingEnterpriseAdapters, createStagingIdentityClaimsValidator, defaultTenantSecurityPolicy, formatAuditEvent, redactAuditValue, type EnterpriseRequestContext } from "./enterpriseSecurity";

const context: EnterpriseRequestContext = {
  tenantId: 42,
  actorId: "actor-7",
  sessionId: "session-abc",
  deviceId: "device-xyz",
  authMethod: "oidc",
  roles: ["security-admin"],
  scopes: ["keys:read", "keys:rotate", "keys:revoke", "packages:write", "packages:read"],
};

describe("enterprise security contracts", () => {
  it("requires tenant membership, identity claims, auth method, and scope", () => {
    const policy = { ...defaultTenantSecurityPolicy(), allowedAuthMethods: ["oidc" as const] };
    expect(() => assertEnterpriseContext(context, "package.write", 42, policy)).not.toThrow();
    expect(() => assertEnterpriseContext({ ...context, tenantId: 99 }, "package.write", 42, policy)).toThrow("TENANT_CONTEXT_MISMATCH");
    expect(() => assertEnterpriseContext({ ...context, deviceId: "" }, "package.write", 42, policy)).toThrow("IDENTITY_CONTEXT_INCOMPLETE");
    expect(() => assertEnterpriseContext({ ...context, authMethod: "session" }, "package.write", 42, policy)).toThrow("AUTH_METHOD_NOT_ALLOWED");
    expect(() => assertEnterpriseContext({ ...context, scopes: ["packages:read"] }, "package.write", 42, defaultTenantSecurityPolicy())).toThrow("SCOPE_REQUIRED");
  });

  it("keeps KMS/BYOK references outside application key material", async () => {
    const kms = createMemoryKmsKeyProvider();
    const first = await kms.rotateKey(42, "encryption", context);
    expect(first.provider).toBe("byok");
    expect(first.keyRef).toContain("memory://42/encryption/");
    expect((await kms.getActiveKey(42, "encryption"))?.keyRef).toBe(first.keyRef);
    const second = await kms.rotateKey(42, "encryption", context);
    expect(second.keyRef).not.toBe(first.keyRef);
    expect((await kms.getActiveKey(42, "encryption"))?.keyRef).toBe(second.keyRef);
    await kms.revokeKey(42, second.keyRef, "test compromise", context);
    expect(await kms.getActiveKey(42, "encryption")).toBeUndefined();
  });

  it("exports redacted, filterable audit events without secret values", async () => {
    const audit = createMemoryAuditTrail();
    await audit.append({ eventId: "1", event: "package.write", outcome: "success", at: "2026-01-01T00:00:00.000Z", ...context, action: "package.write", details: { packageSize: 123 } });
    await audit.append({ eventId: "2", event: "auth.failure", outcome: "blocked", at: "2026-01-02T00:00:00.000Z", ...context, action: "auth.failure", reasonCode: "SCOPE_REQUIRED" });
    expect((await audit.export({ tenantId: 42, outcome: "blocked" })).map((event) => event.event)).toEqual(["auth.failure"]);
    expect(redactAuditValue("private-ciphertext")).toMatch(/^[0-9a-f]{16}$/);
    expect(JSON.stringify(await audit.export())).not.toContain("private-ciphertext");
  });

  it("provides staging adapters for shared limits, replay claims, SIEM forwarding, and device checks", async () => {
    const limiter = createMemoryDistributedRateLimiter(1);
    expect((await limiter.check({ tenantId: 42, actorId: "actor-7", deviceId: "device-xyz", action: "package.write" })).allowed).toBe(true);
    expect((await limiter.check({ tenantId: 42, actorId: "actor-7", deviceId: "device-xyz", action: "package.write" })).allowed).toBe(false);
    const replay = createMemoryReplayStore();
    const claim = { tenantId: 42, payloadId: "p", fingerprint: "f", expiresAt: null };
    expect(await replay.claim(claim)).toBe("claimed");
    expect(await replay.claim(claim)).toBe("duplicate");
    const stagingContext = { ...context, actorId: "oidc:actor-7", sessionId: "staging-session:session-abc" };
    const sink = createMemoryAuditEventSink();
    await sink.publish({ eventId: "1", event: "test", outcome: "blocked", at: new Date().toISOString(), ...context, action: "package.write" });
    expect(sink.events).toHaveLength(1);
    await expect(createStagingIdentityClaimsValidator("oidc").validate(stagingContext)).resolves.toBeUndefined();
    await expect(createStagingIdentityClaimsValidator("saml").validate(stagingContext)).rejects.toThrow("SSO_ISSUER_MISMATCH");
    await expect(createStagingDevicePolicy(new Set(["device-xyz"])).validate(stagingContext)).resolves.toBeUndefined();
    await expect(createStagingDevicePolicy(new Set(["other-device"])).validate(stagingContext)).rejects.toThrow("DEVICE_NOT_ENROLLED");
  });

  it("uses a tenant-scoped TTL key-value boundary for replay and distributed limits", async () => {
    const store = createMemoryKeyValueStore();
    const replay = createKeyValueReplayStore(store);
    const claim = { tenantId: 42, payloadId: "p", fingerprint: "f", expiresAt: new Date(Date.now() + 1000) };
    expect(await replay.claim(claim)).toBe("claimed");
    expect(await replay.claim({ ...claim, tenantId: 43 })).toBe("claimed");
    expect(await replay.claim(claim)).toBe("duplicate");
    const limiter = createKeyValueDistributedRateLimiter(store, { limit: 1, windowMs: 60_000 });
    const input = { tenantId: 42, actorId: "actor-7", deviceId: "device-xyz", action: "package.write" as const };
    expect((await limiter.check(input)).allowed).toBe(true);
    expect((await limiter.check(input)).allowed).toBe(false);
  });

  it("validates staging OIDC/SAML issuer, audience, expiry, and identity claims", async () => {
    const validator = createStagingIdentityClaimsValidator("https://idp.example", { audience: "pqsl", now: () => 1_700_000_000_000 });
    await expect(validator.validate({ ...context, actorId: "actor-7", sessionId: "staging-session:1", issuer: "https://idp.example", audience: ["pqsl"], exp: 1_700_000_100 })).resolves.toBeUndefined();
    await expect(validator.validate({ ...context, sessionId: "staging-session:1", issuer: "https://wrong", audience: "pqsl", exp: 1_700_000_100 })).rejects.toThrow("SSO_ISSUER_MISMATCH");
    await expect(validator.validate({ ...context, sessionId: "staging-session:1", issuer: "https://idp.example", audience: "wrong", exp: 1_700_000_100 })).rejects.toThrow("SSO_AUDIENCE_MISMATCH");
    await expect(validator.validate({ ...context, sessionId: "staging-session:1", issuer: "https://idp.example", audience: "pqsl", exp: 1_600_000_000 })).rejects.toThrow("SSO_CLAIMS_EXPIRED");
  });

  it("formats audit events as redacted JSON and NDJSON without sensitive fields", () => {
    const event = { eventId: "1", event: "package.write", outcome: "success" as const, at: new Date().toISOString(), ...context, action: "package.write" as const, keyId: "private-key-id", packageId: "full-ciphertext-or-plaintext" };
    const json = formatAuditEvent(event);
    const ndjson = formatAuditEvent(event, "ndjson");
    expect(json).not.toContain("private-key-id");
    expect(json).not.toContain("full-ciphertext-or-plaintext");
    expect(JSON.parse(json).actorRef).toMatch(/^[0-9a-f]{16}$/);
    expect(ndjson.endsWith("\n")).toBe(true);
    expect(ndjson.split("\n").filter(Boolean)).toHaveLength(1);
  });

  it("composes only injected staging adapters and rejects incomplete configuration", () => {
    const adapters = {
      identityClaimsValidator: createStagingIdentityClaimsValidator("oidc"),
      devicePolicy: createStagingDevicePolicy(new Set(["device-xyz"])),
      kms: createMemoryKmsKeyProvider(),
      distributedRateLimiter: createMemoryDistributedRateLimiter(10),
      replayStore: createMemoryReplayStore(),
      auditSink: createMemoryAuditEventSink(),
      auditTrail: createMemoryAuditTrail(),
      signingKeyDirectory: createMemorySigningKeyDirectory(),
    };
    expect(createStagingEnterpriseAdapters(adapters)).toMatchObject(adapters);
    expect(() => createStagingEnterpriseAdapters({ ...adapters, replayStore: undefined } as never)).toThrow("STAGING_ADAPTER_REQUIRED:replayStore");
  });
});
