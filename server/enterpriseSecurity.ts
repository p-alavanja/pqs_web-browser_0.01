import { createHash } from "node:crypto";

export type EnterpriseAuthMethod = "session" | "oidc" | "saml";
export type EnterpriseAction = "key.read" | "key.rotate" | "key.revoke" | "package.write" | "package.read";

export type EnterpriseIdentityClaims = {
  tenantId: number;
  actorId: string;
  sessionId: string;
  deviceId: string;
  authMethod: EnterpriseAuthMethod;
  roles: string[];
  scopes: string[];
};

export type EnterpriseRequestContext = EnterpriseIdentityClaims & {
  authenticatedAt?: Date;
  issuer?: string;
  audience?: string | string[];
  exp?: number;
};

export type TenantSecurityPolicy = {
  maxPackageTtlMs: number;
  maxPackageBytes: number;
  maxMetadataBytes: number;
  allowedAuthMethods?: EnterpriseAuthMethod[];
  requiredScopes: Partial<Record<EnterpriseAction, string>>;
};

export type RateLimitDecision = { allowed: boolean; retryAfterSeconds?: number; reason?: string };
export type RateLimitHook = (input: { tenantId: number; actorId: string; deviceId: string; action: EnterpriseAction }) => Promise<RateLimitDecision>;

/** External-store boundary for Redis, gateway, or another shared limiter. */
export interface DistributedRateLimiter {
  check(input: { tenantId: number; actorId: string; deviceId: string; action: EnterpriseAction }): Promise<RateLimitDecision>;
}

/** External-store boundary for atomic payload/fingerprint claims. */
export interface ReplayStore {
  claim(input: { tenantId: number; payloadId: string; fingerprint: string; expiresAt: Date | null }): Promise<"claimed" | "duplicate">;
}

/** Staging/external-store boundary. Production deployments should use Redis or another shared atomic store. */
export interface KeyValueStore {
  get(key: string): Promise<string | undefined>;
  set(key: string, value: string, ttlMs: number): Promise<void>;
  setIfAbsent(key: string, value: string, ttlMs: number): Promise<boolean>;
}

/** SIEM or append-only event forwarding boundary. Implementations must not mutate events. */
export interface AuditEventSink {
  publish(event: EnterpriseAuditEvent): Promise<void>;
}

export interface IdentityClaimsValidator {
  validate(context: EnterpriseRequestContext): Promise<void>;
}

export interface DevicePolicy {
  validate(context: EnterpriseRequestContext): Promise<void>;
}

export type KmsKeyReference = {
  tenantId: number;
  purpose: "encryption" | "signing" | "vault-wrapping";
  provider: "kms" | "hsm" | "byok" | "vault";
  keyRef: string;
  version: string;
  status: "active" | "rotated" | "revoked";
};

/** Provider boundary only. Implementations must keep raw key material inside the external custody system. */
export interface KmsKeyProvider {
  getActiveKey(tenantId: number, purpose: KmsKeyReference["purpose"]): Promise<KmsKeyReference | undefined>;
  rotateKey(tenantId: number, purpose: KmsKeyReference["purpose"], requestedBy: EnterpriseRequestContext): Promise<KmsKeyReference>;
  revokeKey(tenantId: number, keyRef: string, reason: string, requestedBy: EnterpriseRequestContext): Promise<void>;
}

export type SigningKeyLifecycleStatus = "active" | "rotated" | "revoked";

/** Directory boundary for trusted ML-DSA signer identities; production must be backed by durable tenant custody. */
export interface SigningKeyDirectory {
  getStatus(tenantId: number, signerKeyId: string): Promise<SigningKeyLifecycleStatus | undefined>;
}

export type AuditOutcome = "success" | "failure" | "blocked";
export type EnterpriseAuditEvent = {
  eventId: string;
  event: string;
  outcome: AuditOutcome;
  at: string;
  tenantId: number;
  actorId: string;
  sessionId: string;
  deviceId: string;
  authMethod: EnterpriseAuthMethod;
  action: EnterpriseAction | "auth.failure" | "rate_limit";
  keyId?: string;
  packageId?: string;
  reasonCode?: string;
  details?: Record<string, string | number | boolean>;
};

export interface AuditTrail {
  append(event: EnterpriseAuditEvent): Promise<void>;
  export(filter?: { tenantId?: number; from?: Date; to?: Date; outcome?: AuditOutcome }): Promise<EnterpriseAuditEvent[]>;
}

export type StagingEnterpriseAdapterConfig = {
  identityClaimsValidator: IdentityClaimsValidator;
  devicePolicy: DevicePolicy;
  kms: KmsKeyProvider;
  distributedRateLimiter: DistributedRateLimiter;
  replayStore: ReplayStore;
  auditSink: AuditEventSink;
  auditTrail?: AuditTrail;
  signingKeyDirectory?: SigningKeyDirectory;
};

/**
 * Staging-only composition boundary. All external clients are injected; this
 * factory creates no network client, secret, or production credential.
 */
export function createStagingEnterpriseAdapters(config: StagingEnterpriseAdapterConfig): StagingEnterpriseAdapterConfig {
  const required = [
    ["identityClaimsValidator", config.identityClaimsValidator],
    ["devicePolicy", config.devicePolicy],
    ["kms", config.kms],
    ["distributedRateLimiter", config.distributedRateLimiter],
    ["replayStore", config.replayStore],
    ["auditSink", config.auditSink],
  ] as const;
  for (const [name, value] of required) if (!value) throw new Error(`STAGING_ADAPTER_REQUIRED:${name}`);
  return Object.freeze({ ...config });
}

export function defaultTenantSecurityPolicy(): TenantSecurityPolicy {
  return {
    maxPackageTtlMs: 7 * 24 * 60 * 60 * 1000,
    maxPackageBytes: 16 * 1024 * 1024,
    maxMetadataBytes: 16 * 1024,
    requiredScopes: {
      "key.read": "keys:read",
      "key.rotate": "keys:rotate",
      "key.revoke": "keys:revoke",
      "package.write": "packages:write",
      "package.read": "packages:read",
    },
  };
}

export function assertEnterpriseContext(context: EnterpriseRequestContext, action: EnterpriseAction, expectedTenantId: number, policy: TenantSecurityPolicy): void {
  if (!Number.isInteger(context.tenantId) || context.tenantId !== expectedTenantId) throw new Error("TENANT_CONTEXT_MISMATCH");
  if (!context.actorId || !context.sessionId || !context.deviceId) throw new Error("IDENTITY_CONTEXT_INCOMPLETE");
  if (policy.allowedAuthMethods && !policy.allowedAuthMethods.includes(context.authMethod)) throw new Error("AUTH_METHOD_NOT_ALLOWED");
  const requiredScope = policy.requiredScopes[action];
  if (requiredScope && !context.scopes.includes(requiredScope)) throw new Error("SCOPE_REQUIRED");
}

export function createMemoryAuditTrail(): AuditTrail {
  const events: EnterpriseAuditEvent[] = [];
  return {
    async append(event) { events.push(structuredClone(event)); },
    async export(filter = {}) {
      return events.filter((event) => (filter.tenantId === undefined || event.tenantId === filter.tenantId) && (filter.outcome === undefined || event.outcome === filter.outcome) && (filter.from === undefined || event.at >= filter.from.toISOString()) && (filter.to === undefined || event.at <= filter.to.toISOString())).map((event) => structuredClone(event));
    },
  };
}

export function createMemoryDistributedRateLimiter(limit = 60): DistributedRateLimiter {
  const counts = new Map<string, number>();
  return { async check(input) { const key = `${input.tenantId}:${input.actorId}:${input.deviceId}:${input.action}`; const next = (counts.get(key) ?? 0) + 1; counts.set(key, next); return next <= limit ? { allowed: true } : { allowed: false, retryAfterSeconds: 60, reason: "staging rate limit exceeded" }; } };
}

export function createMemoryReplayStore(): ReplayStore {
  const claims = new Set<string>();
  return { async claim(input) { const key = `${input.tenantId}:${input.payloadId}:${input.fingerprint}`; if (claims.has(key)) return "duplicate"; claims.add(key); return "claimed"; } };
}

/** Deterministic in-memory implementation for staging tests; not a production Redis substitute. */
export function createMemoryKeyValueStore(): KeyValueStore {
  const values = new Map<string, { value: string; expiresAt: number }>();
  const live = (key: string) => {
    const entry = values.get(key);
    if (!entry || entry.expiresAt <= Date.now()) { values.delete(key); return undefined; }
    return entry;
  };
  return {
    async get(key) { return live(key)?.value; },
    async set(key, value, ttlMs) { values.set(key, { value, expiresAt: Date.now() + Math.max(1, ttlMs) }); },
    async setIfAbsent(key, value, ttlMs) { if (live(key)) return false; values.set(key, { value, expiresAt: Date.now() + Math.max(1, ttlMs) }); return true; },
  };
}

export function createKeyValueReplayStore(store: KeyValueStore, namespace = "staging:replay"): ReplayStore {
  return { async claim(input) {
    const ttlMs = Math.max(1, (input.expiresAt?.getTime() ?? Date.now() + 7 * 24 * 60 * 60 * 1000) - Date.now());
    const key = `${namespace}:${input.tenantId}:${input.payloadId}:${input.fingerprint}`;
    return await store.setIfAbsent(key, "claimed", ttlMs) ? "claimed" : "duplicate";
  } };
}

export function createKeyValueDistributedRateLimiter(store: KeyValueStore, options: { limit?: number; windowMs?: number; namespace?: string } = {}): DistributedRateLimiter {
  const limit = options.limit ?? 60;
  const windowMs = options.windowMs ?? 60_000;
  const namespace = options.namespace ?? "staging:rate";
  return { async check(input) {
    const key = `${namespace}:${input.tenantId}:${input.actorId}:${input.deviceId}:${input.action}`;
    const next = Number(await store.get(key) ?? "0") + 1;
    await store.set(key, String(next), windowMs);
    return next <= limit ? { allowed: true } : { allowed: false, retryAfterSeconds: Math.ceil(windowMs / 1000), reason: "staging rate limit exceeded" };
  } };
}

export function createMemoryAuditEventSink(): AuditEventSink & { events: EnterpriseAuditEvent[] } {
  const events: EnterpriseAuditEvent[] = [];
  return { events, async publish(event) { events.push(structuredClone(event)); } };
}

export type StagingIdentityClaimsOptions = {
  audience?: string;
  now?: () => number;
  clockSkewSeconds?: number;
};

export function createStagingIdentityClaimsValidator(expectedIssuer: string, options: StagingIdentityClaimsOptions = {}): IdentityClaimsValidator {
  return { async validate(context) {
    if (context.issuer !== undefined ? context.issuer !== expectedIssuer : !context.actorId.startsWith(`${expectedIssuer}:`)) throw new Error("SSO_ISSUER_MISMATCH");
    if (options.audience && context.audience !== options.audience && !(Array.isArray(context.audience) && context.audience.includes(options.audience))) throw new Error("SSO_AUDIENCE_MISMATCH");
    if (context.exp !== undefined && context.exp <= Math.floor((options.now?.() ?? Date.now()) / 1000) - (options.clockSkewSeconds ?? 0)) throw new Error("SSO_CLAIMS_EXPIRED");
    if (!Number.isInteger(context.tenantId) || !context.actorId || !context.sessionId || !context.deviceId || !context.authMethod || !Array.isArray(context.scopes)) throw new Error("SSO_CLAIMS_INCOMPLETE");
    if (!context.sessionId.startsWith("staging-session:")) throw new Error("SSO_SESSION_NOT_STAGING_BOUND");
  } };
}

export function createStagingDevicePolicy(allowedDevices: ReadonlySet<string>): DevicePolicy {
  return { async validate(context) { if (!allowedDevices.has(context.deviceId)) throw new Error("DEVICE_NOT_ENROLLED"); } };
}

export function createMemoryKmsKeyProvider(): KmsKeyProvider {
  const refs = new Map<string, KmsKeyReference>();
  return {
    async getActiveKey(tenantId, purpose) { return Array.from(refs.values()).find((ref) => ref.tenantId === tenantId && ref.purpose === purpose && ref.status === "active"); },
    async rotateKey(tenantId, purpose) {
      Array.from(refs.entries()).forEach(([key, ref]) => { if (ref.tenantId === tenantId && ref.purpose === purpose && ref.status === "active") refs.set(key, { ...ref, status: "rotated" }); });
      const version = `${new Date().toISOString()}-${refs.size + 1}`;
      const keyRef = `memory://${tenantId}/${purpose}/${version}`;
      const next = { tenantId, purpose, provider: "byok" as const, keyRef, version, status: "active" as const };
      refs.set(keyRef, next);
      return next;
    },
    async revokeKey(tenantId, keyRef) {
      const ref = refs.get(keyRef);
      if (!ref || ref.tenantId !== tenantId || ref.status !== "active") throw new Error("KMS_KEY_NOT_ACTIVE");
      refs.set(keyRef, { ...ref, status: "revoked" });
    },
  };
}

export function createMemorySigningKeyDirectory(): SigningKeyDirectory & {
  set(tenantId: number, signerKeyId: string, status?: SigningKeyLifecycleStatus): void;
  rotate(tenantId: number, signerKeyId: string): void;
  revoke(tenantId: number, signerKeyId: string): void;
} {
  const statuses = new Map<string, SigningKeyLifecycleStatus>();
  const key = (tenantId: number, signerKeyId: string) => `${tenantId}:${signerKeyId}`;
  return {
    async getStatus(tenantId, signerKeyId) { return statuses.get(key(tenantId, signerKeyId)); },
    set(tenantId, signerKeyId, status = "active") { statuses.set(key(tenantId, signerKeyId), status); },
    rotate(tenantId, signerKeyId) { statuses.set(key(tenantId, signerKeyId), "rotated"); },
    revoke(tenantId, signerKeyId) { statuses.set(key(tenantId, signerKeyId), "revoked"); },
  };
}

export function redactAuditValue(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex").slice(0, 16);
}

export type AuditExportFormat = "json" | "ndjson";

/** Formats only safe audit fields; plaintext, keys, ciphertext, and arbitrary details are never exported. */
export function formatAuditEvent(event: EnterpriseAuditEvent, format: AuditExportFormat = "json"): string {
  const safe = {
    eventId: event.eventId,
    event: event.event,
    outcome: event.outcome,
    at: event.at,
    tenantId: event.tenantId,
    actorRef: redactAuditValue(event.actorId),
    sessionRef: redactAuditValue(event.sessionId),
    deviceRef: redactAuditValue(event.deviceId),
    authMethod: event.authMethod,
    action: event.action,
    keyRef: event.keyId ? redactAuditValue(event.keyId) : undefined,
    packageRef: event.packageId ? redactAuditValue(event.packageId) : undefined,
    reasonCode: event.reasonCode,
  };
  return format === "ndjson" ? `${JSON.stringify(safe)}\n` : JSON.stringify(safe);
}
