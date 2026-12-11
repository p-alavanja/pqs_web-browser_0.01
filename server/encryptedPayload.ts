import type { Express, Request, Response } from "express";
import { createHash, randomUUID } from "node:crypto";
import { z } from "zod";
import { getTenantByUserId, insertEncryptedPackage, getEncryptedPackageByPackageId, encryptedPackageExists, getCurrentEncryptionKeyVersion, hasEncryptionKeyVersions, insertEncryptionKeyVersion, revokeEncryptionKeyVersion } from "./db";
import { sdk } from "./_core/sdk";
import { getDb } from "./db";
import type { Tenant } from "../drizzle/schema";
import { assertEnterpriseContext, createStagingEnterpriseAdapters, defaultTenantSecurityPolicy, type AuditEventSink, type AuditTrail, type DevicePolicy, type DistributedRateLimiter, type EnterpriseAction, type EnterpriseRequestContext, type IdentityClaimsValidator, type KmsKeyProvider, type RateLimitHook, type ReplayStore, type SigningKeyDirectory, type StagingEnterpriseAdapterConfig, type TenantSecurityPolicy } from "./enterpriseSecurity";

export const SERVER_PACKAGE_LIMIT_BYTES = 16 * 1024 * 1024;
export const SERVER_METADATA_LIMIT_BYTES = 16 * 1024;
export const SERVER_MAX_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const packageShape = z.object({
  type: z.literal("pqsl.encrypted-payload"),
  version: z.literal(2),
  keyAgreementAlgorithm: z.literal("X25519+ML-KEM-1024"),
  kemAlgorithm: z.literal("ML-KEM-1024"),
  classicalAlgorithm: z.literal("X25519"),
  keyDerivationAlgorithm: z.literal("HKDF-SHA-256"),
  contentAlgorithm: z.literal("AES-256-GCM"),
  recipientKeyId: z.string().regex(/^[0-9a-f]{32}$/),
  contentType: z.string().min(1).max(128),
  createdAt: z.string().datetime({ offset: true }),
  payloadId: z.string().regex(/^[0-9a-f]{32}$/),
  kemCiphertext: z.string().regex(/^[A-Za-z0-9_-]+$/),
  ephemeralClassicalPublicKey: z.string().regex(/^[A-Za-z0-9_-]+$/),
  nonce: z.string().regex(/^[A-Za-z0-9_-]+$/),
  ciphertext: z.string().regex(/^[A-Za-z0-9_-]+$/),
}).strict();

const signedShape = z.object({
  type: z.literal("pqsl.signed-encrypted-payload"),
  version: z.literal(1),
  signatureAlgorithm: z.literal("ML-DSA-65"),
  signerKeyId: z.string().regex(/^[0-9a-f]{32}$/),
  signerPublicKey: z.string().regex(/^[A-Za-z0-9_-]+$/),
  serializedPackage: z.string().min(1),
  signature: z.string().regex(/^[A-Za-z0-9_-]+$/),
}).strict();

const metadataShape = z.record(z.string().max(128), z.string().max(1024)).refine(
  (value) => Buffer.byteLength(JSON.stringify(value), "utf8") <= SERVER_METADATA_LIMIT_BYTES,
  "Metadata exceeds the server limit",
);

export type EncryptedPayloadRecord = {
  tenantId: number;
  packageId: string;
  payloadId: string;
  recipientKeyId: string;
  fingerprint: string;
  serializedPackage: string;
  signedPackage?: unknown;
  metadata?: Record<string, string>;
  expiresAt: Date | null;
};

export type EncryptedPayloadRepository = {
  insert(record: EncryptedPayloadRecord): Promise<void>;
  get(tenantId: number, packageId: string): Promise<EncryptedPayloadRecord | undefined>;
  hasPayloadOrFingerprint(tenantId: number, payloadId: string, fingerprint: string): Promise<boolean>;
};

export type KeyDirectoryRepository = {
  current(tenantId: number): Promise<{ keyId: string; kemAlgorithm: string; classicalAlgorithm: string; kemPublicKey: string; classicalPublicKey: string; status: "active" | "rotated" | "revoked"; createdAt: Date; rotatedAt: Date | null; revokedAt: Date | null; revocationReason: string | null } | undefined>;
  hasAny?(tenantId: number): Promise<boolean>;
  rotate(tenantId: number, value: { keyId: string; kemAlgorithm: string; classicalAlgorithm: string; kemPublicKey: string; classicalPublicKey: string; signerAlgorithm?: string; signerPublicKey?: string }): Promise<void>;
  revoke(tenantId: number, keyId: string, reason: string): Promise<void>;
};

export class EncryptedPayloadHttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = "EncryptedPayloadHttpError";
  }
}

function base64UrlToBytes(value: string): Buffer {
  const remainder = value.length % 4;
  return Buffer.from(value.replace(/-/g, "+").replace(/_/g, "/") + (remainder === 0 ? "" : "=".repeat(4 - remainder)), "base64");
}

function canonicalPackage(value: z.infer<typeof packageShape>): string {
  const fields = ["type", "version", "keyAgreementAlgorithm", "kemAlgorithm", "classicalAlgorithm", "keyDerivationAlgorithm", "contentAlgorithm", "recipientKeyId", "contentType", "createdAt", "payloadId", "kemCiphertext", "ephemeralClassicalPublicKey", "nonce", "ciphertext"] as const;
  return `${JSON.stringify(Object.fromEntries([...fields].sort().map((field) => [field, value[field]])))}\n`;
}

function packageFingerprint(value: z.infer<typeof packageShape>): string {
  return createHash("sha256").update(canonicalPackage(value), "utf8").digest("hex");
}

function keyIdFromPublicKeys(kemPublicKeyHex: string, x25519PublicKeyHex: string): string {
  return createHash("sha256").update(Buffer.concat([Buffer.from(kemPublicKeyHex, "hex"), Buffer.from(x25519PublicKeyHex, "hex")])).digest("hex").slice(0, 32);
}

function assertHexKey(value: unknown, bytes: number, field: string): string {
  if (typeof value !== "string" || value.length !== bytes * 2 || !/^[0-9a-f]+$/.test(value)) throw new EncryptedPayloadHttpError(400, `${field} has an invalid public-key encoding`);
  return value;
}

function parseSerializedPackage(serializedPackage: unknown) {
  if (typeof serializedPackage !== "string") throw new EncryptedPayloadHttpError(400, "serializedPackage must be a string");
  if (Buffer.byteLength(serializedPackage, "utf8") > SERVER_PACKAGE_LIMIT_BYTES) throw new EncryptedPayloadHttpError(413, "Encrypted package exceeds the server size limit");
  let parsed: unknown;
  try { parsed = JSON.parse(serializedPackage); } catch { throw new EncryptedPayloadHttpError(400, "serializedPackage is not valid JSON"); }
  const result = packageShape.safeParse(parsed);
  if (!result.success) throw new EncryptedPayloadHttpError(400, "serializedPackage has an unsupported or malformed package profile");
  for (const [field, expected] of [["nonce", 12], ["ephemeralClassicalPublicKey", 32]] as const) {
    if (base64UrlToBytes(result.data[field]).length !== expected) throw new EncryptedPayloadHttpError(400, `${field} has an invalid length`);
  }
  if (base64UrlToBytes(result.data.ciphertext).length < 16 || base64UrlToBytes(result.data.kemCiphertext).length === 0) throw new EncryptedPayloadHttpError(400, "Encrypted package components are malformed");
  if (canonicalPackage(result.data) !== serializedPackage) throw new EncryptedPayloadHttpError(400, "serializedPackage must use the canonical package serialization");
  return { value: result.data, fingerprint: packageFingerprint(result.data) };
}

function parseExpiry(value: unknown, maxTtlMs = SERVER_MAX_TTL_MS): Date | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw new EncryptedPayloadHttpError(400, "expiresAt must be an ISO timestamp");
  const expiry = new Date(value);
  if (Number.isNaN(expiry.getTime()) || expiry.getTime() <= Date.now()) throw new EncryptedPayloadHttpError(400, "expiresAt must be in the future");
  if (expiry.getTime() > Date.now() + maxTtlMs) throw new EncryptedPayloadHttpError(400, "expiresAt exceeds the tenant retention policy");
  return expiry;
}

function toPublicKeyResponse(tenant: Tenant) {
  if (!tenant.kemPublicKey || !tenant.x25519PublicKey) throw new EncryptedPayloadHttpError(503, "Recipient encryption key is not initialized");
  return {
    keyId: keyIdFromPublicKeys(tenant.kemPublicKey, tenant.x25519PublicKey),
    kemAlgorithm: "ML-KEM-1024",
    classicalAlgorithm: "X25519",
    keyEncoding: "hex",
    kemBytes: tenant.kemPublicKey,
    classicalBytes: tenant.x25519PublicKey,
    status: "active",
    rotatedAt: tenant.updatedAt.toISOString(),
  } as const;
}

function dbRepository(): EncryptedPayloadRepository {
  return {
    async insert(record) { await insertEncryptedPackage(record); },
    async get(tenantId, packageId) {
      const row = await getEncryptedPackageByPackageId(tenantId, packageId);
      if (!row) return undefined;
      return { ...row, signedPackage: row.signedPackage ? JSON.parse(row.signedPackage) : undefined, metadata: row.metadata ? JSON.parse(row.metadata) : undefined };
    },
    async hasPayloadOrFingerprint(tenantId, payloadId, fingerprint) {
      const db = await getDb();
      if (!db) throw new EncryptedPayloadHttpError(503, "Encrypted-payload storage is unavailable");
      return encryptedPackageExists(tenantId, payloadId, fingerprint);
    },
  };
}

async function authenticateTenant(req: Request): Promise<Tenant> {
  const user = await sdk.authenticateRequest(req).catch(() => null);
  if (!user) throw new EncryptedPayloadHttpError(401, "Authentication required");
  const tenant = await getTenantByUserId(user.id);
  if (!tenant || tenant.status !== "active") throw new EncryptedPayloadHttpError(403, "Tenant is not authorized");
  return tenant;
}

function auditSafe(event: string, tenantId: number, outcome: "success" | "failure" | "blocked", details: string): void {
  console.info(JSON.stringify({ event, tenantId, outcome, details, at: new Date().toISOString() }));
}

type EncryptedPayloadAction = EnterpriseAction;
type EnterpriseAuditEventAction = EnterpriseAction | "auth.failure" | "rate_limit";

export type EncryptedPayloadEnterpriseOptions = {
  resolveContext?: (req: Request, tenant: Tenant) => Promise<EnterpriseRequestContext>;
  policy?: Partial<TenantSecurityPolicy>;
  rateLimit?: RateLimitHook;
  distributedRateLimiter?: DistributedRateLimiter;
  replayStore?: ReplayStore;
  auditTrail?: AuditTrail;
  auditSink?: AuditEventSink;
  identityClaimsValidator?: IdentityClaimsValidator;
  devicePolicy?: DevicePolicy;
  kms?: KmsKeyProvider;
  signingKeyDirectory?: SigningKeyDirectory;
};

export type StagingEncryptedPayloadFactoryConfig = StagingEnterpriseAdapterConfig & Pick<EncryptedPayloadEnterpriseOptions, "policy" | "rateLimit" | "resolveContext">;

/** Staging-only route configuration; callers still inject repository/authentication separately. */
export function createStagingEncryptedPayloadOptions(config: StagingEncryptedPayloadFactoryConfig): EncryptedPayloadEnterpriseOptions {
  const adapters = createStagingEnterpriseAdapters(config);
  return {
    resolveContext: config.resolveContext,
    policy: config.policy,
    rateLimit: config.rateLimit,
    distributedRateLimiter: adapters.distributedRateLimiter,
    replayStore: adapters.replayStore,
    auditTrail: adapters.auditTrail,
    auditSink: adapters.auditSink,
    identityClaimsValidator: adapters.identityClaimsValidator,
    devicePolicy: adapters.devicePolicy,
    kms: adapters.kms,
    signingKeyDirectory: adapters.signingKeyDirectory,
  };
}

export function createEncryptedPayloadRouter(options: { repository?: EncryptedPayloadRepository; keyDirectory?: KeyDirectoryRepository; authenticate?: (req: Request) => Promise<Tenant>; authorize?: (req: Request, tenant: Tenant, action: EncryptedPayloadAction) => Promise<void> } & EncryptedPayloadEnterpriseOptions = {}) {
  const repository = options.repository ?? dbRepository();
  const keyDirectory = options.keyDirectory;
  const authenticate = options.authenticate ?? authenticateTenant;
  const authorize = options.authorize ?? (async () => undefined);
  const policy = { ...defaultTenantSecurityPolicy(), ...options.policy, requiredScopes: { ...defaultTenantSecurityPolicy().requiredScopes, ...options.policy?.requiredScopes } };
  const getContext = async (req: Request, tenant: Tenant): Promise<EnterpriseRequestContext> => options.resolveContext ? options.resolveContext(req, tenant) : { tenantId: tenant.id, actorId: String(tenant.userId), sessionId: "legacy-session", deviceId: "legacy-device", authMethod: "session", roles: ["tenant-member"], scopes: ["keys:read", "keys:rotate", "keys:revoke", "packages:write", "packages:read"] };
  const audit = async (context: EnterpriseRequestContext, event: string, action: EnterpriseAuditEventAction, outcome: "success" | "failure" | "blocked", reasonCode?: string, details?: Record<string, string | number | boolean>) => {
    const record = { eventId: randomUUID(), event, outcome, at: new Date().toISOString(), tenantId: context.tenantId, actorId: context.actorId, sessionId: context.sessionId, deviceId: context.deviceId, authMethod: context.authMethod, action, reasonCode, details };
    if (options.auditTrail) await options.auditTrail.append(record);
    if (options.auditSink) await options.auditSink.publish(record);
  };
  const requestCounts = new Map<string, { count: number; resetAt: number }>();
  const rateLimit = (req: Request, tenantId: number) => {
    const now = Date.now();
    const key = `${tenantId}:${req.ip || "unknown"}`;
    const current = requestCounts.get(key);
    if (!current || current.resetAt <= now) { requestCounts.set(key, { count: 1, resetAt: now + 60_000 }); return; }
    current.count += 1;
    if (current.count > 60) throw new EncryptedPayloadHttpError(429, "Encrypted-payload rate limit exceeded");
  };
  const enforce = async (req: Request, tenant: Tenant, action: EncryptedPayloadAction): Promise<EnterpriseRequestContext> => {
    const context = await getContext(req, tenant);
    try { assertEnterpriseContext(context, action, tenant.id, policy); if (options.identityClaimsValidator) await options.identityClaimsValidator.validate(context); if (options.devicePolicy) await options.devicePolicy.validate(context); }
    catch (error) { await audit(context, "encrypted_payload.authorization_denied", action, "blocked", error instanceof Error ? error.message : "AUTHORIZATION_DENIED"); throw new EncryptedPayloadHttpError(403, "Enterprise authorization policy denied this request"); }
    const distributedDecision = options.distributedRateLimiter ? await options.distributedRateLimiter.check({ tenantId: context.tenantId, actorId: context.actorId, deviceId: context.deviceId, action }) : undefined;
    const hookDecision = options.rateLimit ? await options.rateLimit({ tenantId: context.tenantId, actorId: context.actorId, deviceId: context.deviceId, action }) : undefined;
    const decision = distributedDecision ?? hookDecision;
    if (decision && !decision.allowed) { await audit(context, "encrypted_payload.rate_limited", "rate_limit", "blocked", "RATE_LIMITED"); throw new EncryptedPayloadHttpError(429, decision.reason ?? "Encrypted-payload rate limit exceeded"); }
    return context;
  };
  return {
    async currentKey(req: Request, res: Response) {
      try {
        const tenant = await authenticate(req);
        const context = await enforce(req, tenant, "key.read");
        rateLimit(req, tenant.id);
        await authorize(req, tenant, "key.read");
        if (String(tenant.id) !== req.params["recipientId"]) throw new EncryptedPayloadHttpError(404, "Recipient key not found");
        const version = keyDirectory ? await keyDirectory.current(tenant.id) : await getCurrentEncryptionKeyVersion(tenant.id);
        const hasVersionedDirectory = keyDirectory ? (Boolean(version) || await keyDirectory.hasAny?.(tenant.id) === true) : await hasEncryptionKeyVersions(tenant.id);
        if (hasVersionedDirectory && !version) throw new EncryptedPayloadHttpError(503, "No active recipient encryption key is available");
        const key = version && version.status === "active"
          ? { keyId: version.keyId, kemAlgorithm: version.kemAlgorithm, classicalAlgorithm: version.classicalAlgorithm, keyEncoding: "hex", kemBytes: version.kemPublicKey, classicalBytes: version.classicalPublicKey, status: version.status, rotatedAt: version.rotatedAt?.toISOString() ?? version.createdAt.toISOString() }
          : toPublicKeyResponse(tenant);
        auditSafe("encrypted_payload.key_lookup", tenant.id, "success", "Current public encryption key returned");
        await audit(context, "encrypted_payload.key_lookup", "key.read", "success");
        return res.json({ publicKey: key });
      } catch (error) { return sendError(res, error, "Unable to retrieve recipient key"); }
    },
    async store(req: Request, res: Response) {
      try {
        const tenant = await authenticate(req);
        const context = await enforce(req, tenant, "package.write");
        rateLimit(req, tenant.id);
        await authorize(req, tenant, "package.write");
        const body = req.body as Record<string, unknown>;
        if (!body || typeof body !== "object" || Array.isArray(body)) throw new EncryptedPayloadHttpError(400, "Request body must be an object");
        if (typeof body["serializedPackage"] === "string" && Buffer.byteLength(body["serializedPackage"], "utf8") > Math.min(SERVER_PACKAGE_LIMIT_BYTES, policy.maxPackageBytes)) throw new EncryptedPayloadHttpError(413, "Encrypted package exceeds the tenant size policy");
        const parsed = parseSerializedPackage(body["serializedPackage"]);
        const packageId = typeof body["packageId"] === "string" ? body["packageId"] : parsed.value.payloadId;
        if (!/^[0-9a-f]{32}$/.test(packageId) || packageId !== parsed.value.payloadId) throw new EncryptedPayloadHttpError(400, "packageId must match payloadId");
        const version = keyDirectory ? await keyDirectory.current(tenant.id) : await getCurrentEncryptionKeyVersion(tenant.id);
        const hasVersionedDirectory = keyDirectory ? (Boolean(version) || await keyDirectory.hasAny?.(tenant.id) === true) : await hasEncryptionKeyVersions(tenant.id);
        if (hasVersionedDirectory && !version) throw new EncryptedPayloadHttpError(503, "No active recipient encryption key is available");
        const current = version && version.status === "active" ? { keyId: version.keyId } : toPublicKeyResponse(tenant);
        if (parsed.value.recipientKeyId !== current.keyId) throw new EncryptedPayloadHttpError(409, "Package targets a stale or revoked recipient key");
        const signedPackage = body["signedPackage"] === undefined ? undefined : signedShape.safeParse(body["signedPackage"]);
        if (signedPackage && !signedPackage.success) throw new EncryptedPayloadHttpError(400, "signedPackage is malformed or uses an unsupported profile");
        if (signedPackage && signedPackage.data.serializedPackage !== body["serializedPackage"]) throw new EncryptedPayloadHttpError(400, "signedPackage does not bind the submitted package");
        if (signedPackage?.success && options.signingKeyDirectory) {
          const signerStatus = await options.signingKeyDirectory.getStatus(tenant.id, signedPackage.data.signerKeyId);
          if (!signerStatus) throw new EncryptedPayloadHttpError(503, "Signing-key status is unavailable for this tenant");
          if (signerStatus !== "active") throw new EncryptedPayloadHttpError(409, `Signing key is ${signerStatus} and cannot sign new packages`);
        }
        const metadata = body["metadata"] === undefined ? undefined : metadataShape.safeParse(body["metadata"]);
        if (metadata && !metadata.success) throw new EncryptedPayloadHttpError(400, "metadata is malformed or exceeds the limit");
        if (metadata?.data && Buffer.byteLength(JSON.stringify(metadata.data), "utf8") > Math.min(SERVER_METADATA_LIMIT_BYTES, policy.maxMetadataBytes)) throw new EncryptedPayloadHttpError(413, "Metadata exceeds the tenant size policy");
        if (await repository.hasPayloadOrFingerprint(tenant.id, parsed.value.payloadId, parsed.fingerprint)) throw new EncryptedPayloadHttpError(409, "Package replay or duplicate fingerprint rejected");
        const expiresAt = parseExpiry(body["expiresAt"], Math.min(SERVER_MAX_TTL_MS, policy.maxPackageTtlMs));
        if (options.replayStore && await options.replayStore.claim({ tenantId: tenant.id, payloadId: parsed.value.payloadId, fingerprint: parsed.fingerprint, expiresAt }) === "duplicate") throw new EncryptedPayloadHttpError(409, "Package replay or duplicate fingerprint rejected");
        await repository.insert({ tenantId: tenant.id, packageId, payloadId: parsed.value.payloadId, recipientKeyId: parsed.value.recipientKeyId, fingerprint: parsed.fingerprint, serializedPackage: body["serializedPackage"] as string, signedPackage: signedPackage?.data, metadata: metadata?.data, expiresAt });
        auditSafe("encrypted_payload.store", tenant.id, "success", "Ciphertext package stored");
        await audit(context, "encrypted_payload.store", "package.write", "success", undefined, { packageSize: Buffer.byteLength(body["serializedPackage"] as string, "utf8") });
        return res.status(201).json({ packageId, fingerprint: parsed.fingerprint, expiresAt: expiresAt?.toISOString() ?? null });
      } catch (error) { return sendError(res, error, "Unable to store encrypted package"); }
    },
    async rotateKey(req: Request, res: Response) {
      try {
        const tenant = await authenticate(req);
        const context = await enforce(req, tenant, "key.rotate");
        rateLimit(req, tenant.id);
        try { await authorize(req, tenant, "key.rotate"); } catch { await audit(context, "encrypted_payload.authorization_denied", "key.rotate", "blocked", "AUTHORIZATION_HOOK_DENIED"); throw new EncryptedPayloadHttpError(403, "Enterprise authorization hook denied this request"); }
        const body = req.body as Record<string, unknown>;
        if (!body || typeof body !== "object" || Array.isArray(body)) throw new EncryptedPayloadHttpError(400, "Request body must be an object");
        const kemPublicKey = assertHexKey(body["kemBytes"], 1568, "kemBytes");
        const classicalPublicKey = assertHexKey(body["classicalBytes"], 32, "classicalBytes");
        const keyId = keyIdFromPublicKeys(kemPublicKey, classicalPublicKey);
        if (body["keyId"] !== undefined && body["keyId"] !== keyId) throw new EncryptedPayloadHttpError(400, "keyId does not match public key bytes");
        const value = { keyId, kemAlgorithm: "ML-KEM-1024", classicalAlgorithm: "X25519", kemPublicKey, classicalPublicKey, signerAlgorithm: typeof body["signerAlgorithm"] === "string" ? body["signerAlgorithm"] : undefined, signerPublicKey: typeof body["signerPublicKey"] === "string" ? body["signerPublicKey"] : undefined };
        if (keyDirectory) await keyDirectory.rotate(tenant.id, value); else await insertEncryptionKeyVersion({ tenantId: tenant.id, ...value });
        auditSafe("encrypted_payload.key_rotate", tenant.id, "success", "Public encryption key version rotated");
        await audit(context, "encrypted_payload.key_rotate", "key.rotate", "success", undefined, { keyIdHash: createHash("sha256").update(keyId).digest("hex").slice(0, 16) });
        return res.status(201).json({ keyId, status: "active" });
      } catch (error) { return sendError(res, error, "Unable to rotate recipient key"); }
    },
    async revokeKey(req: Request, res: Response) {
      try {
        const tenant = await authenticate(req);
        const context = await enforce(req, tenant, "key.revoke");
        rateLimit(req, tenant.id);
        try { await authorize(req, tenant, "key.revoke"); } catch { await audit(context, "encrypted_payload.authorization_denied", "key.revoke", "blocked", "AUTHORIZATION_HOOK_DENIED"); throw new EncryptedPayloadHttpError(403, "Enterprise authorization hook denied this request"); }
        const keyId = req.params["keyId"];
        const body = req.body as Record<string, unknown>;
        const reason = body && typeof body["reason"] === "string" ? body["reason"] : "operator requested revocation";
        if (!keyId || !/^[0-9a-f]{32}$/.test(keyId) || reason.length > 500) throw new EncryptedPayloadHttpError(400, "Invalid key revocation request");
        if (keyDirectory) await keyDirectory.revoke(tenant.id, keyId, reason); else await revokeEncryptionKeyVersion(tenant.id, keyId, reason);
        auditSafe("encrypted_payload.key_revoke", tenant.id, "success", "Encryption key version revoked");
        await audit(context, "encrypted_payload.key_revoke", "key.revoke", "success", "KEY_REVOKED");
        return res.json({ keyId, status: "revoked" });
      } catch (error) { return sendError(res, error, "Unable to revoke recipient key"); }
    },
    async retrieve(req: Request, res: Response) {
      try {
        const tenant = await authenticate(req);
        const context = await enforce(req, tenant, "package.read");
        await authorize(req, tenant, "package.read");
        const packageId = req.params["packageId"];
        if (!packageId || packageId.length > 128) throw new EncryptedPayloadHttpError(400, "Invalid packageId");
        const record = await repository.get(tenant.id, packageId);
        if (!record || (record.expiresAt && record.expiresAt.getTime() <= Date.now())) throw new EncryptedPayloadHttpError(404, "Encrypted package not found");
        auditSafe("encrypted_payload.retrieve", tenant.id, "success", "Ciphertext package retrieved");
        await audit(context, "encrypted_payload.retrieve", "package.read", "success");
        return res.json({ packageId: record.packageId, serializedPackage: record.serializedPackage, signedPackage: record.signedPackage ?? null, metadata: record.metadata ?? null, fingerprint: record.fingerprint, expiresAt: record.expiresAt?.toISOString() ?? null });
      } catch (error) { return sendError(res, error, "Unable to retrieve encrypted package"); }
    },
  };
}

function sendError(res: Response, error: unknown, fallback: string) {
  if (error instanceof EncryptedPayloadHttpError) {
    if (error.status >= 500) auditSafe("encrypted_payload.request", 0, "failure", error.message);
    return res.status(error.status).json({ error: error.message });
  }
  console.error(`[encrypted-payload] ${fallback}`);
  return res.status(500).json({ error: fallback });
}

export function registerEncryptedPayloadRoutes(app: Express, options: Parameters<typeof createEncryptedPayloadRouter>[0] = {}) {
  const router = createEncryptedPayloadRouter(options);
  app.get("/v1/recipients/:recipientId/encryption-keys/current", router.currentKey);
  app.post("/v1/recipients/:recipientId/encryption-keys/rotate", router.rotateKey);
  app.post("/v1/recipients/:recipientId/encryption-keys/:keyId/revoke", router.revokeKey);
  app.post("/v1/encrypted-packages", router.store);
  app.get("/v1/encrypted-packages/:packageId", router.retrieve);
}
