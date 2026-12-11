import { and, desc, eq, sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/mysql2";
import {
  encryptedPackages,
  encryptionKeyVersions,
  tenants,
  users,
  type InsertUser,
} from "../drizzle/schema";
import { ENV } from "./_core/env";

let _db: ReturnType<typeof drizzle> | null = null;

export async function getDb() {
  const databaseUrl = process.env["DATABASE_URL"];
  if (!_db && databaseUrl) {
    try {
      _db = drizzle(databaseUrl);
    } catch (error) {
      console.warn("[Database] Failed to connect:", error);
      _db = null;
    }
  }
  return _db;
}

export async function upsertUser(user: InsertUser): Promise<void> {
  if (!user.openId) throw new Error("User openId is required for upsert");
  const db = await getDb();
  if (!db) return;

  const values: InsertUser = { openId: user.openId };
  const updateSet: Record<string, unknown> = {};
  for (const field of ["name", "email", "loginMethod"] as const) {
    if (user[field] !== undefined) {
      values[field] = user[field] ?? null;
      updateSet[field] = user[field] ?? null;
    }
  }
  values.lastSignedIn = user.lastSignedIn ?? new Date();
  updateSet["lastSignedIn"] = values.lastSignedIn;
  if (user.openId === ENV.ownerOpenId) updateSet["loginMethod"] = user.loginMethod ?? "owner";
  await db.insert(users).values(values).onDuplicateKeyUpdate({ set: updateSet });
}

export async function getUserByOpenId(openId: string) {
  const db = await getDb();
  if (!db) return undefined;
  const rows = await db.select().from(users).where(eq(users.openId, openId)).limit(1);
  return rows[0];
}

export async function getTenantByUserId(userId: number) {
  const db = await getDb();
  if (!db) return undefined;
  const rows = await db.select().from(tenants).where(eq(tenants.userId, userId)).limit(1);
  return rows[0];
}

export async function insertEncryptedPackage(data: {
  tenantId: number;
  packageId: string;
  payloadId: string;
  recipientKeyId: string;
  fingerprint: string;
  serializedPackage: string;
  signedPackage?: unknown;
  metadata?: Record<string, string>;
  expiresAt: Date | null;
}) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");
  await db.insert(encryptedPackages).values({
    tenantId: data.tenantId,
    packageId: data.packageId,
    payloadId: data.payloadId,
    recipientKeyId: data.recipientKeyId,
    fingerprint: data.fingerprint,
    serializedPackage: data.serializedPackage,
    signedPackage: data.signedPackage === undefined ? null : JSON.stringify(data.signedPackage),
    metadata: data.metadata === undefined ? null : JSON.stringify(data.metadata),
    expiresAt: data.expiresAt,
  });
}

export async function getEncryptedPackageByPackageId(tenantId: number, packageId: string) {
  const db = await getDb();
  if (!db) return undefined;
  const rows = await db.select().from(encryptedPackages).where(and(eq(encryptedPackages.tenantId, tenantId), eq(encryptedPackages.packageId, packageId))).limit(1);
  return rows[0];
}

export async function encryptedPackageExists(tenantId: number, payloadId: string, fingerprint: string) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");
  const rows = await db.select({ id: encryptedPackages.id }).from(encryptedPackages).where(and(
    eq(encryptedPackages.tenantId, tenantId),
    sql`(${encryptedPackages.payloadId} = ${payloadId} OR ${encryptedPackages.fingerprint} = ${fingerprint})`,
  )).limit(1);
  return rows.length > 0;
}

export async function getCurrentEncryptionKeyVersion(tenantId: number) {
  const db = await getDb();
  if (!db) return undefined;
  const rows = await db.select().from(encryptionKeyVersions).where(and(eq(encryptionKeyVersions.tenantId, tenantId), eq(encryptionKeyVersions.status, "active"))).orderBy(desc(encryptionKeyVersions.createdAt)).limit(1);
  return rows[0];
}

export async function hasEncryptionKeyVersions(tenantId: number) {
  const db = await getDb();
  if (!db) return false;
  const rows = await db.select({ keyId: encryptionKeyVersions.keyId }).from(encryptionKeyVersions).where(eq(encryptionKeyVersions.tenantId, tenantId)).limit(1);
  return rows.length > 0;
}

export async function insertEncryptionKeyVersion(data: {
  tenantId: number;
  keyId: string;
  kemAlgorithm: string;
  classicalAlgorithm: string;
  kemPublicKey: string;
  classicalPublicKey: string;
  signerAlgorithm?: string;
  signerPublicKey?: string;
}) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");
  await db.update(encryptionKeyVersions).set({ status: "rotated", rotatedAt: new Date() }).where(and(eq(encryptionKeyVersions.tenantId, data.tenantId), eq(encryptionKeyVersions.status, "active")));
  await db.insert(encryptionKeyVersions).values({ ...data, signerAlgorithm: data.signerAlgorithm ?? null, signerPublicKey: data.signerPublicKey ?? null });
}

export async function revokeEncryptionKeyVersion(tenantId: number, keyId: string, reason: string) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");
  await db.update(encryptionKeyVersions).set({ status: "revoked", revokedAt: new Date(), revocationReason: reason }).where(and(eq(encryptionKeyVersions.tenantId, tenantId), eq(encryptionKeyVersions.keyId, keyId), eq(encryptionKeyVersions.status, "active")));
}
