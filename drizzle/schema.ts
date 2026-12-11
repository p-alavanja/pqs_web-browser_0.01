import {
  bigint,
  index,
  int,
  mysqlEnum,
  mysqlTable,
  text,
  timestamp,
  varchar,
} from "drizzle-orm/mysql-core";

export const users = mysqlTable("users", {
  id: int("id").autoincrement().primaryKey(),
  openId: varchar("openId", { length: 64 }).notNull().unique(),
  name: text("name"),
  email: varchar("email", { length: 320 }),
  loginMethod: varchar("loginMethod", { length: 64 }),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  lastSignedIn: timestamp("lastSignedIn").defaultNow().notNull(),
});

export type User = typeof users.$inferSelect;
export type InsertUser = typeof users.$inferInsert;

export const tenants = mysqlTable(
  "tenants",
  {
    id: int("id").autoincrement().primaryKey(),
    userId: int("userId").notNull(),
    name: varchar("name", { length: 200 }).notNull(),
    status: mysqlEnum("status", ["active", "suspended"]).default("active").notNull(),
    kemPublicKey: text("kemPublicKey"),
    x25519PublicKey: text("x25519PublicKey"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => ({ userIdx: index("tenants_user_idx").on(table.userId) }),
);

export type Tenant = typeof tenants.$inferSelect;
export type InsertTenant = typeof tenants.$inferInsert;

export const encryptedPackages = mysqlTable(
  "encryptedPackages",
  {
    id: bigint("id", { mode: "number" }).autoincrement().primaryKey(),
    tenantId: int("tenantId").notNull(),
    packageId: varchar("packageId", { length: 128 }).notNull().unique(),
    payloadId: varchar("payloadId", { length: 128 }).notNull(),
    recipientKeyId: varchar("recipientKeyId", { length: 64 }).notNull(),
    fingerprint: varchar("fingerprint", { length: 128 }).notNull(),
    serializedPackage: text("serializedPackage").notNull(),
    signedPackage: text("signedPackage"),
    metadata: text("metadata"),
    expiresAt: timestamp("expiresAt"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => ({
    tenantIdx: index("encrypted_packages_tenant_idx").on(table.tenantId),
    payloadIdx: index("encrypted_packages_payload_idx").on(table.tenantId, table.payloadId),
    expiryIdx: index("encrypted_packages_expiry_idx").on(table.expiresAt),
  }),
);

export type EncryptedPackage = typeof encryptedPackages.$inferSelect;

export const encryptionKeyVersions = mysqlTable(
  "encryptionKeyVersions",
  {
    id: bigint("id", { mode: "number" }).autoincrement().primaryKey(),
    tenantId: int("tenantId").notNull(),
    keyId: varchar("keyId", { length: 64 }).notNull().unique(),
    kemAlgorithm: varchar("kemAlgorithm", { length: 32 }).notNull(),
    classicalAlgorithm: varchar("classicalAlgorithm", { length: 32 }).notNull(),
    kemPublicKey: text("kemPublicKey").notNull(),
    classicalPublicKey: text("classicalPublicKey").notNull(),
    signerAlgorithm: varchar("signerAlgorithm", { length: 32 }),
    signerPublicKey: text("signerPublicKey"),
    status: mysqlEnum("encryptionKeyStatus", ["active", "rotated", "revoked"]).default("active").notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    rotatedAt: timestamp("rotatedAt"),
    revokedAt: timestamp("revokedAt"),
    revocationReason: varchar("revocationReason", { length: 500 }),
  },
  (table) => ({ statusIdx: index("encryption_keys_tenant_status_idx").on(table.tenantId, table.status) }),
);

export type EncryptionKeyVersion = typeof encryptionKeyVersions.$inferSelect;
