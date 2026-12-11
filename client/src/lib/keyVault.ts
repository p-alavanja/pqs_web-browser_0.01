import { gcm } from "@noble/ciphers/aes.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { EncryptionError, type RecipientKeyPair, type SigningKeyPair } from "./browserEncryption";

export const KEY_VAULT_TYPE = "pqsl.encrypted-key-vault" as const;
export const KEY_VAULT_VERSION = 1 as const;
export const KEY_VAULT_KDF = "PBKDF2-SHA-256" as const;
export const KEY_VAULT_PRF_KDF = "WebAuthn-PRF-SHA-256" as const;
export const KEY_VAULT_CIPHER = "AES-256-GCM" as const;
export const KEY_VAULT_PBKDF2_ITERATIONS = 600_000 as const;

export type WorkerVaultMaterial = {
  recipient: RecipientKeyPair;
  signer: SigningKeyPair;
};

export type EncryptedKeyVault = {
  type: typeof KEY_VAULT_TYPE;
  version: typeof KEY_VAULT_VERSION;
  kdf: typeof KEY_VAULT_KDF | typeof KEY_VAULT_PRF_KDF;
  iterations: number;
  salt: string;
  nonce: string;
  ciphertext: string;
};

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function randomBytes(length: number): Uint8Array {
  const result = new Uint8Array(length);
  crypto.getRandomValues(result);
  return result;
}

function encode(bytes: Uint8Array): string {
  let binary = "";
  for (let index = 0; index < bytes.length; index += 1) binary += String.fromCharCode(bytes[index] ?? 0);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decode(value: unknown, field: string): Uint8Array {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) throw new EncryptionError("MALFORMED_PACKAGE", `Vault field ${field} is malformed`);
  const remainder = value.length % 4;
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + (remainder === 0 ? "" : "=".repeat(4 - remainder));
  try { return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0)); }
  catch { throw new EncryptionError("MALFORMED_PACKAGE", `Vault field ${field} is malformed`); }
}

function requirePassphrase(passphrase: string): void {
  if (typeof passphrase !== "string" || passphrase.length < 12) throw new EncryptionError("INVALID_INPUT", "Vault passphrase must contain at least 12 characters");
}

function derivePasswordKey(passphrase: string, salt: Uint8Array, iterations: number): Uint8Array {
  requirePassphrase(passphrase);
  if (!Number.isInteger(iterations) || iterations < 300_000 || iterations > 2_000_000) throw new EncryptionError("MALFORMED_PACKAGE", "Vault KDF iteration count is outside the allowed range");
  return pbkdf2(sha256, encoder.encode(passphrase), salt, { c: iterations, dkLen: 32 });
}

function materialToJson(material: WorkerVaultMaterial): string {
  return JSON.stringify({
    recipient: {
      publicKey: { kemAlgorithm: material.recipient.publicKey.kemAlgorithm, classicalAlgorithm: material.recipient.publicKey.classicalAlgorithm, keyId: material.recipient.publicKey.keyId, kemBytes: encode(material.recipient.publicKey.kemBytes), classicalBytes: encode(material.recipient.publicKey.classicalBytes) },
      kemSecretKey: encode(material.recipient.kemSecretKey),
      classicalSecretKey: encode(material.recipient.classicalSecretKey),
    },
    signer: { publicKey: { algorithm: material.signer.publicKey.algorithm, keyId: material.signer.publicKey.keyId, publicKeyBytes: encode(material.signer.publicKey.publicKeyBytes) }, secretKeyBytes: encode(material.signer.secretKeyBytes) },
  });
}

export function createEncryptedKeyVault(material: WorkerVaultMaterial, passphrase: string): string {
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = derivePasswordKey(passphrase, salt, KEY_VAULT_PBKDF2_ITERATIONS);
  const plaintext = encoder.encode(materialToJson(material));
  try {
    const ciphertext = gcm(key, nonce).encrypt(plaintext);
    return JSON.stringify({ type: KEY_VAULT_TYPE, version: KEY_VAULT_VERSION, kdf: KEY_VAULT_KDF, iterations: KEY_VAULT_PBKDF2_ITERATIONS, salt: encode(salt), nonce: encode(nonce), ciphertext: encode(ciphertext) } satisfies EncryptedKeyVault);
  } finally {
    key.fill(0); plaintext.fill(0); salt.fill(0); nonce.fill(0);
  }
}

export function createEncryptedKeyVaultWithPrf(material: WorkerVaultMaterial, prfOutput: Uint8Array): string {
  if (!(prfOutput instanceof Uint8Array) || prfOutput.length < 32) throw new EncryptionError("INVALID_INPUT", "Passkey PRF output is unavailable or too short");
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const combined = new Uint8Array(prfOutput.length + salt.length);
  combined.set(prfOutput, 0); combined.set(salt, prfOutput.length);
  const key = sha256(combined);
  const plaintext = encoder.encode(materialToJson(material));
  try {
    const ciphertext = gcm(key, nonce).encrypt(plaintext);
    return JSON.stringify({ type: KEY_VAULT_TYPE, version: KEY_VAULT_VERSION, kdf: KEY_VAULT_PRF_KDF, iterations: 0, salt: encode(salt), nonce: encode(nonce), ciphertext: encode(ciphertext) } satisfies EncryptedKeyVault);
  } finally {
    key.fill(0); combined.fill(0); plaintext.fill(0); salt.fill(0); nonce.fill(0);
  }
}

function parseVault(blob: string): EncryptedKeyVault {
  let value: unknown;
  try { value = JSON.parse(blob); } catch { throw new EncryptionError("MALFORMED_PACKAGE", "Encrypted vault is not valid JSON"); }
  if (!value || typeof value !== "object") throw new EncryptionError("MALFORMED_PACKAGE", "Encrypted vault is malformed");
  const vault = value as Partial<EncryptedKeyVault>;
  if (vault.type !== KEY_VAULT_TYPE || vault.version !== KEY_VAULT_VERSION || (vault.kdf !== KEY_VAULT_KDF && vault.kdf !== KEY_VAULT_PRF_KDF) || typeof vault.iterations !== "number") throw new EncryptionError("UNSUPPORTED_PACKAGE", "Unsupported encrypted vault profile");
  return vault as EncryptedKeyVault;
}

function openVaultWithKey(blob: string, key: Uint8Array): WorkerVaultMaterial {
  const vault = parseVault(blob);
  const salt = decode(vault.salt, "salt");
  const nonce = decode(vault.nonce, "nonce");
  const ciphertext = decode(vault.ciphertext, "ciphertext");
  try {
    let plaintext: Uint8Array;
    try { plaintext = gcm(key, nonce).decrypt(ciphertext); }
    catch { throw new EncryptionError("AUTHENTICATION_FAILED", "Encrypted vault passphrase or integrity check failed"); }
    try {
      const value = JSON.parse(decoder.decode(plaintext)) as { recipient?: Record<string, unknown>; signer?: Record<string, unknown> };
      const recipient = value.recipient as { publicKey?: Record<string, unknown>; kemSecretKey?: string; classicalSecretKey?: string } | undefined;
      const signer = value.signer as { publicKey?: Record<string, unknown>; secretKeyBytes?: string } | undefined;
      if (!recipient?.publicKey || typeof recipient.kemSecretKey !== "string" || typeof recipient.classicalSecretKey !== "string" || !signer?.publicKey || typeof signer.secretKeyBytes !== "string") throw new Error("missing key fields");
      const publicKey = recipient.publicKey;
      const signerPublicKey = signer.publicKey;
      return {
        recipient: { publicKey: { kemAlgorithm: publicKey["kemAlgorithm"] as never, classicalAlgorithm: publicKey["classicalAlgorithm"] as never, keyId: publicKey["keyId"] as string, kemBytes: decode(publicKey["kemBytes"], "kemBytes"), classicalBytes: decode(publicKey["classicalBytes"], "classicalBytes") }, kemSecretKey: decode(recipient.kemSecretKey, "kemSecretKey"), classicalSecretKey: decode(recipient.classicalSecretKey, "classicalSecretKey") },
        signer: { publicKey: { algorithm: signerPublicKey["algorithm"] as never, keyId: signerPublicKey["keyId"] as string, publicKeyBytes: decode(signerPublicKey["publicKeyBytes"], "publicKeyBytes") }, secretKeyBytes: decode(signer.secretKeyBytes, "secretKeyBytes") },
      };
    } catch { throw new EncryptionError("MALFORMED_PACKAGE", "Encrypted vault contents are malformed"); }
    finally { plaintext.fill(0); }
  } finally {
    key.fill(0); salt.fill(0); nonce.fill(0); ciphertext.fill(0);
  }
}

export function openEncryptedKeyVault(blob: string, passphrase: string): WorkerVaultMaterial {
  const vault = parseVault(blob);
  if (vault.kdf !== KEY_VAULT_KDF) throw new EncryptionError("UNSUPPORTED_PACKAGE", "This vault requires a WebAuthn PRF unlock ceremony");
  const salt = decode(vault.salt, "salt");
  const key = derivePasswordKey(passphrase, salt, vault.iterations);
  salt.fill(0);
  return openVaultWithKey(blob, key);
}

export function openEncryptedKeyVaultWithPrf(blob: string, prfOutput: Uint8Array): WorkerVaultMaterial {
  const vault = parseVault(blob);
  if (vault.kdf !== KEY_VAULT_PRF_KDF || !(prfOutput instanceof Uint8Array) || prfOutput.length < 32) throw new EncryptionError("INVALID_INPUT", "A WebAuthn PRF output is required for this vault");
  const salt = decode(vault.salt, "salt");
  const combined = new Uint8Array(prfOutput.length + salt.length);
  combined.set(prfOutput); combined.set(salt, prfOutput.length);
  const key = sha256(combined);
  combined.fill(0); salt.fill(0);
  return openVaultWithKey(blob, key);
}

export function clearVaultBlob(): void {
  // Callers must remove the blob from IndexedDB/storage; decrypted material is worker-owned and zeroized on worker close.
}
