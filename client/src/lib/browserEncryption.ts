import { x25519 } from "@noble/curves/ed25519.js";
import { gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const ENCRYPTED_PAYLOAD_TYPE = "pqsl.encrypted-payload" as const;
export const ENCRYPTED_PAYLOAD_VERSION = 2 as const;
export const KEM_ALGORITHM = "ML-KEM-1024" as const;
export const CLASSICAL_ALGORITHM = "X25519" as const;
export const KEY_AGREEMENT_ALGORITHM = "X25519+ML-KEM-1024" as const;
export const CONTENT_ALGORITHM = "AES-256-GCM" as const;
export const KEY_DERIVATION_ALGORITHM = "HKDF-SHA-256" as const;
export const ML_KEM_1024_PUBLIC_KEY_BYTES = 1568 as const;
export const SIGNATURE_ALGORITHM = "ML-DSA-65" as const;
export const SIGNED_PAYLOAD_TYPE = "pqsl.signed-encrypted-payload" as const;
export const SIGNED_PAYLOAD_VERSION = 1 as const;

export const PROTOTYPE_LIMITS = {
  maxDocumentBytes: 25 * 1024 * 1024,
  // Base64 expands a 25 MB binary payload; keep the file limit separate from the envelope limit.
  maxPackageBytes: 40 * 1024 * 1024,
  maxContentTypeBytes: 128,
} as const;

export type EncryptionErrorCode =
  | "INVALID_INPUT"
  | "UNSUPPORTED_PACKAGE"
  | "MALFORMED_PACKAGE"
  | "WRONG_RECIPIENT"
  | "AUTHENTICATION_FAILED"
  | "SIZE_LIMIT_EXCEEDED";

export class EncryptionError extends Error {
  readonly code: EncryptionErrorCode;

  constructor(code: EncryptionErrorCode, message: string) {
    super(message);
    this.name = "EncryptionError";
    this.code = code;
  }
}

export type SignatureErrorCode = "INVALID_SIGNATURE" | "MALFORMED_SIGNATURE" | "UNSUPPORTED_SIGNATURE";

export class SignatureError extends Error {
  readonly code: SignatureErrorCode;

  constructor(code: SignatureErrorCode, message: string) {
    super(message);
    this.name = "SignatureError";
    this.code = code;
  }
}

export type RecipientPublicKey = {
  kemAlgorithm: typeof KEM_ALGORITHM;
  classicalAlgorithm: typeof CLASSICAL_ALGORITHM;
  keyId: string;
  kemBytes: Uint8Array;
  classicalBytes: Uint8Array;
};

export type RecipientKeyPair = {
  publicKey: RecipientPublicKey;
  kemSecretKey: Uint8Array;
  classicalSecretKey: Uint8Array;
};

export type HybridEncapsulatedKey = {
  kemCiphertext: Uint8Array;
  ephemeralClassicalPublicKey: Uint8Array;
  sharedSecret: Uint8Array;
};

export type EncryptedPayloadPackage = {
  type: typeof ENCRYPTED_PAYLOAD_TYPE;
  version: typeof ENCRYPTED_PAYLOAD_VERSION;
  keyAgreementAlgorithm: typeof KEY_AGREEMENT_ALGORITHM;
  kemAlgorithm: typeof KEM_ALGORITHM;
  classicalAlgorithm: typeof CLASSICAL_ALGORITHM;
  keyDerivationAlgorithm: typeof KEY_DERIVATION_ALGORITHM;
  contentAlgorithm: typeof CONTENT_ALGORITHM;
  recipientKeyId: string;
  contentType: string;
  createdAt: string;
  payloadId: string;
  kemCiphertext: string;
  ephemeralClassicalPublicKey: string;
  nonce: string;
  ciphertext: string;
};

export type DecryptedPayload = {
  plaintext: Uint8Array;
  contentType: string;
  payloadId: string;
};

export type SigningPublicKey = {
  algorithm: typeof SIGNATURE_ALGORITHM;
  keyId: string;
  publicKeyBytes: Uint8Array;
};

export type SigningKeyPair = {
  publicKey: SigningPublicKey;
  secretKeyBytes: Uint8Array;
};

export type SignedEncryptedPayload = {
  type: typeof SIGNED_PAYLOAD_TYPE;
  version: typeof SIGNED_PAYLOAD_VERSION;
  signatureAlgorithm: typeof SIGNATURE_ALGORITHM;
  signerKeyId: string;
  signerPublicKey: string;
  serializedPackage: string;
  signature: string;
};

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const PACKAGE_METADATA_FIELDS = [
  "type",
  "version",
  "keyAgreementAlgorithm",
  "kemAlgorithm",
  "classicalAlgorithm",
  "keyDerivationAlgorithm",
  "contentAlgorithm",
  "recipientKeyId",
  "contentType",
  "createdAt",
  "payloadId",
] as const;

function fail(code: EncryptionErrorCode, message: string): never {
  throw new EncryptionError(code, message);
}

export function zeroizeBytes(bytes: Uint8Array | undefined): void {
  bytes?.fill(0);
}

function cloneBytes(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(bytes);
}

function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...Array.from(bytes.subarray(offset, offset + chunkSize)));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(value: unknown, field: string): Uint8Array {
  if (typeof value !== "string" || value.length === 0 || !/^[A-Za-z0-9_-]+$/.test(value)) {
    fail("MALFORMED_PACKAGE", `Invalid base64url field: ${field}`);
  }
  const remainder = value.length % 4;
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + (remainder === 0 ? "" : "=".repeat(4 - remainder));
  try {
    return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
  } catch {
    fail("MALFORMED_PACKAGE", `Invalid base64url field: ${field}`);
  }
}

function canonicalJson(value: Record<string, unknown>): string {
  return JSON.stringify(value, Object.keys(value).sort());
}

function keyIdFor(publicKey: Pick<RecipientPublicKey, "kemBytes" | "classicalBytes">): string {
  const material = new Uint8Array(publicKey.kemBytes.length + publicKey.classicalBytes.length);
  material.set(publicKey.kemBytes, 0);
  material.set(publicKey.classicalBytes, publicKey.kemBytes.length);
  try {
    return bytesToHex(sha256(material).slice(0, 16));
  } finally {
    zeroizeBytes(material);
  }
}

function metadataFor(pkg: Pick<EncryptedPayloadPackage, (typeof PACKAGE_METADATA_FIELDS)[number]>): Uint8Array {
  const metadata: Record<string, unknown> = {};
  for (const field of PACKAGE_METADATA_FIELDS) metadata[field] = pkg[field];
  return encoder.encode(canonicalJson(metadata));
}

function combineSharedSecrets(pqShared: Uint8Array, classicalShared: Uint8Array): Uint8Array {
  const combined = new Uint8Array(pqShared.length + classicalShared.length);
  combined.set(pqShared, 0);
  combined.set(classicalShared, pqShared.length);
  return combined;
}

function deriveHybridContentKey(combined: Uint8Array, payloadId: string): Uint8Array {
  try {
    return hkdf(
      sha256,
      combined,
      undefined,
      encoder.encode(`pqsl-hybrid-v${ENCRYPTED_PAYLOAD_VERSION}:${KEY_AGREEMENT_ALGORITHM}:${payloadId}`),
      32,
    );
  } finally {
    zeroizeBytes(combined);
  }
}

function unsignedPackageFields(pkg: EncryptedPayloadPackage): Record<string, unknown> {
  return {
    type: pkg.type,
    version: pkg.version,
    keyAgreementAlgorithm: pkg.keyAgreementAlgorithm,
    kemAlgorithm: pkg.kemAlgorithm,
    classicalAlgorithm: pkg.classicalAlgorithm,
    keyDerivationAlgorithm: pkg.keyDerivationAlgorithm,
    contentAlgorithm: pkg.contentAlgorithm,
    recipientKeyId: pkg.recipientKeyId,
    contentType: pkg.contentType,
    createdAt: pkg.createdAt,
    payloadId: pkg.payloadId,
    kemCiphertext: pkg.kemCiphertext,
    ephemeralClassicalPublicKey: pkg.ephemeralClassicalPublicKey,
    nonce: pkg.nonce,
    ciphertext: pkg.ciphertext,
  };
}

function assertPublicKey(publicKey: RecipientPublicKey): void {
  if (
    publicKey.kemAlgorithm !== KEM_ALGORITHM ||
    publicKey.classicalAlgorithm !== CLASSICAL_ALGORITHM ||
    publicKey.kemBytes.length !== ML_KEM_1024_PUBLIC_KEY_BYTES ||
    publicKey.classicalBytes.length !== 32 ||
    !/^[0-9a-f]{32}$/.test(publicKey.keyId)
  ) {
    fail("INVALID_INPUT", "Recipient hybrid public key is invalid");
  }
  if (keyIdFor(publicKey) !== publicKey.keyId) fail("INVALID_INPUT", "Recipient key identifier does not match its public key bytes");
}

export function validateRecipientPublicKey(publicKey: RecipientPublicKey): RecipientPublicKey {
  assertPublicKey(publicKey);
  return publicKey;
}

function assertPayloadBytes(plaintext: Uint8Array, maxBytes = PROTOTYPE_LIMITS.maxDocumentBytes): void {
  if (!(plaintext instanceof Uint8Array)) fail("INVALID_INPUT", "Plaintext must be a Uint8Array");
  if (plaintext.length === 0) fail("INVALID_INPUT", "Plaintext cannot be empty");
  if (plaintext.length > maxBytes) fail("SIZE_LIMIT_EXCEEDED", "Plaintext exceeds the browser prototype size limit");
}

function signatureKeyId(publicKeyBytes: Uint8Array): string {
  return bytesToHex(sha256(publicKeyBytes).slice(0, 16));
}

function signingEnvelopeMessage(envelope: Omit<SignedEncryptedPayload, "signature">): Uint8Array {
  return encoder.encode(canonicalJson(envelope));
}

function assertSigningPublicKey(publicKey: SigningPublicKey): void {
  if (publicKey.algorithm !== SIGNATURE_ALGORITHM || publicKey.publicKeyBytes.length !== ml_dsa65.lengths.publicKey || !/^[0-9a-f]{32}$/.test(publicKey.keyId)) {
    throw new SignatureError("MALFORMED_SIGNATURE", "ML-DSA signing public key is invalid");
  }
  if (signatureKeyId(publicKey.publicKeyBytes) !== publicKey.keyId) throw new SignatureError("MALFORMED_SIGNATURE", "Signing key identifier does not match its public key");
}

export function validateSigningPublicKey(publicKey: SigningPublicKey): SigningPublicKey {
  assertSigningPublicKey(publicKey);
  return publicKey;
}

export function generateSigningKeyPair(): SigningKeyPair {
  const generated = ml_dsa65.keygen();
  const publicKeyBytes = cloneBytes(generated.publicKey);
  const secretKeyBytes = cloneBytes(generated.secretKey);
  return { publicKey: { algorithm: SIGNATURE_ALGORITHM, keyId: signatureKeyId(publicKeyBytes), publicKeyBytes }, secretKeyBytes };
}

export function signMessageBytes(message: Uint8Array, signingKeyPair: SigningKeyPair): Uint8Array {
  assertSigningPublicKey(signingKeyPair.publicKey);
  if (signingKeyPair.secretKeyBytes.length !== ml_dsa65.lengths.secretKey) throw new SignatureError("MALFORMED_SIGNATURE", "ML-DSA signing secret key has an invalid length");
  try {
    return cloneBytes(ml_dsa65.sign(message, signingKeyPair.secretKeyBytes));
  } catch {
    throw new SignatureError("INVALID_SIGNATURE", "ML-DSA signing failed");
  }
}

export function verifyMessageBytes(message: Uint8Array, signature: Uint8Array, signer: SigningPublicKey): true {
  assertSigningPublicKey(signer);
  if (signature.length !== ml_dsa65.lengths.signature) throw new SignatureError("MALFORMED_SIGNATURE", "ML-DSA signature has an invalid length");
  try {
    if (!ml_dsa65.verify(signature, message, signer.publicKeyBytes)) throw new SignatureError("INVALID_SIGNATURE", "ML-DSA signature verification failed");
    return true;
  } catch (error) {
    if (error instanceof SignatureError) throw error;
    throw new SignatureError("INVALID_SIGNATURE", "ML-DSA signature verification failed");
  }
}

/** Extract the public verification key carried by an envelope. Trust binding remains external. */
export function signingPublicKeyFromEnvelope(signed: SignedEncryptedPayload): SigningPublicKey {
  if (!signed || signed.type !== SIGNED_PAYLOAD_TYPE || signed.version !== SIGNED_PAYLOAD_VERSION || signed.signatureAlgorithm !== SIGNATURE_ALGORITHM) {
    throw new SignatureError("UNSUPPORTED_SIGNATURE", "Unsupported signed-payload profile");
  }
  if (typeof signed.signerKeyId !== "string" || typeof signed.signerPublicKey !== "string") {
    throw new SignatureError("MALFORMED_SIGNATURE", "Signed package is missing signer public-key fields");
  }
  let publicKeyBytes: Uint8Array;
  try {
    publicKeyBytes = base64UrlToBytes(signed.signerPublicKey, "signerPublicKey");
  } catch {
    throw new SignatureError("MALFORMED_SIGNATURE", "Signed package contains an invalid signer public key");
  }
  try {
    const publicKey = { algorithm: SIGNATURE_ALGORITHM, keyId: signed.signerKeyId, publicKeyBytes } satisfies SigningPublicKey;
    assertSigningPublicKey(publicKey);
    return publicKey;
  } catch (error) {
    zeroizeBytes(publicKeyBytes);
    if (error instanceof SignatureError) throw error;
    throw new SignatureError("MALFORMED_SIGNATURE", "Signed package signer public key is invalid");
  }
}

export function signEncryptedPayload(pkg: EncryptedPayloadPackage | string, signingKeyPair: SigningKeyPair): SignedEncryptedPayload {
  assertSigningPublicKey(signingKeyPair.publicKey);
  if (signingKeyPair.secretKeyBytes.length !== ml_dsa65.lengths.secretKey) throw new SignatureError("MALFORMED_SIGNATURE", "ML-DSA signing secret key has an invalid length");
  const serializedPackage = typeof pkg === "string" ? serializeEncryptedPayload(parseEncryptedPayload(pkg)) : serializeEncryptedPayload(pkg);
  const unsignedEnvelope = {
    type: SIGNED_PAYLOAD_TYPE,
    version: SIGNED_PAYLOAD_VERSION,
    signatureAlgorithm: SIGNATURE_ALGORITHM,
    signerKeyId: signingKeyPair.publicKey.keyId,
    signerPublicKey: bytesToBase64Url(signingKeyPair.publicKey.publicKeyBytes),
    serializedPackage,
  } as const;
  const message = signingEnvelopeMessage(unsignedEnvelope);
  try {
    const signature = ml_dsa65.sign(message, signingKeyPair.secretKeyBytes);
    return { ...unsignedEnvelope, signature: bytesToBase64Url(signature) };
  } catch {
    throw new SignatureError("INVALID_SIGNATURE", "ML-DSA signing failed");
  } finally {
    zeroizeBytes(message);
  }
}

export function verifySignedEncryptedPayload(signed: SignedEncryptedPayload, signerPublicKey: SigningPublicKey): true {
  if (!signed || signed.type !== SIGNED_PAYLOAD_TYPE || signed.version !== SIGNED_PAYLOAD_VERSION || signed.signatureAlgorithm !== SIGNATURE_ALGORITHM) throw new SignatureError("UNSUPPORTED_SIGNATURE", "Unsupported signed-payload profile");
  if (signed.signerKeyId !== signerPublicKey.keyId) throw new SignatureError("INVALID_SIGNATURE", "Signed package is attributed to a different signer key");
  assertSigningPublicKey(signerPublicKey);
  if (typeof signed.serializedPackage !== "string" || typeof signed.signature !== "string" || typeof signed.signerPublicKey !== "string") throw new SignatureError("MALFORMED_SIGNATURE", "Signed package is missing required fields");
  let signature: Uint8Array;
  let embeddedPublicKey: Uint8Array;
  try {
    signature = base64UrlToBytes(signed.signature, "signature");
    embeddedPublicKey = base64UrlToBytes(signed.signerPublicKey, "signerPublicKey");
  } catch {
    throw new SignatureError("MALFORMED_SIGNATURE", "Signed package contains invalid base64url fields");
  }
  if (signature.length !== ml_dsa65.lengths.signature || embeddedPublicKey.length !== ml_dsa65.lengths.publicKey || bytesToHex(embeddedPublicKey) !== bytesToHex(signerPublicKey.publicKeyBytes)) throw new SignatureError("INVALID_SIGNATURE", "Signed package signer key does not match the trusted key");
  const message = signingEnvelopeMessage({ type: signed.type, version: signed.version, signatureAlgorithm: signed.signatureAlgorithm, signerKeyId: signed.signerKeyId, signerPublicKey: signed.signerPublicKey, serializedPackage: serializeEncryptedPayload(parseEncryptedPayload(signed.serializedPackage)) });
  try {
    if (!ml_dsa65.verify(signature, message, signerPublicKey.publicKeyBytes)) throw new SignatureError("INVALID_SIGNATURE", "ML-DSA signature verification failed");
    return true;
  } catch (error) {
    if (error instanceof SignatureError) throw error;
    throw new SignatureError("INVALID_SIGNATURE", "ML-DSA signature verification failed");
  } finally {
    zeroizeBytes(signature);
    zeroizeBytes(embeddedPublicKey);
    zeroizeBytes(message);
  }
}

function assertPackageShape(value: unknown): asserts value is EncryptedPayloadPackage {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("MALFORMED_PACKAGE", "Encrypted payload must be an object");
  const pkg = value as Partial<EncryptedPayloadPackage>;
  if (pkg.type === undefined || pkg.version === undefined) fail("MALFORMED_PACKAGE", "Package type and version are required");
  if (pkg.type !== ENCRYPTED_PAYLOAD_TYPE || pkg.version !== ENCRYPTED_PAYLOAD_VERSION) fail("UNSUPPORTED_PACKAGE", "Unsupported encrypted-payload type or version");
  for (const field of ["keyAgreementAlgorithm", "kemAlgorithm", "classicalAlgorithm", "keyDerivationAlgorithm", "contentAlgorithm", "recipientKeyId", "contentType", "createdAt", "payloadId", "kemCiphertext", "ephemeralClassicalPublicKey", "nonce", "ciphertext"] as const) {
    if (typeof pkg[field] !== "string" || pkg[field].length === 0) fail("MALFORMED_PACKAGE", `Missing package field: ${field}`);
  }
  if (pkg.keyAgreementAlgorithm !== KEY_AGREEMENT_ALGORITHM || pkg.kemAlgorithm !== KEM_ALGORITHM || pkg.classicalAlgorithm !== CLASSICAL_ALGORITHM || pkg.keyDerivationAlgorithm !== KEY_DERIVATION_ALGORITHM || pkg.contentAlgorithm !== CONTENT_ALGORITHM) fail("UNSUPPORTED_PACKAGE", "Unsupported encrypted-payload algorithm");
  if (!/^[0-9a-f]{32}$/.test(pkg.recipientKeyId!)) fail("MALFORMED_PACKAGE", "Invalid recipient key identifier");
  if (encoder.encode(pkg.contentType!).length > PROTOTYPE_LIMITS.maxContentTypeBytes) fail("SIZE_LIMIT_EXCEEDED", "Content type is too long");
  if (base64UrlToBytes(pkg.nonce, "nonce").length !== 12) fail("MALFORMED_PACKAGE", "AES-GCM nonce must be 12 bytes");
  if (base64UrlToBytes(pkg.ephemeralClassicalPublicKey, "ephemeralClassicalPublicKey").length !== 32) fail("MALFORMED_PACKAGE", "X25519 ephemeral public key must be 32 bytes");
  if (base64UrlToBytes(pkg.kemCiphertext, "kemCiphertext").length === 0) fail("MALFORMED_PACKAGE", "KEM ciphertext is empty");
  if (base64UrlToBytes(pkg.ciphertext, "ciphertext").length < 16) fail("MALFORMED_PACKAGE", "Ciphertext is missing an authentication tag");
  if (encoder.encode(JSON.stringify(pkg)).length > PROTOTYPE_LIMITS.maxPackageBytes) fail("SIZE_LIMIT_EXCEEDED", "Encrypted payload exceeds the package size limit");
}

export function generateRecipientKeyPair(): RecipientKeyPair {
  const kem = ml_kem1024.keygen();
  const classicalSecretKey = x25519.utils.randomSecretKey();
  const kemBytes = cloneBytes(kem.publicKey);
  const classicalBytes = cloneBytes(x25519.getPublicKey(classicalSecretKey));
  const publicKey = {
    kemAlgorithm: KEM_ALGORITHM,
    classicalAlgorithm: CLASSICAL_ALGORITHM,
    keyId: keyIdFor({ kemBytes, classicalBytes }),
    kemBytes,
    classicalBytes,
  } as const;
  return { publicKey, kemSecretKey: cloneBytes(kem.secretKey), classicalSecretKey };
}

export function encapsulateHybridKey(recipientPublicKey: RecipientPublicKey): HybridEncapsulatedKey {
  assertPublicKey(recipientPublicKey);
  const { cipherText: kemCiphertext, sharedSecret: pqShared } = ml_kem1024.encapsulate(recipientPublicKey.kemBytes);
  const ephemeralSecretKey = x25519.utils.randomSecretKey();
  const ephemeralClassicalPublicKey = x25519.getPublicKey(ephemeralSecretKey);
  const classicalShared = x25519.getSharedSecret(ephemeralSecretKey, recipientPublicKey.classicalBytes);
  const combined = combineSharedSecrets(pqShared, classicalShared);
  try {
    return { kemCiphertext: cloneBytes(kemCiphertext), ephemeralClassicalPublicKey: cloneBytes(ephemeralClassicalPublicKey), sharedSecret: cloneBytes(combined) };
  } finally {
    zeroizeBytes(pqShared);
    zeroizeBytes(classicalShared);
    zeroizeBytes(combined);
    zeroizeBytes(ephemeralSecretKey);
  }
}

export function encryptPayload(plaintext: Uint8Array, recipientPublicKey: RecipientPublicKey, options: { contentType?: string; now?: Date; maxPlaintextBytes?: number } = {}): EncryptedPayloadPackage {
  assertPayloadBytes(plaintext, options.maxPlaintextBytes);
  assertPublicKey(recipientPublicKey);
  const contentType = options.contentType ?? "application/octet-stream";
  if (!contentType || encoder.encode(contentType).length > PROTOTYPE_LIMITS.maxContentTypeBytes) fail("INVALID_INPUT", "Content type is invalid or too long");
  const payloadId = bytesToHex(randomBytes(16));
  const createdAt = (options.now ?? new Date()).toISOString();
  const { kemCiphertext, ephemeralClassicalPublicKey, sharedSecret: encapsulatedSecret } = encapsulateHybridKey(recipientPublicKey);
  let contentKey: Uint8Array | undefined;
  try {
    contentKey = deriveHybridContentKey(
      encapsulatedSecret,
      payloadId,
    );
    const metadata = {
      type: ENCRYPTED_PAYLOAD_TYPE,
      version: ENCRYPTED_PAYLOAD_VERSION,
      keyAgreementAlgorithm: KEY_AGREEMENT_ALGORITHM,
      kemAlgorithm: KEM_ALGORITHM,
      classicalAlgorithm: CLASSICAL_ALGORITHM,
      keyDerivationAlgorithm: KEY_DERIVATION_ALGORITHM,
      contentAlgorithm: CONTENT_ALGORITHM,
      recipientKeyId: recipientPublicKey.keyId,
      contentType,
      createdAt,
      payloadId,
    } as const;
    const nonce = randomBytes(12);
    const ciphertext = gcm(contentKey, nonce, metadataFor(metadata)).encrypt(plaintext);
    return { ...metadata, kemCiphertext: bytesToBase64Url(kemCiphertext), ephemeralClassicalPublicKey: bytesToBase64Url(ephemeralClassicalPublicKey), nonce: bytesToBase64Url(nonce), ciphertext: bytesToBase64Url(ciphertext) };
  } finally {
    zeroizeBytes(contentKey);
    zeroizeBytes(encapsulatedSecret);
  }
}

export function decryptPayload(pkg: EncryptedPayloadPackage, recipient: RecipientKeyPair): DecryptedPayload {
  assertPackageShape(pkg);
  assertPublicKey(recipient.publicKey);
  if (pkg.recipientKeyId !== recipient.publicKey.keyId) fail("WRONG_RECIPIENT", "Encrypted payload is addressed to a different recipient key");
  let pqShared: Uint8Array | undefined;
  let classicalShared: Uint8Array | undefined;
  let combined: Uint8Array | undefined;
  let contentKey: Uint8Array | undefined;
  try {
    pqShared = ml_kem1024.decapsulate(base64UrlToBytes(pkg.kemCiphertext, "kemCiphertext"), recipient.kemSecretKey);
    classicalShared = x25519.getSharedSecret(recipient.classicalSecretKey, base64UrlToBytes(pkg.ephemeralClassicalPublicKey, "ephemeralClassicalPublicKey"));
    combined = combineSharedSecrets(pqShared, classicalShared);
    contentKey = deriveHybridContentKey(combined, pkg.payloadId);
    const plaintext = gcm(contentKey, base64UrlToBytes(pkg.nonce, "nonce"), metadataFor(pkg)).decrypt(base64UrlToBytes(pkg.ciphertext, "ciphertext"));
    return { plaintext, contentType: pkg.contentType, payloadId: pkg.payloadId };
  } catch (error) {
    if (error instanceof EncryptionError) throw error;
    fail("AUTHENTICATION_FAILED", "Encrypted payload authentication failed");
  } finally {
    zeroizeBytes(pqShared);
    zeroizeBytes(classicalShared);
    zeroizeBytes(combined);
    zeroizeBytes(contentKey);
  }
}

export function serializeEncryptedPayload(pkg: EncryptedPayloadPackage): string {
  assertPackageShape(pkg);
  return `${canonicalJson(unsignedPackageFields(pkg))}\n`;
}

export function parseEncryptedPayload(serialized: string): EncryptedPayloadPackage {
  if (typeof serialized !== "string") fail("INVALID_INPUT", "Serialized payload must be a string");
  if (encoder.encode(serialized).length > PROTOTYPE_LIMITS.maxPackageBytes) fail("SIZE_LIMIT_EXCEEDED", "Serialized payload exceeds the package size limit");
  let parsed: unknown;
  try {
    parsed = JSON.parse(serialized);
  } catch {
    fail("MALFORMED_PACKAGE", "Serialized payload is not valid JSON");
  }
  assertPackageShape(parsed);
  return parsed;
}

export function packageFingerprint(pkg: EncryptedPayloadPackage): string {
  return bytesToHex(sha256(encoder.encode(serializeEncryptedPayload(pkg))));
}

export function createReplayGuard() {
  const seenPayloadIds = new Set<string>();
  return {
    accept(pkg: EncryptedPayloadPackage): boolean {
      assertPackageShape(pkg);
      if (seenPayloadIds.has(pkg.payloadId)) return false;
      seenPayloadIds.add(pkg.payloadId);
      return true;
    },
    clear(): void {
      seenPayloadIds.clear();
    },
  };
}

export function bytesFromText(text: string): Uint8Array {
  if (typeof text !== "string") fail("INVALID_INPUT", "Text input must be a string");
  return encoder.encode(text);
}

export function textFromBytes(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) fail("INVALID_INPUT", "Bytes input must be a Uint8Array");
  return decoder.decode(bytes);
}
