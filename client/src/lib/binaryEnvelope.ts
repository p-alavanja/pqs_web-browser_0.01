import {
  type RecipientKeyPair,
  type RecipientPublicKey,
  type SigningKeyPair,
  type SigningPublicKey,
  EncryptionError,
  SignatureError,
  decryptPayload,
  encryptPayload,
  signMessageBytes,
  validateSigningPublicKey,
  verifyMessageBytes,
  zeroizeBytes,
} from "./browserEncryption";

export const PQS_MAGIC = new Uint8Array([0x50, 0x51, 0x53, 0x31]);
export const PQS_FORMAT_VERSION = 1 as const;
export const PQS_MAX_FILE_BYTES = 25 * 1024 * 1024;
export const PQS_MAX_HEADER_BYTES = 128 * 1024;
const PQS_MAX_PAYLOAD_BYTES = PQS_MAX_FILE_BYTES + 4096 + 16;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const HEADER_FIELDS = ["format", "version", "payloadId", "recipientKeyId", "contentAlgorithm", "keyAgreementAlgorithm", "keyDerivationAlgorithm", "kemCiphertext", "ephemeralClassicalPublicKey", "nonce", "signerKeyId", "signerPublicKey", "signature"] as const;

type BinaryEnvelopeHeader = {
  format: "pqs.binary-envelope";
  version: typeof PQS_FORMAT_VERSION;
  payloadId: string;
  recipientKeyId: string;
  contentAlgorithm: "AES-256-GCM";
  keyAgreementAlgorithm: "X25519+ML-KEM-1024";
  keyDerivationAlgorithm: "HKDF-SHA-256";
  kemCiphertext: string;
  ephemeralClassicalPublicKey: string;
  nonce: string;
  signerKeyId: string;
  signerPublicKey: string;
  signature: string;
};

type ProtectedFileMetadata = { fileName: string; contentType: string; fileSize: number };

export type BinaryEncryptedFile = {
  packageBytes: ArrayBuffer;
  packageId: string;
  fileName: string;
  contentType: string;
  fileSize: number;
  signerKeyId: string;
};

export type BinaryDecryptedFile = {
  fileBytes: ArrayBuffer;
  fileName: string;
  contentType: string;
  fileSize: number;
  packageId: string;
  signerKeyId: string;
};

export type ParsedBinaryEnvelope = {
  header: BinaryEnvelopeHeader;
  headerBytes: Uint8Array;
  payload: Uint8Array;
  signer: SigningPublicKey;
  signature: Uint8Array;
};

function fail(code: "INVALID_INPUT" | "MALFORMED_PACKAGE" | "UNSUPPORTED_PACKAGE" | "SIZE_LIMIT_EXCEEDED" | "AUTHENTICATION_FAILED", message: string): never {
  throw new EncryptionError(code, message);
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) binary += String.fromCharCode(...Array.from(bytes.subarray(offset, offset + 0x8000)));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value: unknown, field: string): Uint8Array {
  if (typeof value !== "string" || value.length === 0 || !/^[A-Za-z0-9_-]+$/.test(value)) fail("MALFORMED_PACKAGE", `Invalid base64url field: ${field}`);
  const remainder = value.length % 4;
  try {
    const padded = value.replace(/-/g, "+").replace(/_/g, "/") + (remainder === 0 ? "" : "=".repeat(4 - remainder));
    return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
  } catch {
    fail("MALFORMED_PACKAGE", `Invalid base64url field: ${field}`);
  }
}

function canonicalJson(value: Record<string, unknown>): Uint8Array {
  return encoder.encode(JSON.stringify(value, Object.keys(value).sort()));
}

function canonicalHeader(header: BinaryEnvelopeHeader): Uint8Array {
  const fields: Record<string, unknown> = {};
  for (const field of HEADER_FIELDS) fields[field] = header[field];
  return canonicalJson(fields);
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) { result.set(part, offset); offset += part.length; }
  return result;
}

function writeU32(value: number): Uint8Array {
  const result = new Uint8Array(4);
  new DataView(result.buffer).setUint32(0, value, false);
  return result;
}

function readU32(bytes: Uint8Array, offset: number): number {
  if (offset + 4 > bytes.length) fail("MALFORMED_PACKAGE", "Binary package is truncated before the header length");
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(offset, false);
}

function validateFileName(fileName: string): string {
  if (!fileName || fileName.length > 255 || fileName.includes("\0") || fileName.includes("/") || fileName.includes("\\")) fail("INVALID_INPUT", "File name is invalid");
  return fileName;
}

function validateContentType(contentType: string): string {
  if (!contentType || contentType.length > 128 || contentType.includes("\0")) fail("INVALID_INPUT", "File MIME type is invalid");
  return contentType;
}

function validateHeader(value: unknown): asserts value is BinaryEnvelopeHeader {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("MALFORMED_PACKAGE", "Binary package header is not an object");
  const header = value as Partial<BinaryEnvelopeHeader>;
  if (header.format !== "pqs.binary-envelope") fail("UNSUPPORTED_PACKAGE", "Unsupported binary package format");
  if (header.version !== PQS_FORMAT_VERSION) fail("UNSUPPORTED_PACKAGE", "Unsupported binary package version");
  for (const field of HEADER_FIELDS) {
    if (field === "version") {
      if (typeof header[field] !== "number") fail("MALFORMED_PACKAGE", `Binary package header is missing ${field}`);
    } else if (typeof header[field] !== "string" || header[field].length === 0) {
      fail("MALFORMED_PACKAGE", `Binary package header is missing ${field}`);
    }
  }
  if (header.contentAlgorithm !== "AES-256-GCM" || header.keyAgreementAlgorithm !== "X25519+ML-KEM-1024" || header.keyDerivationAlgorithm !== "HKDF-SHA-256") fail("UNSUPPORTED_PACKAGE", "Unsupported binary package cryptographic profile");
}

function buildEnvelope(header: BinaryEnvelopeHeader, payload: Uint8Array): ArrayBuffer {
  const headerBytes = canonicalHeader(header);
  if (headerBytes.length > PQS_MAX_HEADER_BYTES) fail("SIZE_LIMIT_EXCEEDED", "Binary package header is too large");
  return concatBytes(PQS_MAGIC, new Uint8Array([PQS_FORMAT_VERSION]), writeU32(headerBytes.length), headerBytes, payload).buffer as ArrayBuffer;
}

function signingBytes(header: BinaryEnvelopeHeader, payload: Uint8Array): Uint8Array {
  return concatBytes(canonicalHeader({ ...header, signature: "" }), payload);
}

function packProtectedPlaintext(fileBytes: Uint8Array, fileName: string, contentType: string): Uint8Array {
  const metadata = encoder.encode(JSON.stringify({ fileName, contentType, fileSize: fileBytes.length } satisfies ProtectedFileMetadata));
  if (metadata.length > 4096) fail("SIZE_LIMIT_EXCEEDED", "Protected file metadata is too large");
  return concatBytes(writeU32(metadata.length), metadata, fileBytes);
}

function unpackProtectedPlaintext(bytes: Uint8Array): { fileBytes: Uint8Array; metadata: ProtectedFileMetadata } {
  if (bytes.length < 4) fail("MALFORMED_PACKAGE", "Protected file payload is truncated");
  const metadataLength = readU32(bytes, 0);
  if (metadataLength === 0 || metadataLength > 4096 || metadataLength + 4 > bytes.length) fail("MALFORMED_PACKAGE", "Protected file metadata length is invalid");
  let value: unknown;
  try { value = JSON.parse(decoder.decode(bytes.slice(4, 4 + metadataLength))); } catch { fail("MALFORMED_PACKAGE", "Protected file metadata is invalid"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("MALFORMED_PACKAGE", "Protected file metadata is malformed");
  const metadata = value as Partial<ProtectedFileMetadata>;
  if (typeof metadata.fileName !== "string" || typeof metadata.contentType !== "string" || typeof metadata.fileSize !== "number") fail("MALFORMED_PACKAGE", "Protected file metadata is incomplete");
  validateFileName(metadata.fileName); validateContentType(metadata.contentType);
  if (!Number.isSafeInteger(metadata.fileSize) || metadata.fileSize < 1 || metadata.fileSize > PQS_MAX_FILE_BYTES) fail("SIZE_LIMIT_EXCEEDED", "Protected file size is outside the browser limit");
  const fileBytes = bytes.slice(4 + metadataLength);
  if (fileBytes.length !== metadata.fileSize) fail("AUTHENTICATION_FAILED", "Protected file size does not match its metadata");
  return { fileBytes, metadata: metadata as ProtectedFileMetadata };
}

function encryptedPackageFromEnvelope(parsed: ParsedBinaryEnvelope): Parameters<typeof decryptPayload>[0] {
  return {
    type: "pqsl.encrypted-payload",
    version: 2,
    keyAgreementAlgorithm: parsed.header.keyAgreementAlgorithm,
    kemAlgorithm: "ML-KEM-1024",
    classicalAlgorithm: "X25519",
    keyDerivationAlgorithm: parsed.header.keyDerivationAlgorithm,
    contentAlgorithm: parsed.header.contentAlgorithm,
    recipientKeyId: parsed.header.recipientKeyId,
    contentType: "application/octet-stream",
    createdAt: new Date(0).toISOString(),
    payloadId: parsed.header.payloadId,
    kemCiphertext: parsed.header.kemCiphertext,
    ephemeralClassicalPublicKey: parsed.header.ephemeralClassicalPublicKey,
    nonce: parsed.header.nonce,
    ciphertext: toBase64Url(parsed.payload),
  };
}

export function parseBinaryEnvelope(packageBytes: ArrayBuffer | Uint8Array): ParsedBinaryEnvelope {
  const bytes = packageBytes instanceof Uint8Array ? packageBytes : new Uint8Array(packageBytes);
  if (bytes.length < 9) fail("MALFORMED_PACKAGE", "Binary package is truncated");
  if (!PQS_MAGIC.every((byte, index) => bytes[index] === byte)) fail("MALFORMED_PACKAGE", "Binary package magic bytes are invalid");
  if (bytes[4] !== PQS_FORMAT_VERSION) fail("UNSUPPORTED_PACKAGE", "Unsupported binary package version");
  const headerLength = readU32(bytes, 5);
  if (headerLength === 0 || headerLength > PQS_MAX_HEADER_BYTES || 9 + headerLength > bytes.length) fail("MALFORMED_PACKAGE", "Binary package header length is invalid");
  const headerBytes = bytes.slice(9, 9 + headerLength);
  let headerValue: unknown;
  try { headerValue = JSON.parse(decoder.decode(headerBytes)); } catch { fail("MALFORMED_PACKAGE", "Binary package header is not valid UTF-8 JSON"); }
  validateHeader(headerValue);
  const payload = bytes.slice(9 + headerLength);
  if (payload.length < 16 || payload.length > PQS_MAX_PAYLOAD_BYTES) fail(payload.length > PQS_MAX_PAYLOAD_BYTES ? "SIZE_LIMIT_EXCEEDED" : "MALFORMED_PACKAGE", "Binary package payload length is invalid");
  const signerPublicKeyBytes = fromBase64Url(headerValue.signerPublicKey, "signerPublicKey");
  const signature = fromBase64Url(headerValue.signature, "signature");
  if (signature.length === 0) fail("MALFORMED_PACKAGE", "Binary package signature is missing");
  const signer: SigningPublicKey = validateSigningPublicKey({ algorithm: "ML-DSA-65", keyId: headerValue.signerKeyId, publicKeyBytes: signerPublicKeyBytes });
  return { header: headerValue, headerBytes, payload, signer, signature };
}

export function encryptBinaryFile(fileBytes: ArrayBuffer, fileName: string, contentType: string, recipientPublicKey: RecipientPublicKey, signer: SigningKeyPair): BinaryEncryptedFile {
  const bytes = new Uint8Array(fileBytes);
  if (bytes.length === 0) fail("INVALID_INPUT", "File cannot be empty");
  if (bytes.length > PQS_MAX_FILE_BYTES) fail("SIZE_LIMIT_EXCEEDED", "This browser prototype supports files up to 25 MB.");
  validateFileName(fileName); validateContentType(contentType);
  const protectedPlaintext = packProtectedPlaintext(bytes, fileName, contentType);
  // The binary header intentionally omits timestamps and file metadata. Use a fixed
  // internal AAD context so decryption can reconstruct the exact hybrid package.
  const encrypted = encryptPayload(protectedPlaintext, recipientPublicKey, { contentType: "application/octet-stream", now: new Date(0), maxPlaintextBytes: PQS_MAX_FILE_BYTES + 4096 });
  let signature: Uint8Array | undefined;
  let signingInput: Uint8Array | undefined;
  try {
    const ciphertext = fromBase64Url(encrypted.ciphertext, "ciphertext");
    const header: BinaryEnvelopeHeader = { format: "pqs.binary-envelope", version: PQS_FORMAT_VERSION, payloadId: encrypted.payloadId, recipientKeyId: encrypted.recipientKeyId, contentAlgorithm: "AES-256-GCM", keyAgreementAlgorithm: "X25519+ML-KEM-1024", keyDerivationAlgorithm: "HKDF-SHA-256", kemCiphertext: encrypted.kemCiphertext, ephemeralClassicalPublicKey: encrypted.ephemeralClassicalPublicKey, nonce: encrypted.nonce, signerKeyId: signer.publicKey.keyId, signerPublicKey: toBase64Url(signer.publicKey.publicKeyBytes), signature: "" };
    signingInput = signingBytes(header, ciphertext);
    signature = signMessageBytes(signingInput, signer);
    header.signature = toBase64Url(signature);
    return { packageBytes: buildEnvelope(header, ciphertext), packageId: encrypted.payloadId, fileName, contentType, fileSize: bytes.length, signerKeyId: signer.publicKey.keyId };
  } finally {
    zeroizeBytes(protectedPlaintext); zeroizeBytes(signingInput); zeroizeBytes(signature);
  }
}

export function decryptBinaryFile(packageBytes: ArrayBuffer, recipient: RecipientKeyPair): BinaryDecryptedFile {
  const parsed = parseBinaryEnvelope(packageBytes);
  let verificationInput: Uint8Array | undefined;
  try {
    verificationInput = signingBytes(parsed.header, parsed.payload);
    verifyMessageBytes(verificationInput, parsed.signature, parsed.signer);
  } catch (error) {
    if (error instanceof SignatureError) throw error;
    throw new SignatureError("INVALID_SIGNATURE", "Binary package signature verification failed");
  } finally {
    zeroizeBytes(verificationInput);
  }
  const recovered = decryptPayload(encryptedPackageFromEnvelope(parsed), recipient);
  const unpacked = unpackProtectedPlaintext(recovered.plaintext);
  return { fileBytes: new Uint8Array(unpacked.fileBytes).buffer as ArrayBuffer, fileName: unpacked.metadata.fileName, contentType: unpacked.metadata.contentType, fileSize: unpacked.metadata.fileSize, packageId: parsed.header.payloadId, signerKeyId: parsed.header.signerKeyId };
}
