import {
  type EncryptedPayloadPackage,
  type RecipientKeyPair,
  type RecipientPublicKey,
  type SignedEncryptedPayload,
  CLASSICAL_ALGORITHM,
  KEM_ALGORITHM,
  decryptPayload,
  encryptPayload,
  generateRecipientKeyPair,
  packageFingerprint,
  parseEncryptedPayload,
  serializeEncryptedPayload,
  signingPublicKeyFromEnvelope,
  textFromBytes,
  validateRecipientPublicKey,
} from "./browserEncryption";
import { createWorkerCryptoClient, type WorkerCryptoClient } from "./encryptionWorkerClient";
import type { BinaryDecryptedFile, BinaryEncryptedFile } from "./binaryEnvelope";

export type LocalEncryptionSession = {
  recipient: RecipientKeyPair;
};

export type LocalEncryptionResult = {
  encryptedPackage: EncryptedPayloadPackage;
  serializedPackage: string;
  fingerprint: string;
  payloadId: string;
  contentType: string;
  plaintextPreview: string;
};

export type RecipientKeyDirectory = {
  getRecipientPublicKey(recipientId: string): Promise<RecipientPublicKey>;
};

export type CiphertextPackageTransport = {
  storeEncryptedPackage(packageId: string, serializedPackage: string, options?: EncryptedPackageSubmissionOptions): Promise<void>;
  retrieveEncryptedPackage(packageId: string): Promise<string>;
  retrieveEncryptedPackageWithEnvelope?(packageId: string): Promise<RetrievedEncryptedPackage>;
};

export type EncryptedPackageSubmissionOptions = {
  signedPackage?: SignedEncryptedPayload;
  metadata?: Record<string, string>;
};

export type RetrievedEncryptedPackage = {
  serializedPackage: string;
  signedPackage?: SignedEncryptedPayload;
  metadata?: Record<string, string>;
};

export type EncryptedPayloadTransport = RecipientKeyDirectory & CiphertextPackageTransport;

export type HttpEncryptedPayloadTransportOptions = {
  baseUrl: string;
  fetchImpl?: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
  headers?: HeadersInit;
};

export type EncryptionTransportErrorKind = "NETWORK" | "HTTP" | "PROTOCOL";

export class EncryptionTransportError extends Error {
  readonly kind: EncryptionTransportErrorKind;
  readonly status?: number;

  constructor(kind: EncryptionTransportErrorKind, message: string, status?: number) {
    super(message);
    this.name = "EncryptionTransportError";
    this.kind = kind;
    this.status = status;
  }
}

export type SentEncryptedPackage = {
  packageId: string;
  fingerprint: string;
  recipientKeyId: string;
  serializedPackage: string;
};

export type SignedEncryptedPackageSubmission = {
  packageId: string;
  serializedPackage: string;
  signedPackage: SignedEncryptedPayload;
  metadata?: Record<string, string>;
};

export type WorkerApplicationSession = {
  crypto: WorkerCryptoClient;
  publicState: WorkerCryptoClient["publicState"];
};

export type PackageSignatureStatus = "not-signed" | "valid" | "invalid";

export type ReceivedEncryptedPackage = {
  decrypted?: LocalEncryptionResult;
  signatureStatus: PackageSignatureStatus;
  signedPackage?: SignedEncryptedPayload;
  metadata?: Record<string, string>;
};

export function createLocalEncryptionSession(): LocalEncryptionSession {
  return { recipient: generateRecipientKeyPair() };
}

export function createWorkerApplicationSession(options: { timeoutMs?: number } = {}): WorkerApplicationSession {
  const crypto = createWorkerCryptoClient(options);
  return { crypto, publicState: crypto.publicState };
}

export async function encryptFileWithWorker(file: File, session: WorkerApplicationSession): Promise<LocalEncryptionResult> {
  const plaintext = new Uint8Array(await file.arrayBuffer());
  const encryptedPackage = await session.crypto.encrypt(plaintext, file.type || "application/octet-stream");
  const recovered = await session.crypto.decrypt(encryptedPackage);
  return resultFromPackage(encryptedPackage, serializeEncryptedPayload(encryptedPackage), recovered);
}

export async function encryptBinaryFileWithWorker(file: File, session: WorkerApplicationSession): Promise<BinaryEncryptedFile> {
  return session.crypto.encryptBinary(file);
}

export async function decryptBinaryPackageWithWorker(packageFile: File, session: WorkerApplicationSession): Promise<BinaryDecryptedFile> {
  return session.crypto.decryptBinary(packageFile);
}

export async function decryptSerializedPackageWithWorker(serializedPackage: string, session: WorkerApplicationSession): Promise<LocalEncryptionResult> {
  const encryptedPackage = parseEncryptedPayload(serializedPackage);
  const recovered = await session.crypto.decrypt(encryptedPackage);
  return resultFromPackage(encryptedPackage, serializeEncryptedPayload(encryptedPackage), recovered);
}

export async function signPackageWithWorker(serializedPackage: string, session: WorkerApplicationSession): Promise<SignedEncryptedPayload> {
  return session.crypto.sign(parseEncryptedPayload(serializedPackage));
}

export async function verifyPackageWithWorker(signedPackage: SignedEncryptedPayload, session: WorkerApplicationSession, signer = signingPublicKeyFromEnvelope(signedPackage)): Promise<PackageSignatureStatus> {
  try {
    await session.crypto.verify(signedPackage, signer);
    return "valid";
  } catch (error) {
    if (error instanceof Error && (error as Error & { code?: string }).code) return "invalid";
    throw error;
  }
}

export async function getPackageSignatureStatusWithWorker(
  signedPackage: SignedEncryptedPayload | undefined,
  session: WorkerApplicationSession,
): Promise<PackageSignatureStatus> {
  if (!signedPackage) return "not-signed";
  return verifyPackageWithWorker(signedPackage, session);
}

/** Retrieve, verify in the worker, and decrypt only after a valid/nonexistent signature status is known. */
export async function receiveAndVerifyPackageWithWorker(
  packageId: string,
  transport: CiphertextPackageTransport,
  session: WorkerApplicationSession,
): Promise<ReceivedEncryptedPackage> {
  const retrieved = transport.retrieveEncryptedPackageWithEnvelope
    ? await transport.retrieveEncryptedPackageWithEnvelope(packageId)
    : { serializedPackage: await transport.retrieveEncryptedPackage(packageId) };
  const signatureStatus = await getPackageSignatureStatusWithWorker(retrieved.signedPackage, session);
  if (signatureStatus === "invalid") {
    return { signatureStatus, signedPackage: retrieved.signedPackage, metadata: retrieved.metadata };
  }
  const decrypted = await decryptSerializedPackageWithWorker(retrieved.serializedPackage, session);
  return { decrypted, signatureStatus, signedPackage: retrieved.signedPackage, metadata: retrieved.metadata };
}

export async function receiveAndDecryptPackageWithWorker(packageId: string, transport: CiphertextPackageTransport, session: WorkerApplicationSession): Promise<LocalEncryptionResult> {
  const serializedPackage = await transport.retrieveEncryptedPackage(packageId);
  return decryptSerializedPackageWithWorker(serializedPackage, session);
}

export async function signAndSendEncryptedPackageWithWorker(
  serializedPackage: string,
  packageId: string,
  transport: CiphertextPackageTransport,
  session: WorkerApplicationSession,
  metadata?: Record<string, string>,
): Promise<SignedEncryptedPackageSubmission> {
  const signedPackage = await signPackageWithWorker(serializedPackage, session);
  await transport.storeEncryptedPackage(packageId, serializedPackage, { signedPackage, metadata });
  return { packageId, serializedPackage, signedPackage, metadata };
}

/** Compatibility helper returning only the signed envelope. */
export async function signAndSendPackageWithWorker(serializedPackage: string, packageId: string, transport: CiphertextPackageTransport, session: WorkerApplicationSession, metadata?: Record<string, string>): Promise<SignedEncryptedPayload> {
  return (await signAndSendEncryptedPackageWithWorker(serializedPackage, packageId, transport, session, metadata)).signedPackage;
}

function httpUrl(baseUrl: string, path: string): string {
  const normalized = baseUrl.replace(/\/+$/, "");
  return `${normalized}${path}`;
}

function decodePublicKeyBytes(value: unknown, field: string, encoding?: unknown): Uint8Array {
  if (value instanceof Uint8Array) return new Uint8Array(value);
  if (typeof value !== "string" || value.length === 0) throw new EncryptionTransportError("PROTOCOL", `Public-key response has invalid ${field}`);
  const selectedEncoding = encoding ?? (/^[0-9a-fA-F]+$/.test(value) && value.length % 2 === 0 ? "hex" : "base64url");
  if (selectedEncoding === "hex" && /^[0-9a-fA-F]+$/.test(value) && value.length % 2 === 0) {
    return Uint8Array.from(value.match(/.{2}/g) ?? [], (pair) => Number.parseInt(pair, 16));
  }
  if (selectedEncoding !== "base64url") throw new EncryptionTransportError("PROTOCOL", `Public-key response has unsupported ${field} encoding`);
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new EncryptionTransportError("PROTOCOL", `Public-key response has invalid ${field} encoding`);
  const remainder = value.length % 4;
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + (remainder === 0 ? "" : "=".repeat(4 - remainder));
  try {
    return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
  } catch {
    throw new EncryptionTransportError("PROTOCOL", `Public-key response has invalid ${field} encoding`);
  }
}

function decodeRecipientPublicKey(body: unknown): RecipientPublicKey {
  const candidate = body && typeof body === "object" && "publicKey" in body ? (body as { publicKey?: unknown }).publicKey : body;
  if (!candidate || typeof candidate !== "object") throw new EncryptionTransportError("PROTOCOL", "Public-key response is not an object");
  const value = candidate as Record<string, unknown>;
  const kemAlgorithm = value["kemAlgorithm"];
  const classicalAlgorithm = value["classicalAlgorithm"];
  const keyId = value["keyId"];
  if (kemAlgorithm !== KEM_ALGORITHM || classicalAlgorithm !== CLASSICAL_ALGORITHM || typeof keyId !== "string") {
    throw new EncryptionTransportError("PROTOCOL", "Public-key response has an unsupported or incomplete algorithm profile");
  }
  const encoding = value["keyEncoding"];
  const kemBytes = decodePublicKeyBytes(value["kemBytes"] ?? value["kemPublicKey"], "kemBytes", value["kemEncoding"] ?? encoding);
  const classicalBytes = decodePublicKeyBytes(value["classicalBytes"] ?? value["classicalPublicKey"], "classicalBytes", value["classicalEncoding"] ?? encoding);
  try {
    return validateRecipientPublicKey({ kemAlgorithm, classicalAlgorithm, keyId, kemBytes, classicalBytes });
  } catch (error) {
    if (error instanceof Error) throw new EncryptionTransportError("PROTOCOL", `Public-key response failed cryptographic validation: ${error.message}`);
    throw new EncryptionTransportError("PROTOCOL", "Public-key response failed cryptographic validation");
  }
}

async function responseBody(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) return undefined;
  try { return JSON.parse(text) as unknown; }
  catch { throw new EncryptionTransportError("PROTOCOL", "Server returned invalid JSON"); }
}

export function createHttpEncryptedPayloadTransport(options: HttpEncryptedPayloadTransportOptions): EncryptedPayloadTransport {
  if (!options.baseUrl.trim()) throw new EncryptionTransportError("PROTOCOL", "HTTP transport baseUrl is required");
  const fetchImpl = options.fetchImpl ?? fetch;
  const request = async (path: string, init: RequestInit): Promise<Response> => {
    try {
      const response = await fetchImpl(httpUrl(options.baseUrl, path), {
        ...init,
        headers: { Accept: "application/json", ...options.headers, ...(init.headers ?? {}) },
      });
      if (!response.ok) throw new EncryptionTransportError("HTTP", `Encrypted-payload service returned HTTP ${response.status}`, response.status);
      return response;
    } catch (error) {
      if (error instanceof EncryptionTransportError) throw error;
      throw new EncryptionTransportError("NETWORK", error instanceof Error ? error.message : "Encrypted-payload service request failed");
    }
  };

  return {
    async getRecipientPublicKey(recipientId) {
      const response = await request(`/v1/recipients/${encodeURIComponent(recipientId)}/encryption-keys/current`, { method: "GET" });
      return decodeRecipientPublicKey(await responseBody(response));
    },
    async storeEncryptedPackage(packageId, serializedPackage, options = {}) {
      parseEncryptedPayload(serializedPackage);
      await request("/v1/encrypted-packages", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ packageId, serializedPackage, signedPackage: options.signedPackage, metadata: options.metadata }) });
    },
    async retrieveEncryptedPackage(packageId) {
      return (await this.retrieveEncryptedPackageWithEnvelope!(packageId)).serializedPackage;
    },
    async retrieveEncryptedPackageWithEnvelope(packageId) {
      const response = await request(`/v1/encrypted-packages/${encodeURIComponent(packageId)}`, { method: "GET" });
      const body = await responseBody(response);
      if (!body || typeof body !== "object" || typeof (body as { serializedPackage?: unknown }).serializedPackage !== "string") throw new EncryptionTransportError("PROTOCOL", "Package response does not contain serializedPackage");
      const serializedPackage = (body as { serializedPackage: string }).serializedPackage;
      parseEncryptedPayload(serializedPackage);
      const signedPackage = (body as { signedPackage?: unknown }).signedPackage;
      if (signedPackage !== undefined && signedPackage !== null && (!signedPackage || typeof signedPackage !== "object" || (signedPackage as { serializedPackage?: unknown }).serializedPackage !== serializedPackage)) throw new EncryptionTransportError("PROTOCOL", "signedPackage does not bind the retrieved package");
      const metadata = (body as { metadata?: unknown }).metadata;
      if (metadata !== undefined && metadata !== null && (typeof metadata !== "object" || Array.isArray(metadata))) throw new EncryptionTransportError("PROTOCOL", "Package metadata is malformed");
      return { serializedPackage, signedPackage: signedPackage === null ? undefined : signedPackage as SignedEncryptedPayload, metadata: metadata === null ? undefined : metadata as Record<string, string> };
    },
  };
}

export function createInMemoryTransport(recipient: RecipientKeyPair): EncryptedPayloadTransport {
  const packages = new Map<string, RetrievedEncryptedPackage>();
  return {
    async getRecipientPublicKey(recipientId) {
      if (recipientId !== recipient.publicKey.keyId) throw new Error("Recipient public key is not available in the local adapter");
      return recipient.publicKey;
    },
    async storeEncryptedPackage(packageId, serializedPackage, options = {}) {
      parseEncryptedPayload(serializedPackage);
      packages.set(packageId, { serializedPackage, signedPackage: options.signedPackage, metadata: options.metadata });
    },
    async retrieveEncryptedPackage(packageId) {
      const record = packages.get(packageId);
      if (!record) throw new Error("Encrypted package is not available in the local adapter");
      return record.serializedPackage;
    },
    async retrieveEncryptedPackageWithEnvelope(packageId) {
      const record = packages.get(packageId);
      if (!record) throw new Error("Encrypted package is not available in the local adapter");
      return { ...record };
    },
  };
}

export function createInMemoryCiphertextTransport(): CiphertextPackageTransport {
  const packages = new Map<string, RetrievedEncryptedPackage>();
  return {
    async storeEncryptedPackage(packageId, serializedPackage, options = {}) {
      parseEncryptedPayload(serializedPackage);
      packages.set(packageId, { serializedPackage, signedPackage: options.signedPackage, metadata: options.metadata });
    },
    async retrieveEncryptedPackage(packageId) {
      const record = packages.get(packageId);
      if (!record) throw new Error("Encrypted package is not available in the local adapter");
      return record.serializedPackage;
    },
    async retrieveEncryptedPackageWithEnvelope(packageId) {
      const record = packages.get(packageId);
      if (!record) throw new Error("Encrypted package is not available in the local adapter");
      return { ...record };
    },
  };
}

function resultFromPackage(encryptedPackage: EncryptedPayloadPackage, serializedPackage: string, recovered: ReturnType<typeof decryptPayload>): LocalEncryptionResult {
  const previewBytes = recovered.plaintext.slice(0, 120);
  return {
    encryptedPackage,
    serializedPackage,
    fingerprint: packageFingerprint(encryptedPackage),
    payloadId: encryptedPackage.payloadId,
    contentType: recovered.contentType,
    plaintextPreview: recovered.contentType.startsWith("text/")
      ? textFromBytes(previewBytes)
      : `${recovered.plaintext.length} binary bytes recovered after authentication`,
  };
}

function packageResultWithoutLocalDecrypt(encryptedPackage: EncryptedPayloadPackage): Omit<LocalEncryptionResult, "plaintextPreview"> & { plaintextPreview: string } {
  const serializedPackage = serializeEncryptedPayload(encryptedPackage);
  return {
    encryptedPackage,
    serializedPackage,
    fingerprint: packageFingerprint(encryptedPackage),
    payloadId: encryptedPackage.payloadId,
    contentType: encryptedPackage.contentType,
    plaintextPreview: "Not decrypted in the sender flow; plaintext stayed in the sender browser.",
  };
}

/** Encrypts for a recipient using only its public key. No recipient secret key is required. */
export async function encryptFileForRecipient(file: File, recipientPublicKey: RecipientPublicKey): Promise<SentEncryptedPackage> {
  const plaintext = new Uint8Array(await file.arrayBuffer());
  const encryptedPackage = encryptPayload(plaintext, recipientPublicKey, { contentType: file.type || "application/octet-stream" });
  const serializedPackage = serializeEncryptedPayload(encryptedPackage);
  return {
    packageId: encryptedPackage.payloadId,
    fingerprint: packageFingerprint(encryptedPackage),
    recipientKeyId: encryptedPackage.recipientKeyId,
    serializedPackage,
  };
}

export async function encryptFileForRecipientId(file: File, recipientId: string, directory: RecipientKeyDirectory): Promise<SentEncryptedPackage> {
  const recipientPublicKey = await directory.getRecipientPublicKey(recipientId);
  return encryptFileForRecipient(file, recipientPublicKey);
}

export async function sendEncryptedPackage(sent: SentEncryptedPackage, transport: CiphertextPackageTransport): Promise<void> {
  await transport.storeEncryptedPackage(sent.packageId, sent.serializedPackage);
}

export async function receiveAndDecryptPackage(packageId: string, transport: CiphertextPackageTransport, recipient: RecipientKeyPair): Promise<LocalEncryptionResult> {
  const serializedPackage = await transport.retrieveEncryptedPackage(packageId);
  const encryptedPackage = parseEncryptedPayload(serializedPackage);
  const recovered = decryptPayload(encryptedPackage, recipient);
  return resultFromPackage(encryptedPackage, serializeEncryptedPayload(encryptedPackage), recovered);
}

export async function encryptFileLocally(file: File, session: LocalEncryptionSession): Promise<LocalEncryptionResult> {
  const sent = await encryptFileForRecipient(file, session.recipient.publicKey);
  const encryptedPackage = parseEncryptedPayload(sent.serializedPackage);
  const recovered = decryptPayload(encryptedPackage, session.recipient);
  return resultFromPackage(encryptedPackage, sent.serializedPackage, recovered);
}

export function decryptSerializedPackageLocally(serializedPackage: string, session: LocalEncryptionSession): LocalEncryptionResult {
  const encryptedPackage = parseEncryptedPayload(serializedPackage);
  const recovered = decryptPayload(encryptedPackage, session.recipient);
  return resultFromPackage(encryptedPackage, serializeEncryptedPayload(encryptedPackage), recovered);
}

export function describeSenderOnlyPackage(serializedPackage: string): ReturnType<typeof packageResultWithoutLocalDecrypt> {
  return packageResultWithoutLocalDecrypt(parseEncryptedPayload(serializedPackage));
}
