import {
  type EncryptedPayloadPackage,
  type RecipientKeyPair,
  type SignedEncryptedPayload,
  type SigningKeyPair,
  type SigningPublicKey,
  decryptPayload,
  EncryptionError,
  encryptPayload,
  generateRecipientKeyPair,
  generateSigningKeyPair,
  signEncryptedPayload,
  SignatureError,
  verifySignedEncryptedPayload,
} from "./browserEncryption";
import { createEncryptedKeyVault, openEncryptedKeyVault, type WorkerVaultMaterial } from "./keyVault";
import { decryptBinaryFile, encryptBinaryFile, type BinaryDecryptedFile, type BinaryEncryptedFile } from "./binaryEnvelope";

type WorkerRequest =
  | { id: string; operation: "initialize" }
  | { id: string; operation: "encrypt"; plaintext: ArrayBuffer; contentType?: string }
  | { id: string; operation: "encryptBinary"; file: File }
  | { id: string; operation: "decryptBinary"; packageFile: File }
  | { id: string; operation: "decrypt"; package: EncryptedPayloadPackage }
  | { id: string; operation: "sign"; package: EncryptedPayloadPackage }
  | { id: string; operation: "verify"; signed: SignedEncryptedPayload; signer: SigningPublicKey }
  | { id: string; operation: "verifyOwn"; signed: SignedEncryptedPayload }
  | { id: string; operation: "vaultExport"; passphrase: string }
  | { id: string; operation: "vaultImport"; blob: string; passphrase: string }
  | { id: string; operation: "clearSecrets" };

type WorkerResponse = {
  id: string;
  ok: boolean;
  result?: unknown;
  error?: { name: string; message: string; code?: string };
};

export type WorkerSessionPublicState = {
  recipientKeyId: string;
  signerKeyId: string;
};

export type EncryptionWorkerBridge = {
  initialize(): Promise<WorkerSessionPublicState>;
  encrypt(plaintext: Uint8Array, contentType?: string): Promise<EncryptedPayloadPackage>;
  encryptBinary(file: File): Promise<BinaryEncryptedFile>;
  decryptBinary(packageFile: File): Promise<BinaryDecryptedFile>;
  decrypt(pkg: EncryptedPayloadPackage): Promise<ReturnType<typeof decryptPayload>>;
  sign(pkg: EncryptedPayloadPackage): Promise<SignedEncryptedPayload>;
  verify(signed: SignedEncryptedPayload, signer: SigningPublicKey): Promise<true>;
  verifyOwn(signed: SignedEncryptedPayload): Promise<true>;
  exportVault(passphrase: string): Promise<string>;
  importVault(blob: string, passphrase: string): Promise<WorkerSessionPublicState>;
  clearSecrets(): Promise<void>;
  terminate(): void;
};

const REQUEST_TIMEOUT_MS = 30_000;

function transferableBytes(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes);
  return copy.buffer as ArrayBuffer;
}

function serializeError(error: unknown): WorkerResponse["error"] {
  const value = error as { name?: string; message?: string; code?: string };
  return { name: value?.name ?? "Error", message: value?.message ?? "Worker operation failed", code: value?.code };
}

function restoreError(error: WorkerResponse["error"]): Error {
  if (error?.name === "EncryptionError" && error.code) return new EncryptionError(error.code as never, error.message ?? "Worker encryption operation failed");
  if (error?.name === "SignatureError" && error.code) return new SignatureError(error.code as never, error.message ?? "Worker signature operation failed");
  const restored = new Error(error?.message ?? "Worker operation failed");
  restored.name = error?.name ?? "Error";
  if (error?.code) Object.assign(restored, { code: error.code });
  return restored;
}

let workerRecipient: RecipientKeyPair | undefined;
let workerSigner: SigningKeyPair | undefined;

export async function handleEncryptionWorkerRequest(request: WorkerRequest): Promise<unknown> {
  if (request.operation === "initialize") {
    workerRecipient = generateRecipientKeyPair();
    workerSigner = generateSigningKeyPair();
    return { recipientKeyId: workerRecipient.publicKey.keyId, signerKeyId: workerSigner.publicKey.keyId } satisfies WorkerSessionPublicState;
  }
  if (request.operation === "clearSecrets") { workerRecipient = undefined; workerSigner = undefined; return; }
  if (!workerRecipient || !workerSigner) throw new Error("Worker session is not initialized");
  if (request.operation === "vaultExport") return createEncryptedKeyVault({ recipient: workerRecipient, signer: workerSigner } satisfies WorkerVaultMaterial, request.passphrase);
  if (request.operation === "vaultImport") {
    const material = openEncryptedKeyVault(request.blob, request.passphrase);
    workerRecipient = material.recipient;
    workerSigner = material.signer;
    return { recipientKeyId: workerRecipient.publicKey.keyId, signerKeyId: workerSigner.publicKey.keyId } satisfies WorkerSessionPublicState;
  }
  switch (request.operation) {
    case "encrypt":
      return encryptPayload(new Uint8Array(request.plaintext), workerRecipient.publicKey, { contentType: request.contentType });
    case "encryptBinary": {
      const fileBytes = await request.file.arrayBuffer();
      return encryptBinaryFile(fileBytes, request.file.name, request.file.type || "application/octet-stream", workerRecipient.publicKey, workerSigner);
    }
    case "decryptBinary":
      return decryptBinaryFile(await request.packageFile.arrayBuffer(), workerRecipient);
    case "decrypt":
      return decryptPayload(request.package, workerRecipient);
    case "sign":
      return signEncryptedPayload(request.package, workerSigner);
    case "verify":
      return verifySignedEncryptedPayload(request.signed, request.signer);
    case "verifyOwn":
      return verifySignedEncryptedPayload(request.signed, workerSigner.publicKey);
  }
}

function installWorkerRuntime(): void {
  if (typeof document !== "undefined") return;
  const scope = globalThis as unknown as { postMessage?: (message: WorkerResponse) => void; onmessage?: (event: MessageEvent<WorkerRequest>) => void };
  if (typeof scope.postMessage !== "function") return;
  scope.onmessage = async (event) => {
    const request = event.data;
    try {
      const result = await handleEncryptionWorkerRequest(request);
      scope.postMessage?.({ id: request.id, ok: true, result });
    } catch (error) {
      scope.postMessage?.({ id: request.id, ok: false, error: serializeError(error) });
    }
  };
}

installWorkerRuntime();

export function createFallbackEncryptionWorkerBridge(): EncryptionWorkerBridge {
  let initialized = false;
  return {
    async initialize() {
      const result = await handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "initialize" }) as WorkerSessionPublicState;
      initialized = true;
      return result;
    },
    async encrypt(plaintext, contentType) {
      if (!initialized) await this.initialize();
      return handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "encrypt", plaintext: transferableBytes(plaintext), contentType }) as Promise<EncryptedPayloadPackage>;
    },
    async encryptBinary(file) { if (!initialized) await this.initialize(); return handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "encryptBinary", file }) as Promise<BinaryEncryptedFile>; },
    async decryptBinary(packageFile) { if (!initialized) await this.initialize(); return handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "decryptBinary", packageFile }) as Promise<BinaryDecryptedFile>; },
    async decrypt(pkg) { if (!initialized) await this.initialize(); return handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "decrypt", package: pkg }) as Promise<ReturnType<typeof decryptPayload>>; },
    async sign(pkg) { if (!initialized) await this.initialize(); return handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "sign", package: pkg }) as Promise<SignedEncryptedPayload>; },
    async verify(signed, signer) { if (!initialized) await this.initialize(); return handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "verify", signed, signer }) as Promise<true>; },
    async verifyOwn(signed) { if (!initialized) await this.initialize(); return handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "verifyOwn", signed }) as Promise<true>; },
    async exportVault(passphrase) { if (!initialized) await this.initialize(); return handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "vaultExport", passphrase }) as Promise<string>; },
    async importVault(blob, passphrase) { const result = await handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "vaultImport", blob, passphrase }) as WorkerSessionPublicState; initialized = true; return result; },
    async clearSecrets() { initialized = false; await handleEncryptionWorkerRequest({ id: crypto.randomUUID(), operation: "clearSecrets" }); },
    terminate() { initialized = false; workerRecipient = undefined; workerSigner = undefined; },
  };
}

export function createEncryptionWorkerBridge(options: { timeoutMs?: number } = {}): EncryptionWorkerBridge {
  if (typeof Worker === "undefined") return createFallbackEncryptionWorkerBridge();
  const worker = new Worker(new URL("./encryptionWorker.ts", import.meta.url), { type: "module" });
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const pending = new Map<string, { resolve: (value: unknown) => void; reject: (error: Error) => void; timer: ReturnType<typeof setTimeout> }>();
  worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
    const pendingRequest = pending.get(event.data.id);
    if (!pendingRequest) return;
    pending.delete(event.data.id);
    clearTimeout(pendingRequest.timer);
    if (event.data.ok) pendingRequest.resolve(event.data.result);
    else pendingRequest.reject(restoreError(event.data.error));
  };
  const request = <T>(operation: WorkerRequest["operation"], fields: Omit<WorkerRequest, "id" | "operation"> = {} as never, transfer: Transferable[] = []): Promise<T> => new Promise((resolve, reject) => {
    const id = crypto.randomUUID();
    const timer = setTimeout(() => { pending.delete(id); reject(new Error(`Encryption worker timeout during ${operation}`)); }, timeoutMs);
    pending.set(id, { resolve: resolve as (value: unknown) => void, reject, timer });
    worker.postMessage({ id, operation, ...fields }, transfer);
  });
  return {
    initialize: () => request<WorkerSessionPublicState>("initialize"),
    encrypt: (plaintext, contentType) => { const transferable = transferableBytes(plaintext); return request<EncryptedPayloadPackage>("encrypt", { plaintext: transferable, contentType } as never, [transferable]); },
    encryptBinary: (file) => request<BinaryEncryptedFile>("encryptBinary", { file } as never),
    decryptBinary: (packageFile) => request<BinaryDecryptedFile>("decryptBinary", { packageFile } as never),
    decrypt: (pkg) => request<ReturnType<typeof decryptPayload>>("decrypt", { package: pkg } as never),
    sign: (pkg) => request<SignedEncryptedPayload>("sign", { package: pkg } as never),
    verify: (signed, signer) => request<true>("verify", { signed, signer } as never),
    verifyOwn: (signed) => request<true>("verifyOwn", { signed } as never),
    exportVault: (passphrase) => request<string>("vaultExport", { passphrase } as never),
    importVault: (blob, passphrase) => request<WorkerSessionPublicState>("vaultImport", { blob, passphrase } as never),
    clearSecrets: () => request<void>("clearSecrets"),
    terminate: () => { for (const value of Array.from(pending.values())) { clearTimeout(value.timer); value.reject(new Error("Encryption worker terminated")); } pending.clear(); worker.terminate(); },
  };
}
