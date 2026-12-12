import type { EncryptedPayloadPackage, SignedEncryptedPayload, SigningPublicKey } from "./browserEncryption";
import { createEncryptionWorkerBridge, type EncryptionWorkerBridge, type WorkerSessionPublicState } from "./encryptionWorker";
import type { BinaryDecryptedFile, BinaryEncryptedFile } from "./binaryEnvelope";

export type WorkerCryptoClient = {
  publicState: Promise<WorkerSessionPublicState>;
  encrypt(plaintext: Uint8Array, contentType?: string): Promise<EncryptedPayloadPackage>;
  encryptBinary(file: File): Promise<BinaryEncryptedFile>;
  decryptBinary(packageFile: File): Promise<BinaryDecryptedFile>;
  decrypt(pkg: EncryptedPayloadPackage): ReturnType<EncryptionWorkerBridge["decrypt"]>;
  sign(pkg: EncryptedPayloadPackage): Promise<SignedEncryptedPayload>;
  verify(signed: SignedEncryptedPayload, signer: SigningPublicKey): Promise<true>;
  verifyOwn(signed: SignedEncryptedPayload): Promise<true>;
  exportVault(passphrase: string): Promise<string>;
  importVault(blob: string, passphrase: string): Promise<WorkerSessionPublicState>;
  clearSecrets(): Promise<void>;
  close(): void;
};

export function createWorkerCryptoClient(options: { timeoutMs?: number } = {}): WorkerCryptoClient {
  const bridge = createEncryptionWorkerBridge(options);
  const publicState = bridge.initialize();
  return {
    publicState,
    encrypt: (plaintext, contentType) => bridge.encrypt(plaintext, contentType),
    encryptBinary: (file) => bridge.encryptBinary(file),
    decryptBinary: (packageFile) => bridge.decryptBinary(packageFile),
    decrypt: (pkg) => bridge.decrypt(pkg),
    sign: (pkg) => bridge.sign(pkg),
    verify: (signed, signer) => bridge.verify(signed, signer),
    verifyOwn: (signed) => bridge.verifyOwn(signed),
    exportVault: (passphrase) => bridge.exportVault(passphrase),
    importVault: (blob, passphrase) => bridge.importVault(blob, passphrase),
    clearSecrets: () => bridge.clearSecrets(),
    close: () => bridge.terminate(),
  };
}
