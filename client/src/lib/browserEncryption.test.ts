import { describe, expect, it } from "vitest";
import {
  CLASSICAL_ALGORITHM,
  CONTENT_ALGORITHM,
  ENCRYPTED_PAYLOAD_TYPE,
  ENCRYPTED_PAYLOAD_VERSION,
  EncryptionError,
  KEY_AGREEMENT_ALGORITHM,
  KEY_DERIVATION_ALGORITHM,
  KEM_ALGORITHM,
  PROTOTYPE_LIMITS,
  bytesFromText,
  createReplayGuard,
  decryptPayload,
  encapsulateHybridKey,
  encryptPayload,
  generateRecipientKeyPair,
  generateSigningKeyPair,
  packageFingerprint,
  parseEncryptedPayload,
  serializeEncryptedPayload,
  textFromBytes,
  signEncryptedPayload,
  verifySignedEncryptedPayload,
  zeroizeBytes,
} from "./browserEncryption";

function clonePackage<T extends object>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function expectEncryptionError(action: () => unknown, code: EncryptionError["code"]): void {
  try {
    action();
    throw new Error("Expected an EncryptionError");
  } catch (error) {
    expect(error).toBeInstanceOf(EncryptionError);
    expect((error as EncryptionError).code).toBe(code);
  }
}

describe("browser hybrid encrypted-payload foundation", () => {
  it("completes a hybrid browser-to-recipient round trip", () => {
    const recipient = generateRecipientKeyPair();
    const plaintext = bytesFromText("confidential payload from client A");
    const pkg = encryptPayload(plaintext, recipient.publicKey, { contentType: "text/plain", now: new Date("2026-01-01T00:00:00.000Z") });
    const recovered = decryptPayload(pkg, recipient);

    expect(pkg.type).toBe(ENCRYPTED_PAYLOAD_TYPE);
    expect(pkg.version).toBe(ENCRYPTED_PAYLOAD_VERSION);
    expect(pkg.keyAgreementAlgorithm).toBe(KEY_AGREEMENT_ALGORITHM);
    expect(pkg.kemAlgorithm).toBe(KEM_ALGORITHM);
    expect(pkg.classicalAlgorithm).toBe(CLASSICAL_ALGORITHM);
    expect(pkg.keyDerivationAlgorithm).toBe(KEY_DERIVATION_ALGORITHM);
    expect(pkg.contentAlgorithm).toBe(CONTENT_ALGORITHM);
    expect(pkg.recipientKeyId).toBe(recipient.publicKey.keyId);
    expect(Array.from(recovered.plaintext)).toEqual(Array.from(plaintext));
  });

  it("supports explicit hybrid encapsulation and produces fresh ciphertexts", () => {
    const recipient = generateRecipientKeyPair();
    const first = encapsulateHybridKey(recipient.publicKey);
    const second = encapsulateHybridKey(recipient.publicKey);
    expect(first.kemCiphertext).not.toEqual(second.kemCiphertext);
    expect(first.ephemeralClassicalPublicKey).not.toEqual(second.ephemeralClassicalPublicKey);
    expect(first.sharedSecret).not.toEqual(second.sharedSecret);
    expect(first.sharedSecret.length).toBeGreaterThan(32);
  });

  it("keeps secret key material out of the serialized package", () => {
    const recipient = generateRecipientKeyPair();
    const serialized = serializeEncryptedPayload(encryptPayload(bytesFromText("secret"), recipient.publicKey));
    expect(serialized).not.toContain(bytesToString(recipient.kemSecretKey));
    expect(serialized).not.toContain(bytesToString(recipient.classicalSecretKey));
    expect(serialized).not.toContain("kemSecretKey");
    expect(serialized).not.toContain("classicalSecretKey");
    expect(serialized).not.toContain("sharedSecret");
  });

  it("rejects a different recipient key", () => {
    const recipient = generateRecipientKeyPair();
    const wrongRecipient = generateRecipientKeyPair();
    const pkg = encryptPayload(bytesFromText("wrong recipient"), recipient.publicKey);
    expectEncryptionError(() => decryptPayload(pkg, wrongRecipient), "WRONG_RECIPIENT");
  });

  it.each([
    ["ciphertext", (pkg: ReturnType<typeof encryptPayload>) => { pkg.ciphertext = flip(pkg.ciphertext); }],
    ["nonce", (pkg: ReturnType<typeof encryptPayload>) => { pkg.nonce = flip(pkg.nonce); }],
    ["metadata", (pkg: ReturnType<typeof encryptPayload>) => { pkg.contentType = "application/tampered"; }],
    ["KEM ciphertext", (pkg: ReturnType<typeof encryptPayload>) => { pkg.kemCiphertext = flip(pkg.kemCiphertext); }],
    ["X25519 ephemeral key", (pkg: ReturnType<typeof encryptPayload>) => { pkg.ephemeralClassicalPublicKey = flip(pkg.ephemeralClassicalPublicKey); }],
  ] as const)("rejects tampered %s", (_label, mutate) => {
    const recipient = generateRecipientKeyPair();
    const pkg = clonePackage(encryptPayload(bytesFromText("integrity"), recipient.publicKey));
    mutate(pkg);
    expectEncryptionError(() => decryptPayload(pkg, recipient), "AUTHENTICATION_FAILED");
  });

  it("rejects unsupported versions and algorithms before decryption", () => {
    const recipient = generateRecipientKeyPair();
    const versioned = clonePackage(encryptPayload(bytesFromText("version"), recipient.publicKey));
    (versioned as { version: number }).version = 99;
    expectEncryptionError(() => decryptPayload(versioned, recipient), "UNSUPPORTED_PACKAGE");

    const algorithm = clonePackage(encryptPayload(bytesFromText("algorithm"), recipient.publicKey));
    (algorithm as { contentAlgorithm: string }).contentAlgorithm = "AES-128-GCM";
    expectEncryptionError(() => decryptPayload(algorithm, recipient), "UNSUPPORTED_PACKAGE");
  });

  it("rejects malformed and truncated packages", () => {
    expectEncryptionError(() => parseEncryptedPayload("not-json"), "MALFORMED_PACKAGE");
    expectEncryptionError(() => parseEncryptedPayload(JSON.stringify({ type: ENCRYPTED_PAYLOAD_TYPE, version: ENCRYPTED_PAYLOAD_VERSION })), "MALFORMED_PACKAGE");
    const recipient = generateRecipientKeyPair();
    const serialized = serializeEncryptedPayload(encryptPayload(bytesFromText("truncated"), recipient.publicKey));
    expectEncryptionError(() => parseEncryptedPayload(serialized.slice(0, -20)), "MALFORMED_PACKAGE");
  });

  it("rejects empty, oversized, and invalid recipient inputs", () => {
    const recipient = generateRecipientKeyPair();
    expectEncryptionError(() => encryptPayload(new Uint8Array(), recipient.publicKey), "INVALID_INPUT");
    expectEncryptionError(() => encryptPayload(new Uint8Array(PROTOTYPE_LIMITS.maxDocumentBytes + 1), recipient.publicKey), "SIZE_LIMIT_EXCEEDED");
    expectEncryptionError(() => encryptPayload(bytesFromText("bad"), { ...recipient.publicKey, keyId: "00" }), "INVALID_INPUT");
  });

  it("serializes deterministically and fingerprints the canonical package", () => {
    const recipient = generateRecipientKeyPair();
    const pkg = encryptPayload(bytesFromText("fingerprint"), recipient.publicKey, { now: new Date("2026-01-01T00:00:00.000Z") });
    const parsed = parseEncryptedPayload(serializeEncryptedPayload(pkg));
    expect(serializeEncryptedPayload(parsed)).toBe(serializeEncryptedPayload(pkg));
    expect(packageFingerprint(parsed)).toBe(packageFingerprint(pkg));
  });

  it("rejects replay through an explicit application guard", () => {
    const recipient = generateRecipientKeyPair();
    const pkg = encryptPayload(bytesFromText("replay"), recipient.publicKey);
    const guard = createReplayGuard();
    expect(guard.accept(pkg)).toBe(true);
    expect(guard.accept(pkg)).toBe(false);
    guard.clear();
    expect(guard.accept(pkg)).toBe(true);
  });

  it("round-trips arbitrary binary bytes and zeroizes caller-owned temporary buffers", () => {
    const recipient = generateRecipientKeyPair();
    const original = Uint8Array.from([0, 255, 1, 2, 3, 128]);
    const recovered = decryptPayload(encryptPayload(original, recipient.publicKey), recipient);
    expect(Array.from(recovered.plaintext)).toEqual(Array.from(original));
    expect(textFromBytes(recovered.plaintext)).toBe(textFromBytes(original));
    const temporary = Uint8Array.from([1, 2, 3]);
    zeroizeBytes(temporary);
    expect(Array.from(temporary)).toEqual([0, 0, 0]);
  });

  it("signs and verifies the canonical encrypted package with a separate ML-DSA key", () => {
    const recipient = generateRecipientKeyPair();
    const signer = generateSigningKeyPair();
    const pkg = encryptPayload(bytesFromText("signed"), recipient.publicKey);
    const signed = signEncryptedPayload(pkg, signer);
    expect(verifySignedEncryptedPayload(signed, signer.publicKey)).toBe(true);
    expect(signed.signerKeyId).not.toBe(recipient.publicKey.keyId);
  });

  it("rejects modified package content and signer metadata", () => {
    const recipient = generateRecipientKeyPair();
    const signer = generateSigningKeyPair();
    const otherSigner = generateSigningKeyPair();
    const signed = signEncryptedPayload(encryptPayload(bytesFromText("signed tamper"), recipient.publicKey), signer);
    const tampered = { ...signed, serializedPackage: signed.serializedPackage.replace(/"ciphertext":"([^"])/, '"ciphertext":"A$1') };
    expect(() => verifySignedEncryptedPayload(tampered, signer.publicKey)).toThrow(/ML-DSA signature verification failed/);
    expect(() => verifySignedEncryptedPayload(signed, otherSigner.publicKey)).toThrow(/different signer key/);
  });
});

function flip(value: string): string {
  return `${value[0] === "A" ? "B" : "A"}${value.slice(1)}`;
}

function bytesToString(value: Uint8Array): string {
  return Array.from(value).join(",");
}
