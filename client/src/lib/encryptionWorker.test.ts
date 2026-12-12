import { describe, expect, it } from "vitest";
import { bytesFromText, generateSigningKeyPair } from "./browserEncryption";
import { createWorkerCryptoClient } from "./encryptionWorkerClient";

const packageFile = new Uint8Array(bytesFromText("worker-owned crypto"));

describe("encryption worker bridge", () => {
  it("uses the Node fallback and exposes only public session identifiers", async () => {
    const client = createWorkerCryptoClient();
    const publicState = await client.publicState;
    expect(publicState).toEqual({ recipientKeyId: expect.any(String), signerKeyId: expect.any(String) });
    expect(JSON.stringify(publicState)).not.toContain("secretKey");
    client.close();
  });

  it("round-trips, signs, and verifies through the fallback bridge", async () => {
    const client = createWorkerCryptoClient();
    const pkg = await client.encrypt(packageFile, "text/plain");
    const recovered = await client.decrypt(pkg);
    expect(Array.from(recovered.plaintext)).toEqual(Array.from(packageFile));
    const signed = await client.sign(pkg);
    expect(await client.verify(signed, { algorithm: "ML-DSA-65", keyId: signed.signerKeyId, publicKeyBytes: base64UrlToBytes(signed.signerPublicKey) })).toBe(true);
    client.close();
  });

  it("encrypts and decrypts a binary File through the worker bridge", async () => {
    const client = createWorkerCryptoClient();
    const original = Uint8Array.from([0, 255, 1, 2, 128]);
    const input = new File([original], "evidence.pdf", { type: "application/pdf" });
    const encrypted = await client.encryptBinary(input);
    const restored = await client.decryptBinary(new File([encrypted.packageBytes], "evidence.pdf.pqs", { type: "application/octet-stream" }));
    expect(Array.from(new Uint8Array(restored.fileBytes))).toEqual(Array.from(original));
    expect(restored.fileName).toBe("evidence.pdf");
    expect(restored.contentType).toBe("application/pdf");
    client.close();
  });

  it("keeps a separately supplied signer public key verifiable without sharing its secret", async () => {
    const signer = generateSigningKeyPair();
    expect(signer.publicKey).toHaveProperty("publicKeyBytes");
    expect(signer.publicKey).not.toHaveProperty("secretKeyBytes");
  });

  it("exports and imports an encrypted vault through the worker", async () => {
    const client = createWorkerCryptoClient();
    const original = await client.publicState;
    const blob = await client.exportVault("correct horse battery staple");
    expect(blob).not.toContain("secretKey");
    const restored = await client.importVault(blob, "correct horse battery staple");
    expect(restored).toEqual(original);
    await client.clearSecrets();
    client.close();
  });
});

function base64UrlToBytes(value: string): Uint8Array {
  const remainder = value.length % 4;
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + (remainder === 0 ? "" : "=".repeat(4 - remainder));
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}
