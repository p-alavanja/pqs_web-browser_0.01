import { describe, expect, it } from "vitest";
import { generateRecipientKeyPair, generateSigningKeyPair } from "./browserEncryption";
import { createEncryptedKeyVault, createEncryptedKeyVaultWithPrf, openEncryptedKeyVault, openEncryptedKeyVaultWithPrf } from "./keyVault";

describe("encrypted browser key vault", () => {
  it("encrypts and restores worker key material with a strong passphrase", () => {
    const material = { recipient: generateRecipientKeyPair(), signer: generateSigningKeyPair() };
    const blob = createEncryptedKeyVault(material, "correct horse battery staple");
    expect(blob).not.toContain("kemSecretKey");
    const restored = openEncryptedKeyVault(blob, "correct horse battery staple");
    expect(restored.recipient.publicKey.keyId).toBe(material.recipient.publicKey.keyId);
    expect(restored.signer.publicKey.keyId).toBe(material.signer.publicKey.keyId);
    expect(Array.from(restored.recipient.kemSecretKey)).toEqual(Array.from(material.recipient.kemSecretKey));
  });

  it("rejects a wrong passphrase and an altered vault blob", () => {
    const material = { recipient: generateRecipientKeyPair(), signer: generateSigningKeyPair() };
    const blob = createEncryptedKeyVault(material, "correct horse battery staple");
    expect(() => openEncryptedKeyVault(blob, "wrong password entirely")).toThrow(/failed|integrity/i);
    const altered = blob.replace(/ciphertext":"([A-Za-z0-9_-])/, (_match, first: string) => `ciphertext":"${first === "A" ? "B" : "A"}`);
    expect(() => openEncryptedKeyVault(altered, "correct horse battery staple")).toThrow();
  });

  it("marks PRF vaults separately and only opens them with PRF output", () => {
    const material = { recipient: generateRecipientKeyPair(), signer: generateSigningKeyPair() };
    const prf = new Uint8Array(32).fill(7);
    const blob = createEncryptedKeyVaultWithPrf(material, prf);
    expect(JSON.parse(blob).kdf).toBe("WebAuthn-PRF-SHA-256");
    expect(() => openEncryptedKeyVault(blob, "correct horse battery staple")).toThrow(/PRF/i);
    const restored = openEncryptedKeyVaultWithPrf(blob, prf);
    expect(restored.recipient.publicKey.keyId).toBe(material.recipient.publicKey.keyId);
    prf.fill(0);
  });
});
