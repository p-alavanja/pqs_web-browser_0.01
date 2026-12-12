import { describe, expect, it } from "vitest";
import { generateRecipientKeyPair, generateSigningKeyPair, SignatureError } from "./browserEncryption";
import { decryptBinaryFile, encryptBinaryFile } from "./binaryEnvelope";
import { describePackage, hexRows, tamperPackage } from "./demoInspection";

function makePackage() {
  const recipient = generateRecipientKeyPair();
  const original = new TextEncoder().encode("%PDF-1.7 demo content that should never be readable in the package");
  const encrypted = encryptBinaryFile(original.slice().buffer as ArrayBuffer, "secret-report.pdf", "application/pdf", recipient.publicKey, generateSigningKeyPair());
  return { recipient, original, encrypted };
}

describe("demo inspection helpers", () => {
  it("renders hex rows with printable ASCII", () => {
    const rows = hexRows(new TextEncoder().encode("%PDF\n"));
    expect(rows).toEqual([{ offset: 0, hex: ["25", "50", "44", "46", "0a"], ascii: "%PDF·" }]);
  });

  it("describes only public package fields and hides file metadata", () => {
    const { encrypted } = makePackage();
    const info = describePackage(encrypted.packageBytes);
    expect(info.keyAgreementAlgorithm).toBe("X25519+ML-KEM-1024");
    expect(info.kemCiphertextBytes).toBe(1568);
    expect(info.signatureBytes).toBe(3309);
    expect(info.payloadOffset + info.payloadBytes).toBe(info.totalBytes);
    const text = new TextDecoder().decode(encrypted.packageBytes);
    expect(text).not.toContain("secret-report.pdf");
    expect(text).not.toContain("%PDF");
  });

  it.each(["content", "signature"] as const)("tampering the %s is blocked by signature verification", (kind) => {
    const { recipient, original, encrypted } = makePackage();
    const tampered = tamperPackage(encrypted.packageBytes, kind);
    expect(tampered.before).not.toBe(tampered.after);
    const diff = new Uint8Array(tampered.bytes).filter((byte, index) => byte !== new Uint8Array(encrypted.packageBytes)[index]);
    expect(diff.length).toBe(1);
    expect(() => decryptBinaryFile(tampered.bytes, recipient)).toThrow(SignatureError);
    // The untouched package still opens.
    expect(new Uint8Array(decryptBinaryFile(encrypted.packageBytes, recipient).fileBytes)).toEqual(original);
  });
});
