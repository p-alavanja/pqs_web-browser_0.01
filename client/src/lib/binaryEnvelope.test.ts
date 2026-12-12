import { describe, expect, it } from "vitest";
import { generateRecipientKeyPair, generateSigningKeyPair, EncryptionError, SignatureError } from "./browserEncryption";
import { decryptBinaryFile, encryptBinaryFile, parseBinaryEnvelope, PQS_MAX_FILE_BYTES } from "./binaryEnvelope";

function bytes(value: ArrayBuffer): Uint8Array {
  return new Uint8Array(value);
}

function cloneBuffer(value: ArrayBuffer): ArrayBuffer {
  return new Uint8Array(value).slice().buffer as ArrayBuffer;
}

function headerRange(packageBytes: ArrayBuffer): { headerStart: number; headerEnd: number; payloadStart: number } {
  const input = bytes(packageBytes);
  const headerLength = new DataView(input.buffer, input.byteOffset, input.byteLength).getUint32(5, false);
  return { headerStart: 9, headerEnd: 9 + headerLength, payloadStart: 9 + headerLength };
}

function mutateHeaderValue(input: Uint8Array, field: string): void {
  const range = headerRange(input.buffer as ArrayBuffer);
  const header = new TextDecoder().decode(input.slice(range.headerStart, range.headerEnd));
  const marker = `"${field}":"`;
  const valueOffset = header.indexOf(marker) + marker.length;
  if (valueOffset < marker.length) throw new Error(`Missing test header field ${field}`);
  input[range.headerStart + valueOffset] = input[range.headerStart + valueOffset] === 0x30 ? 0x31 : 0x30;
}

function makePackage() {
  const recipient = generateRecipientKeyPair();
  const original = Uint8Array.from([0, 1, 2, 3, 127, 128, 254, 255]);
  const encrypted = encryptBinaryFile(original.buffer as ArrayBuffer, "report.pdf", "application/pdf", recipient.publicKey, generateSigningKeyPair());
  return { recipient, original, encrypted };
}

function generateSigner() {
  return generateSigningKeyPair();
}

describe("binary .pqs envelope", () => {
  it("round-trips exact binary bytes and protected metadata", () => {
    const { recipient, original, encrypted } = makePackage();
    const restored = decryptBinaryFile(encrypted.packageBytes, recipient);
    expect(Array.from(bytes(restored.fileBytes))).toEqual(Array.from(original));
    expect(restored.fileName).toBe("report.pdf");
    expect(restored.contentType).toBe("application/pdf");
    expect(restored.fileSize).toBe(original.length);
    expect(parseBinaryEnvelope(encrypted.packageBytes).header).not.toHaveProperty("fileName");
  });

  it.each([
    ["header", (input: Uint8Array) => mutateHeaderValue(input, "payloadId")],
    ["ciphertext", (input: Uint8Array) => { input[headerRange(input.buffer as ArrayBuffer).payloadStart + 3] ^= 1; }],
  ] as const)("rejects one-byte %s tampering before decryption", (_label, mutate) => {
    const { recipient, encrypted } = makePackage();
    const tampered = bytes(cloneBuffer(encrypted.packageBytes));
    mutate(tampered);
    expect(() => decryptBinaryFile(tampered.buffer as ArrayBuffer, recipient)).toThrow(SignatureError);
  });

  it("rejects a wrong recipient key", () => {
    const { encrypted } = makePackage();
    expect(() => decryptBinaryFile(encrypted.packageBytes, generateRecipientKeyPair())).toThrow(EncryptionError);
    expect(() => decryptBinaryFile(encrypted.packageBytes, generateRecipientKeyPair())).toThrow(/different recipient|authentication/i);
  });

  it("rejects wrong magic, unsupported version, oversized header, missing fields, and truncation", () => {
    const { recipient, encrypted } = makePackage();
    const magic = bytes(cloneBuffer(encrypted.packageBytes));
    magic[0] = 0;
    expect(() => parseBinaryEnvelope(magic)).toThrow(/magic/i);

    const version = bytes(cloneBuffer(encrypted.packageBytes));
    version[4] = 2;
    expect(() => parseBinaryEnvelope(version)).toThrow(/version/i);

    const oversizedHeader = bytes(cloneBuffer(encrypted.packageBytes));
    new DataView(oversizedHeader.buffer).setUint32(5, 128 * 1024 + 1, false);
    expect(() => parseBinaryEnvelope(oversizedHeader)).toThrow(/header/i);

    const parsed = parseBinaryEnvelope(encrypted.packageBytes);
    const missingHeader = new TextEncoder().encode(JSON.stringify({ ...parsed.header, signature: undefined }));
    const rebuilt = new Uint8Array(9 + missingHeader.length + parsed.payload.length);
    rebuilt.set(new Uint8Array([0x50, 0x51, 0x53, 0x31, 1]), 0);
    new DataView(rebuilt.buffer).setUint32(5, missingHeader.length, false);
    rebuilt.set(missingHeader, 9);
    rebuilt.set(parsed.payload, 9 + missingHeader.length);
    expect(() => parseBinaryEnvelope(rebuilt)).toThrow(/signature/i);

    expect(() => decryptBinaryFile(encrypted.packageBytes.slice(0, -1), recipient)).toThrow(/truncated|signature|payload/i);
  });

  it("rejects payloads over the 25 MB browser limit", () => {
    const recipient = generateRecipientKeyPair();
    expect(() => encryptBinaryFile(new Uint8Array(PQS_MAX_FILE_BYTES + 1).buffer as ArrayBuffer, "large.bin", "application/octet-stream", recipient, generateSigner())).toThrow(/25 MB/i);
  });

  it("rejects an invalid ML-DSA signature", () => {
    const { recipient, encrypted } = makePackage();
    const tampered = bytes(cloneBuffer(encrypted.packageBytes));
    mutateHeaderValue(tampered, "signature");
    expect(() => decryptBinaryFile(tampered.buffer as ArrayBuffer, recipient)).toThrow(SignatureError);
  });

  it("rejects invalid MIME metadata at the boundary", () => {
    const recipient = generateRecipientKeyPair();
    expect(() => encryptBinaryFile(new Uint8Array([1]).buffer as ArrayBuffer, "file.bin", "", recipient.publicKey, generateSigner())).toThrow(/MIME/i);
    expect(() => encryptBinaryFile(new Uint8Array([1]).buffer as ArrayBuffer, "file.bin", "application/octet-stream\0", recipient.publicKey, generateSigner())).toThrow(/MIME/i);
  });
});
