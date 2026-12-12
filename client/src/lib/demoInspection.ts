// Presentation helpers for the demo page. Everything here works on public
// package bytes only (the .pqs envelope) or on a short preview of a file the
// user chose themselves; no key material is touched.
import { parseBinaryEnvelope } from "./binaryEnvelope";

const encoder = new TextEncoder();
const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export type HexRow = { offset: number; hex: string[]; ascii: string };

export function hexRows(bytes: Uint8Array, rowWidth = 16): HexRow[] {
  const rows: HexRow[] = [];
  for (let offset = 0; offset < bytes.length; offset += rowWidth) {
    const slice = bytes.subarray(offset, offset + rowWidth);
    rows.push({
      offset,
      hex: Array.from(slice, (byte) => byte.toString(16).padStart(2, "0")),
      ascii: Array.from(slice, (byte) => (byte >= 0x20 && byte < 0x7f ? String.fromCharCode(byte) : "·")).join(""),
    });
  }
  return rows;
}

export type PackageDescription = {
  totalBytes: number;
  headerBytes: number;
  payloadOffset: number;
  payloadBytes: number;
  recipientKeyId: string;
  signerKeyId: string;
  keyAgreementAlgorithm: string;
  keyDerivationAlgorithm: string;
  contentAlgorithm: string;
  kemCiphertextBytes: number;
  ephemeralKeyBytes: number;
  nonceBytes: number;
  signatureBytes: number;
  signerPublicKeyBytes: number;
};

function base64UrlByteLength(value: string): number {
  return Math.floor((value.length * 3) / 4);
}

/** Describes what anyone holding the package (server, network observer, attacker) can read. */
export function describePackage(packageBytes: ArrayBuffer | Uint8Array): PackageDescription {
  const parsed = parseBinaryEnvelope(packageBytes);
  const { header } = parsed;
  const totalBytes = packageBytes.byteLength;
  const payloadOffset = 9 + parsed.headerBytes.length;
  return {
    totalBytes,
    headerBytes: parsed.headerBytes.length,
    payloadOffset,
    payloadBytes: parsed.payload.length,
    recipientKeyId: header.recipientKeyId,
    signerKeyId: header.signerKeyId,
    keyAgreementAlgorithm: header.keyAgreementAlgorithm,
    keyDerivationAlgorithm: header.keyDerivationAlgorithm,
    contentAlgorithm: header.contentAlgorithm,
    kemCiphertextBytes: base64UrlByteLength(header.kemCiphertext),
    ephemeralKeyBytes: base64UrlByteLength(header.ephemeralClassicalPublicKey),
    nonceBytes: base64UrlByteLength(header.nonce),
    signatureBytes: parsed.signature.length,
    signerPublicKeyBytes: parsed.signer.publicKeyBytes.length,
  };
}

export type TamperKind = "content" | "signature";

export type TamperResult = {
  kind: TamperKind;
  bytes: ArrayBuffer;
  offset: number;
  before: number;
  after: number;
  description: string;
};

/** Returns a modified copy of the package with exactly one byte changed. */
export function tamperPackage(packageBytes: ArrayBuffer, kind: TamperKind): TamperResult {
  const copy = new Uint8Array(packageBytes).slice();
  const info = describePackage(copy);
  let offset: number;
  let after: number;
  if (kind === "content") {
    offset = info.payloadOffset + Math.floor(info.payloadBytes / 2);
    after = copy[offset]! ^ 0x01;
  } else {
    // Change one base64url character inside the signature value. The header stays
    // valid JSON of the same length, so only the signature check can catch it.
    const header = copy.subarray(9, info.payloadOffset);
    const marker = encoder.encode('"signature":"');
    const markerIndex = indexOf(header, marker);
    if (markerIndex < 0) throw new Error("Package header has no signature field");
    offset = 9 + markerIndex + marker.length + 100;
    const current = String.fromCharCode(copy[offset]!);
    const position = BASE64URL_ALPHABET.indexOf(current);
    after = BASE64URL_ALPHABET.charCodeAt((position + 1) % BASE64URL_ALPHABET.length);
  }
  const before = copy[offset]!;
  copy[offset] = after;
  const description = kind === "content"
    ? "Changed 1 byte in the middle of the encrypted file content."
    : "Changed 1 character of the sender's ML-DSA-65 signature.";
  return { kind, bytes: copy.buffer as ArrayBuffer, offset, before, after, description };
}

function indexOf(haystack: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

/** True if the UTF-8 text appears anywhere in the package bytes. */
export function packageContainsText(packageBytes: ArrayBuffer | Uint8Array, text: string): boolean {
  if (!text) return false;
  const bytes = packageBytes instanceof Uint8Array ? packageBytes : new Uint8Array(packageBytes);
  return indexOf(bytes, encoder.encode(text)) >= 0;
}
