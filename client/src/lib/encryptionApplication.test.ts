import { describe, expect, it } from "vitest";
import { EncryptionError, generateRecipientKeyPair, generateSigningKeyPair, signEncryptedPayload, verifySignedEncryptedPayload } from "./browserEncryption";
import {
  EncryptionTransportError,
  createInMemoryTransport,
  createInMemoryCiphertextTransport,
  createInMemoryCiphertextTransport,
  createLocalEncryptionSession,
  createWorkerApplicationSession,
  createHttpEncryptedPayloadTransport,
  decryptSerializedPackageLocally,
  encryptFileForRecipient,
  encryptFileWithWorker,
  getPackageSignatureStatusWithWorker,
  receiveAndVerifyPackageWithWorker,
  signAndSendPackageWithWorker,
  signAndSendEncryptedPackageWithWorker,
  signPackageWithWorker,
  verifyPackageWithWorker,
  receiveAndDecryptPackage,
  sendEncryptedPackage,
} from "./encryptionApplication";

function expectCode(action: () => unknown, code: EncryptionError["code"]): void {
  try { action(); throw new Error("Expected error"); }
  catch (error) { expect(error).toBeInstanceOf(EncryptionError); expect((error as EncryptionError).code).toBe(code); }
}

function makeFile(text: string): File { return new File([text], "message.txt", { type: "text/plain" }); }
function hex(bytes: Uint8Array): string { return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(""); }
function keyResponse(recipient: ReturnType<typeof generateRecipientKeyPair>) {
  return { publicKey: { kemAlgorithm: recipient.publicKey.kemAlgorithm, classicalAlgorithm: recipient.publicKey.classicalAlgorithm, keyId: recipient.publicKey.keyId, kemBytes: hex(recipient.publicKey.kemBytes), classicalBytes: hex(recipient.publicKey.classicalBytes) } };
}

describe("encrypted-payload application transport boundary", () => {
  it("encrypts for a public key without requiring the sender to hold the recipient secret", async () => {
    const recipient = generateRecipientKeyPair();
    const sent = await encryptFileForRecipient(makeFile("recipient-only encryption"), recipient.publicKey);
    expect(sent.recipientKeyId).toBe(recipient.publicKey.keyId);
    expect(sent.serializedPackage).toContain("pqsl.encrypted-payload");
    expect(sent.serializedPackage).not.toContain("kemSecretKey");
    expect(sent.serializedPackage).not.toContain("classicalSecretKey");
  });

  it("stores and retrieves only serialized ciphertext through the adapter", async () => {
    const session = createLocalEncryptionSession();
    const transport = createInMemoryTransport(session.recipient);
    const sent = await encryptFileForRecipient(makeFile("transported locally"), session.recipient.publicKey);
    await sendEncryptedPackage(sent, transport);
    const received = await receiveAndDecryptPackage(sent.packageId, transport, session.recipient);
    expect(received.plaintextPreview).toContain("transported locally");
    expect(received.fingerprint).toBe(sent.fingerprint);
  });

  it("decrypts an uploaded serialized package locally", async () => {
    const session = createLocalEncryptionSession();
    const sent = await encryptFileForRecipient(makeFile("uploaded package"), session.recipient.publicKey);
    const result = decryptSerializedPackageLocally(sent.serializedPackage, session);
    expect(result.plaintextPreview).toContain("uploaded package");
  });

  it("rejects a package for a different recipient and malformed input", async () => {
    const session = createLocalEncryptionSession();
    const other = createLocalEncryptionSession();
    const sent = await encryptFileForRecipient(makeFile("wrong key"), session.recipient.publicKey);
    expectCode(() => decryptSerializedPackageLocally(sent.serializedPackage, other), "WRONG_RECIPIENT");
    expectCode(() => decryptSerializedPackageLocally("not-json", session), "MALFORMED_PACKAGE");
  });

  it("rejects changed ciphertext received from the adapter", async () => {
    const session = createLocalEncryptionSession();
    const transport = createInMemoryTransport(session.recipient);
    const sent = await encryptFileForRecipient(makeFile("tamper"), session.recipient.publicKey);
    const changed = sent.serializedPackage.replace(/"ciphertext":"([^"])/, '"ciphertext":"A$1');
    await transport.storeEncryptedPackage(sent.packageId, changed);
    await expect(receiveAndDecryptPackage(sent.packageId, transport, session.recipient)).rejects.toMatchObject({ code: "AUTHENTICATION_FAILED" });
  });

  it("gets a validated public key and sends/receives ciphertext over HTTP", async () => {
    const recipient = generateRecipientKeyPair();
    const sent = await encryptFileForRecipient(makeFile("http ciphertext"), recipient.publicKey);
    const requests: Array<{ url: string; method: string; body?: string }> = [];
    const fetchImpl = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      requests.push({ url, method: init?.method ?? "GET", body: typeof init?.body === "string" ? init.body : undefined });
      if (url.includes("/encryption-keys/current")) return new Response(JSON.stringify(keyResponse(recipient)), { status: 200 });
      if (init?.method === "POST") return new Response(JSON.stringify({ packageId: sent.packageId }), { status: 201 });
      return new Response(JSON.stringify({ serializedPackage: sent.serializedPackage }), { status: 200 });
    };
    const transport = createHttpEncryptedPayloadTransport({ baseUrl: "https://service.example/api", fetchImpl });
    const publicKey = await transport.getRecipientPublicKey(recipient.publicKey.keyId);
    expect(publicKey.keyId).toBe(recipient.publicKey.keyId);
    await transport.storeEncryptedPackage(sent.packageId, sent.serializedPackage);
    expect(await transport.retrieveEncryptedPackage(sent.packageId)).toBe(sent.serializedPackage);
    expect(requests.map((request) => request.method)).toEqual(["GET", "POST", "GET"]);
    expect(requests[1].body).toContain("serializedPackage");
    expect(requests[1].body).not.toContain("kemSecretKey");
    expect(requests[1].body).not.toContain("plaintext");
  });

  it("rejects an invalid public-key response as a protocol error", async () => {
    const recipient = generateRecipientKeyPair();
    const transport = createHttpEncryptedPayloadTransport({
      baseUrl: "https://service.example",
      fetchImpl: async () => new Response(JSON.stringify({ publicKey: { ...keyResponse(recipient).publicKey, keyId: "00" } }), { status: 200 }),
    });
    await expect(transport.getRecipientPublicKey("recipient")).rejects.toMatchObject({ kind: "PROTOCOL" });
  });

  it("distinguishes HTTP and network failures", async () => {
    const httpTransport = createHttpEncryptedPayloadTransport({ baseUrl: "https://service.example", fetchImpl: async () => new Response("denied", { status: 403 }) });
    await expect(httpTransport.getRecipientPublicKey("recipient")).rejects.toMatchObject({ kind: "HTTP", status: 403 });
    const networkTransport = createHttpEncryptedPayloadTransport({ baseUrl: "https://service.example", fetchImpl: async () => { throw new Error("offline"); } });
    await expect(networkTransport.getRecipientPublicKey("recipient")).rejects.toMatchObject({ kind: "NETWORK" });
    expect(EncryptionTransportError).toBeDefined();
  });

  it("signs the canonical encrypted package with a separate ML-DSA key and verifies it", async () => {
    const recipient = generateRecipientKeyPair();
    const signer = generateSigningKeyPair();
    const sent = await encryptFileForRecipient(makeFile("signed package"), recipient.publicKey);
    const signed = signEncryptedPayload(sent.serializedPackage, signer);
    expect(verifySignedEncryptedPayload(signed, signer.publicKey)).toBe(true);
    expect(signed.serializedPackage).toBe(sent.serializedPackage);
    expect(signed.signerKeyId).not.toBe(recipient.publicKey.keyId);
  });

  it("rejects modified signed packages and wrong signer keys", async () => {
    const recipient = generateRecipientKeyPair();
    const signer = generateSigningKeyPair();
    const otherSigner = generateSigningKeyPair();
    const sent = await encryptFileForRecipient(makeFile("signature tamper"), recipient.publicKey);
    const signed = signEncryptedPayload(sent.serializedPackage, signer);
    const tamperedPackage = signed.serializedPackage.replace(/"ciphertext":"([^"])/, '"ciphertext":"A$1');
    expect(() => verifySignedEncryptedPayload({ ...signed, serializedPackage: tamperedPackage }, signer.publicKey)).toThrowError(/signature/i);
    expect(() => verifySignedEncryptedPayload(signed, otherSigner.publicKey)).toThrowError(/different signer/i);
  });

  it("sends an optional signed envelope and non-secret metadata over HTTP", async () => {
    const recipient = generateRecipientKeyPair();
    const signer = generateSigningKeyPair();
    const sent = await encryptFileForRecipient(makeFile("signed HTTP"), recipient.publicKey);
    const signed = signEncryptedPayload(sent.serializedPackage, signer);
    let body = "";
    const transport = createHttpEncryptedPayloadTransport({
      baseUrl: "https://service.example",
      fetchImpl: async (_input, init) => { body = String(init?.body ?? ""); return new Response("{}", { status: 202 }); },
    });
    await transport.storeEncryptedPackage(sent.packageId, sent.serializedPackage, { signedPackage: signed, metadata: { purpose: "test" } });
    expect(body).toContain("signedPackage");
    expect(body).toContain("ML-DSA-65");
    expect(body).toContain("purpose");
    expect(body).not.toContain("secretKeyBytes");
  });

  it("retrieves a signed envelope with the ciphertext and rejects mismatched binding", async () => {
    const recipient = generateRecipientKeyPair();
    const signer = generateSigningKeyPair();
    const sent = await encryptFileForRecipient(makeFile("retrieved signed"), recipient.publicKey);
    const signed = signEncryptedPayload(sent.serializedPackage, signer);
    const transport = createHttpEncryptedPayloadTransport({
      baseUrl: "https://service.example",
      fetchImpl: async () => new Response(JSON.stringify({ serializedPackage: sent.serializedPackage, signedPackage: signed, metadata: { purpose: "test" } }), { status: 200 }),
    });
    const retrieved = await transport.retrieveEncryptedPackageWithEnvelope!(sent.packageId);
    expect(retrieved.serializedPackage).toBe(sent.serializedPackage);
    expect(retrieved.signedPackage).toEqual(signed);
    expect(retrieved.metadata).toEqual({ purpose: "test" });

    const invalidTransport = createHttpEncryptedPayloadTransport({
      baseUrl: "https://service.example",
      fetchImpl: async () => new Response(JSON.stringify({ serializedPackage: sent.serializedPackage, signedPackage: { ...signed, serializedPackage: `${sent.serializedPackage} ` } }), { status: 200 }),
    });
    await expect(invalidTransport.retrieveEncryptedPackageWithEnvelope!(sent.packageId)).rejects.toMatchObject({ kind: "PROTOCOL" });
  });

  it("verifies a retrieved signed package before decrypting and preserves metadata", async () => {
    const session = createWorkerApplicationSession();
    const result = await encryptFileWithWorker(makeFile("receive verified"), session);
    const signed = await signPackageWithWorker(result.serializedPackage, session);
    const transport = {
      async retrieveEncryptedPackageWithEnvelope() {
        return { serializedPackage: result.serializedPackage, signedPackage: signed, metadata: { tenant: "acme", classification: "internal" } };
      },
      async retrieveEncryptedPackage() { return result.serializedPackage; },
    };
    const received = await receiveAndVerifyPackageWithWorker(result.payloadId, transport, session);
    expect(received.signatureStatus).toBe("valid");
    expect(received.decrypted?.plaintextPreview).toContain("receive verified");
    expect(received.metadata).toEqual({ tenant: "acme", classification: "internal" });
    session.crypto.close();
  });

  it("returns not-signed for an unsigned envelope-capable transport and decrypts", async () => {
    const session = createWorkerApplicationSession();
    const result = await encryptFileWithWorker(makeFile("unsigned receive"), session);
    const transport = {
      async retrieveEncryptedPackageWithEnvelope() { return { serializedPackage: result.serializedPackage, metadata: { source: "legacy" } }; },
      async retrieveEncryptedPackage() { return result.serializedPackage; },
    };
    const received = await receiveAndVerifyPackageWithWorker(result.payloadId, transport, session);
    expect(received.signatureStatus).toBe("not-signed");
    expect(received.decrypted?.plaintextPreview).toContain("unsigned receive");
    expect(received.metadata).toEqual({ source: "legacy" });
    session.crypto.close();
  });

  it("returns invalid and does not decrypt a tampered retrieved signature", async () => {
    const session = createWorkerApplicationSession();
    const result = await encryptFileWithWorker(makeFile("tampered receive"), session);
    const signed = await signPackageWithWorker(result.serializedPackage, session);
    const tampered = { ...signed, signature: `${signed.signature.slice(0, -1)}${signed.signature.endsWith("A") ? "B" : "A"}` };
    const transport = {
      async retrieveEncryptedPackageWithEnvelope() { return { serializedPackage: result.serializedPackage, signedPackage: tampered }; },
      async retrieveEncryptedPackage() { return result.serializedPackage; },
    };
    const received = await receiveAndVerifyPackageWithWorker(result.payloadId, transport, session);
    expect(received.signatureStatus).toBe("invalid");
    expect(received.decrypted).toBeUndefined();
    session.crypto.close();
  });

  it("falls back to legacy ciphertext retrieval when envelope retrieval is unavailable", async () => {
    const session = createWorkerApplicationSession();
    const result = await encryptFileWithWorker(makeFile("legacy receive"), session);
    const transport = { async retrieveEncryptedPackage() { return result.serializedPackage; } };
    const received = await receiveAndVerifyPackageWithWorker(result.payloadId, transport, session);
    expect(received.signatureStatus).toBe("not-signed");
    expect(received.decrypted?.plaintextPreview).toContain("legacy receive");
    session.crypto.close();
  });

  it("runs the application flow through the worker-owned session", async () => {
    const session = createWorkerApplicationSession();
    const transport = createInMemoryCiphertextTransport();
    const publicState = await session.publicState;
    const result = await encryptFileWithWorker(makeFile("worker application"), session);
    expect(result.plaintextPreview).toContain("worker application");
    const signed = await signPackageWithWorker(result.serializedPackage, session);
    expect(await verifyPackageWithWorker(signed, session)).toBe("valid");
    expect(await getPackageSignatureStatusWithWorker(undefined, session)).toBe("not-signed");
    const altered = { ...signed, signature: `${signed.signature.slice(0, -1)}${signed.signature.endsWith("A") ? "B" : "A"}` };
    expect(await getPackageSignatureStatusWithWorker(altered, session)).toBe("invalid");
    await signAndSendPackageWithWorker(result.serializedPackage, result.payloadId, transport, session);
    const received = await receiveAndVerifyPackageWithWorker(result.payloadId, transport, session);
    expect(received.signatureStatus).toBe("valid");
    expect(received.decrypted?.payloadId).toBe(result.payloadId);
    expect(publicState).not.toHaveProperty("kemSecretKey");
    session.crypto.close();
  });

  it("signs, sends, and retrieves the complete signed submission through the in-memory transport", async () => {
    const session = createWorkerApplicationSession();
    const sent = await encryptFileWithWorker(makeFile("complete signed submission"), session);
    const transport = createInMemoryTransport(generateRecipientKeyPair());
    const submission = await signAndSendEncryptedPackageWithWorker(sent.serializedPackage, sent.payloadId, transport, session, { source: "test", classification: "internal" });
    const retrieved = await transport.retrieveEncryptedPackageWithEnvelope!(sent.payloadId);
    expect(submission.packageId).toBe(sent.payloadId);
    expect(retrieved.serializedPackage).toBe(sent.serializedPackage);
    expect(retrieved.signedPackage).toEqual(submission.signedPackage);
    expect(retrieved.metadata).toEqual({ source: "test", classification: "internal" });
    session.crypto.close();
  });
});
