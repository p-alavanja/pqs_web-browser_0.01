import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Download, KeyRound, LockKeyhole, Upload } from "lucide-react";
import { type SignedEncryptedPayload } from "@/lib/browserEncryption";
import {
  createInMemoryCiphertextTransport,
  createWorkerApplicationSession,
  decryptSerializedPackageWithWorker,
  encryptFileWithWorker,
  getPackageSignatureStatusWithWorker,
  receiveAndVerifyPackageWithWorker,
  signAndSendEncryptedPackageWithWorker,
  signPackageWithWorker,
  type LocalEncryptionResult,
  type WorkerApplicationSession,
} from "@/lib/encryptionApplication";

export default function EncryptionPrototypePage() {
  const [workerSession] = useState<WorkerApplicationSession>(() => createWorkerApplicationSession());
  const [transport] = useState(() => createInMemoryCiphertextTransport());
  const [publicState, setPublicState] = useState<{ recipientKeyId: string; signerKeyId: string } | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<LocalEncryptionResult | null>(null);
  const [packageText, setPackageText] = useState("");
  const [packageId, setPackageId] = useState<string | null>(null);
  const [signedPackage, setSignedPackage] = useState<SignedEncryptedPayload | null>(null);
  const [signatureStatus, setSignatureStatus] = useState<"not-signed" | "valid" | "invalid">("not-signed");
  const [status, setStatus] = useState("Initializing isolated crypto worker…");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [vaultStatus, setVaultStatus] = useState("No encrypted vault saved in this browser.");

  useEffect(() => {
    let active = true;
    void workerSession.publicState.then((state) => { if (active) { setPublicState(state); setStatus("Worker ready. Secret keys remain inside the worker."); } }).catch((cause) => showError(cause, "The crypto worker could not initialize"));
    return () => { active = false; workerSession.crypto.close(); };
  }, [workerSession]);

  const processFile = async () => {
    if (!file || busy) return;
    setBusy(true); setError(null); setResult(null); setSignedPackage(null); setSignatureStatus("not-signed"); setStatus("Encrypting and locally verifying inside the worker…");
    try { const next = await encryptFileWithWorker(file, workerSession); setResult(next); setPackageText(next.serializedPackage); setStatus("Encrypted package created and locally verified by the worker. No network request was made."); }
    catch (cause) { showError(cause, "The worker encryption operation failed"); }
    finally { setBusy(false); }
  };

  const signCurrentPackage = async () => {
    if (!result || busy) return;
    setBusy(true); setError(null); setStatus("Signing and verifying the canonical package inside the worker…");
    try { const signed = await signPackageWithWorker(result.serializedPackage, workerSession); const signature = await getPackageSignatureStatusWithWorker(signed, workerSession); setSignedPackage(signed); setSignatureStatus(signature); setStatus("ML-DSA signature created and verified inside the worker."); }
    catch (cause) { setSignatureStatus("invalid"); showError(cause, "The sender-signature operation failed"); }
    finally { setBusy(false); }
  };

  const sendPackage = async () => {
    if (!result || busy) return;
    setBusy(true); setError(null); setStatus("Signing the package in the worker and sending ciphertext plus public envelope through the local adapter…");
    try { const submission = await signAndSendEncryptedPackageWithWorker(result.serializedPackage, result.payloadId, transport, workerSession, { source: "local-prototype" }); setSignedPackage(submission.signedPackage); setSignatureStatus("valid"); setPackageId(submission.packageId); setStatus("Signed ciphertext package and non-secret metadata stored locally. No plaintext or private key entered the adapter."); }
    catch (cause) { showError(cause, "The local ciphertext transport failed"); }
    finally { setBusy(false); }
  };

  const receivePackage = async () => {
    if (!packageId || busy) return;
    setBusy(true); setError(null); setStatus("Retrieving, verifying the signature, and decrypting inside the worker…");
    try {
      const received = await receiveAndVerifyPackageWithWorker(packageId, transport, workerSession);
      setSignedPackage(received.signedPackage ?? null);
      setSignatureStatus(received.signatureStatus);
      if (received.signatureStatus === "invalid") { setResult(null); setStatus("The retrieved package has an invalid signature and was not decrypted."); return; }
      if (!received.decrypted) throw new Error("Verified package did not produce a decrypted result");
      setResult(received.decrypted); setPackageText(received.decrypted.serializedPackage);
      setStatus(received.signatureStatus === "valid" ? "Signature valid. Package decrypted inside the worker." : "Package decrypted inside the worker, but it was not signed.");
    }
    catch (cause) { showError(cause, "The received package could not be decrypted"); }
    finally { setBusy(false); }
  };

  const decryptLoadedPackage = async () => {
    if (!packageText.trim() || busy) return;
    setBusy(true); setError(null); setStatus("Parsing and decrypting the loaded package inside the worker…");
    try { const next = await decryptSerializedPackageWithWorker(packageText, workerSession); setResult(next); setSignedPackage(null); setSignatureStatus("not-signed"); setStatus("Loaded package decrypted by the worker. No signed envelope was provided, so signature status is not-signed."); }
    catch (cause) { showError(cause, "The package could not be decrypted"); }
    finally { setBusy(false); }
  };

  const loadPackageFile = async (selected: File | undefined) => { if (!selected) return; setError(null); setPackageText(await selected.text()); setStatus("Package loaded locally. Decryption will occur inside the worker."); };
  const saveVault = async () => {
    if (vaultPassphrase.length < 12 || busy) return;
    setBusy(true); setError(null);
    try { const blob = await workerSession.crypto.exportVault(vaultPassphrase); localStorage.setItem("pqsl.encrypted-key-vault", blob); setVaultStatus("Encrypted vault saved locally. Only the encrypted blob left the worker."); }
    catch (cause) { showError(cause, "The encrypted vault could not be saved"); }
    finally { setBusy(false); }
  };
  const unlockVault = async (blob = localStorage.getItem("pqsl.encrypted-key-vault")) => {
    if (!blob || vaultPassphrase.length < 12 || busy) return;
    setBusy(true); setError(null);
    try { const state = await workerSession.crypto.importVault(blob, vaultPassphrase); setPublicState(state); setVaultStatus("Encrypted vault unlocked. Recipient and signer secrets remain inside the worker."); }
    catch (cause) { showError(cause, "The encrypted vault could not be unlocked"); }
    finally { setBusy(false); }
  };
  const deleteVault = async () => { localStorage.removeItem("pqsl.encrypted-key-vault"); await workerSession.crypto.clearSecrets(); setVaultStatus("Vault deleted and worker secrets cleared. Refresh to create a new session."); };
  const downloadVault = () => { const blob = localStorage.getItem("pqsl.encrypted-key-vault"); if (!blob) return; const url = URL.createObjectURL(new Blob([blob], { type: "application/json" })); const anchor = document.createElement("a"); anchor.href = url; anchor.download = "pqsl-encrypted-key-vault.json"; anchor.click(); URL.revokeObjectURL(url); };
  const importVaultFile = async (selected: File | undefined) => { if (!selected) return; await unlockVault(await selected.text()); };
  const downloadPackage = () => { if (!result) return; const url = URL.createObjectURL(new Blob([result.serializedPackage], { type: "application/json" })); const anchor = document.createElement("a"); anchor.href = url; anchor.download = `${file?.name || "payload"}.pqsl.json`; anchor.click(); URL.revokeObjectURL(url); };

  function showError(cause: unknown, fallback: string) {
    const value = cause as Error & { code?: string };
    setError(value?.code ? `${value.name || "OperationError"} [${value.code}]: ${value.message}` : cause instanceof Error ? cause.message : fallback);
    setStatus("The operation was rejected.");
  }

  return <main className="min-h-screen bg-background px-4 py-10 text-foreground sm:px-6"><div className="mx-auto max-w-4xl space-y-8">
    <div className="flex items-center justify-end gap-4"><span className="rounded-full border border-amber-400/40 bg-amber-400/10 px-3 py-1 text-xs font-medium text-amber-300">WORKER-ISOLATED FOUNDATION</span></div>
    <header className="max-w-3xl space-y-4"><div className="flex items-center gap-3 text-teal-300"><LockKeyhole className="h-6 w-6" /><span className="text-sm font-semibold uppercase tracking-[0.18em]">Encrypted payload handoff</span></div><h1 className="font-display text-4xl font-bold tracking-tight sm:text-5xl">Protect and authenticate a payload before it leaves the browser</h1><p className="text-lg leading-relaxed text-muted-foreground">The UI owns no raw private-key bytes. A worker performs X25519 + ML-KEM-1024 encryption, ML-DSA-65 signing, verification, and decryption; React receives only public IDs and operation results.</p></header>
    <section className="grid gap-4 md:grid-cols-3"><FlowCard number="1" title="Worker" text="Owns session secret keys and performs cryptographic operations behind a postMessage protocol." /><FlowCard number="2" title="Backend later" text="Receives only serialized ciphertext, optional public signature envelopes, and non-secret metadata." /><FlowCard number="3" title="Recipient" text="Verifies sender authenticity separately, then decrypts with the recipient key held in the worker." /></section>
    <section className="rounded-2xl border border-amber-400/30 bg-amber-400/10 p-5 text-sm text-amber-100"><div className="flex gap-3"><AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" /><div><p className="font-semibold">Enterprise boundary</p><p className="mt-1 text-amber-100/80">Worker isolation reduces direct UI access to key bytes but does not defeat XSS, malicious dependencies, hostile extensions, or device compromise. Signatures prove package integrity and key possession at signing time; an authenticated key directory is still required for identity.</p></div></div></section>
    <section className="rounded-2xl border border-indigo-400/30 bg-indigo-400/5 p-6"><div className="flex items-start gap-3"><KeyRound className="mt-1 h-5 w-5 text-indigo-300" /><div className="w-full"><h2 className="font-display text-xl font-semibold">Enterprise Phase 3 readiness</h2><p className="mt-2 text-sm leading-relaxed text-muted-foreground">The prototype now exposes the server contracts for tenant-scoped identity, SSO claims, device/session policy, versioned key lifecycle, KMS/HSM/BYOK custody, rate-limit providers, and redacted SIEM-ready audit events.</p><div className="mt-4 grid gap-3 text-sm sm:grid-cols-3"><Readiness title="Implemented boundary" items={["Worker key isolation", "Encrypted password vault", "Versioned rotation/revocation"]} /><Readiness title="Provider interfaces" items={["OIDC/SAML claims", "KMS/HSM/BYOK", "Shared rate limiting + audit export"]} /><Readiness title="Still required" items={["Real SSO identity provider", "Production KMS/HSM", "Independent security audit"]} /></div><p className="mt-4 text-xs text-indigo-100/70">No external SSO, KMS, HSM, SIEM, or production migration is activated by this page. The local prototype remains offline and uses the in-memory transport.</p></div></div></section>
    <section className="rounded-2xl border border-border/60 bg-card/40 p-6"><div className="flex items-start gap-3"><KeyRound className="mt-1 h-5 w-5 text-teal-300" /><div><h2 className="font-display text-xl font-semibold">Public session state</h2><p className="mt-1 break-all font-mono text-xs text-muted-foreground">Recipient key ID: {publicState?.recipientKeyId ?? "initializing…"}</p><p className="mt-1 break-all font-mono text-xs text-muted-foreground">Signer key ID: {publicState?.signerKeyId ?? "initializing…"}</p><p className="mt-2 text-sm text-muted-foreground">Secret ML-KEM, X25519, and ML-DSA keys remain inside the worker and are never rendered or serialized.</p></div></div></section>
    <section className="rounded-2xl border border-emerald-400/30 bg-emerald-400/5 p-6"><h2 className="font-display text-xl font-semibold">Key Vault &amp; lifecycle</h2><p className="mt-2 text-sm leading-relaxed text-muted-foreground">Save an encrypted recovery blob so a refresh does not require a new session. The password fallback uses PBKDF2-SHA-256 with 600,000 iterations and AES-256-GCM. Only the encrypted blob is stored in local browser storage; decrypted keys remain in the worker.</p><p className="mt-3 text-sm text-emerald-100">Encryption key status: active · signer key status: active · {vaultStatus}</p><label className="mt-4 block text-sm font-medium" htmlFor="vault-passphrase">Vault passphrase</label><input id="vault-passphrase" type="password" minLength={12} value={vaultPassphrase} onChange={(event) => setVaultPassphrase(event.target.value)} placeholder="At least 12 characters" className="mt-2 w-full rounded-lg border border-border bg-background p-3 text-sm" /><div className="mt-4 flex flex-wrap gap-3"><button type="button" onClick={() => void saveVault()} disabled={busy || vaultPassphrase.length < 12} className="rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-white disabled:opacity-40">Save encrypted vault</button><button type="button" onClick={() => void unlockVault()} disabled={busy || vaultPassphrase.length < 12} className="rounded-lg border border-emerald-300/40 px-4 py-2 text-sm font-semibold text-emerald-100 disabled:opacity-40">Unlock saved vault</button><button type="button" onClick={downloadVault} className="rounded-lg border border-border px-4 py-2 text-sm font-medium">Export backup</button><label className="inline-flex cursor-pointer items-center rounded-lg border border-border px-4 py-2 text-sm font-medium">Import backup<input type="file" accept="application/json,.json" className="sr-only" onChange={(event) => void importVaultFile(event.target.files?.[0])} /></label><button type="button" onClick={() => void deleteVault()} className="rounded-lg border border-red-300/40 px-4 py-2 text-sm font-medium text-red-200">Delete vault &amp; clear worker</button></div><p className="mt-4 text-xs text-muted-foreground">Passkey PRF is an optional platform-specific wrapping-key integration point; do not treat a browser as PRF-capable until a real WebAuthn credential ceremony succeeds.</p></section>
    <section className="rounded-2xl border border-border/60 bg-card/40 p-6"><label htmlFor="document" className="block text-sm font-semibold">Create a package inside the worker</label><input id="document" type="file" className="mt-3 block w-full rounded-lg border border-border bg-background p-3 text-sm" onChange={(event) => { setFile(event.target.files?.[0] ?? null); setResult(null); setSignedPackage(null); setSignatureStatus("not-signed"); setError(null); setStatus("Ready for worker processing."); }} /><div className="mt-5 flex flex-wrap gap-3"><button type="button" onClick={processFile} disabled={!file || busy || !publicState} className="rounded-lg bg-teal-500 px-5 py-3 font-semibold text-white hover:bg-teal-400 disabled:opacity-40">{busy ? "Processing in worker…" : "Create encrypted package"}</button>{result && <button type="button" onClick={sendPackage} disabled={busy} className="rounded-lg border border-sky-300/40 px-4 py-3 text-sm font-semibold text-sky-100 hover:bg-sky-300/10 disabled:opacity-40">Sign and store locally</button>}</div></section>
    <section className="rounded-2xl border border-sky-400/30 bg-sky-400/5 p-6"><h2 className="font-display text-xl font-semibold">Transport adapter status</h2><p className="mt-2 text-sm leading-relaxed text-muted-foreground">This page uses an in-memory ciphertext adapter. The HTTP adapter is implemented but inactive until a real endpoint, authentication policy, and authorization model are configured.</p><p className="mt-4 text-sm text-muted-foreground">{packageId ? `Stored package: ${packageId}` : "No package stored through the adapter yet."}</p><button type="button" onClick={receivePackage} disabled={!packageId || busy} className="mt-4 rounded-lg border border-sky-300/40 px-4 py-2 text-sm font-semibold text-sky-100 hover:bg-sky-300/10 disabled:opacity-40">Retrieve and decrypt in worker</button></section>
    <section className="rounded-2xl border border-violet-400/30 bg-violet-400/5 p-6"><h2 className="font-display text-xl font-semibold">Sender signature</h2><p className="mt-2 text-sm text-muted-foreground">ML-DSA-65 is a separate signature layer over the canonical encrypted package. It does not encrypt and does not establish identity without a trusted signer-key directory.</p><p className="mt-3 text-sm">Status: <span className={signatureStatus === "valid" ? "text-emerald-300" : signatureStatus === "invalid" ? "text-red-300" : "text-amber-200"}>{signatureStatus}</span></p>{signatureStatus === "invalid" && <p className="mt-3 rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">Invalid signature: this package must not be trusted or decrypted.</p>}{signatureStatus === "not-signed" && <p className="mt-3 rounded-lg border border-amber-400/30 bg-amber-400/10 p-3 text-sm text-amber-100">Not signed: encryption may still protect confidentiality, but sender integrity and key possession were not verified.</p>}<button type="button" onClick={signCurrentPackage} disabled={!result || busy} className="mt-4 rounded-lg border border-violet-300/40 px-4 py-2 text-sm font-semibold text-violet-100 hover:bg-violet-300/10 disabled:opacity-40">Sign and verify in worker</button>{signedPackage && <p className="mt-3 break-all font-mono text-xs text-violet-100">Signed envelope verified or ready for ciphertext transport. Signer key ID: {signedPackage.signerKeyId}</p>}</section>
    <section className="rounded-2xl border border-border/60 bg-card/40 p-6"><div className="flex items-center gap-2"><Upload className="h-5 w-5 text-teal-300" /><h2 className="font-display text-xl font-semibold">Load and decrypt a package</h2></div><p className="mt-2 text-sm text-muted-foreground">Paste or load a package. Parsing and decryption happen in the worker; the UI receives only the authenticated result.</p><textarea value={packageText} onChange={(event) => setPackageText(event.target.value)} className="mt-4 min-h-36 w-full rounded-lg border border-border bg-background p-3 font-mono text-xs" placeholder="Paste the .pqsl.json package here" aria-label="Encrypted package JSON" /><div className="mt-4 flex flex-wrap gap-3"><label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-border px-4 py-2 text-sm font-medium hover:bg-background"><Upload className="h-4 w-4" />Load package file<input type="file" accept="application/json,.json" className="sr-only" onChange={(event) => void loadPackageFile(event.target.files?.[0])} /></label><button type="button" onClick={() => void decryptLoadedPackage()} disabled={!packageText.trim() || busy} className="rounded-lg bg-teal-500 px-4 py-2 text-sm font-semibold text-white hover:bg-teal-400 disabled:opacity-40">Decrypt in worker</button></div><p className="mt-4 text-sm text-muted-foreground">{status}</p>{error && <p className="mt-3 rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</p>}</section>
    {result && <section className="space-y-5 rounded-2xl border border-teal-400/30 bg-teal-400/5 p-6"><div className="flex items-start justify-between gap-4"><div><h2 className="font-display text-xl font-semibold">Authenticated package</h2><p className="mt-1 text-sm text-muted-foreground">Worker verification completed with AES-GCM.</p></div><CheckCircle2 className="h-6 w-6 text-teal-300" /></div><dl className="grid gap-4 text-sm sm:grid-cols-2"><Detail label="Payload ID" value={result.payloadId} mono /><Detail label="Package fingerprint" value={result.fingerprint} mono /><Detail label="Content type" value={result.contentType} mono /><Detail label="Plaintext preview" value={result.plaintextPreview} /></dl><button type="button" onClick={downloadPackage} className="inline-flex items-center gap-2 rounded-lg border border-border px-4 py-2 text-sm font-medium hover:bg-background"><Download className="h-4 w-4" />Download encrypted package</button><details><summary className="cursor-pointer text-sm text-muted-foreground">Inspect serialized ciphertext package</summary><pre className="mt-3 max-h-72 overflow-auto rounded-lg bg-background p-4 text-xs">{result.serializedPackage}</pre></details></section>}
  </div></main>;
}

function FlowCard({ number, title, text }: { number: string; title: string; text: string }) { return <article className="rounded-2xl border border-border/60 bg-card/30 p-5"><div className="mb-4 flex h-8 w-8 items-center justify-center rounded-full bg-teal-400/15 font-semibold text-teal-300">{number}</div><h2 className="font-display text-lg font-semibold">{title}</h2><p className="mt-2 text-sm leading-relaxed text-muted-foreground">{text}</p></article>; }
function Readiness({ title, items }: { title: string; items: string[] }) { return <div className="rounded-xl border border-indigo-300/20 bg-background/30 p-3"><p className="font-semibold text-indigo-100">{title}</p><ul className="mt-2 space-y-1 text-xs text-muted-foreground">{items.map((item) => <li key={item}>• {item}</li>)}</ul></div>; }
function Detail({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) { return <div><dt className="text-muted-foreground">{label}</dt><dd className={`mt-1 break-words text-foreground ${mono ? "font-mono text-xs" : "text-sm"}`}>{value}</dd></div>; }
