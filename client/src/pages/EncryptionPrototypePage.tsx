import { useEffect, useRef, useState, type ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Download, FileKey2, FileLock2, KeyRound, ShieldCheck, Upload, XCircle } from "lucide-react";
import { createWorkerApplicationSession, decryptBinaryPackageWithWorker, encryptBinaryFileWithWorker, type WorkerApplicationSession } from "@/lib/encryptionApplication";
import type { BinaryDecryptedFile, BinaryEncryptedFile } from "@/lib/binaryEnvelope";
import { describePackage, packageContainsText, type PackageDescription } from "@/lib/demoInspection";
import { AlgorandAnchor, ByteComparison, measureOperation, OperationPipeline, PackageInspector, TamperLab, type OperationReport } from "@/components/demo/DemoPanels";

const PREVIEW_BYTES = 48;

const MAX_FILE_BYTES = 25 * 1024 * 1024;
type Mode = "encrypt" | "decrypt";

type StatusKind = "idle" | "working" | "success" | "error";

export default function EncryptionPrototypePage() {
  const sessionRef = useRef<WorkerApplicationSession | null>(null);
  const [mode, setMode] = useState<Mode>("encrypt");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [encrypted, setEncrypted] = useState<BinaryEncryptedFile | null>(null);
  const [decrypted, setDecrypted] = useState<BinaryDecryptedFile | null>(null);
  const [keys, setKeys] = useState<{ recipientKeyId: string; signerKeyId: string } | null>(null);
  const [status, setStatus] = useState("Choose a file to begin.");
  const [statusKind, setStatusKind] = useState<StatusKind>("idle");
  const [error, setError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [report, setReport] = useState<OperationReport | null>(null);
  const [demo, setDemo] = useState<{ info: PackageDescription; originalPreview: Uint8Array; nameFound: boolean; typeFound: boolean } | null>(null);

  const resetResults = () => {
    setEncrypted(null);
    setDecrypted(null);
    setReport(null);
    setDemo(null);
  };

  useEffect(() => {
    const session = createWorkerApplicationSession();
    sessionRef.current = session;
    let active = true;
    void session.publicState.then((state) => {
      if (active) setKeys(state);
    }).catch((cause) => showError(cause, "The isolated crypto worker could not start."));
    return () => {
      active = false;
      session.crypto.close();
      sessionRef.current = null;
    };
  }, []);

  const chooseMode = (nextMode: Mode) => {
    setMode(nextMode);
    setSelectedFile(null);
    resetResults();
    setError(null);
    setStatus(nextMode === "encrypt" ? "Choose a file to protect." : "Choose a .pqs file to open.");
    setStatusKind("idle");
  };

  const acceptFile = (file: File | undefined) => {
    if (!file) return;
    setError(null);
    resetResults();
    if (mode === "encrypt" && file.size > MAX_FILE_BYTES) {
      setSelectedFile(null);
      setStatusKind("error");
      setError("This browser prototype supports files up to 25 MB.");
      setStatus("File is too large.");
      return;
    }
    if (mode === "decrypt" && !file.name.toLowerCase().endsWith(".pqs")) {
      setSelectedFile(null);
      setStatusKind("error");
      setError("Choose a protected .pqs file.");
      setStatus("Unsupported file type.");
      return;
    }
    setSelectedFile(file);
    setStatusKind("idle");
    setStatus(`Ready: ${file.name} (${formatBytes(file.size)}).`);
  };

  const processFile = async () => {
    const session = sessionRef.current;
    if (!selectedFile || !session || statusKind === "working") return;
    setError(null);
    resetResults();
    setStatusKind("working");
    if (mode === "encrypt") {
      setStatus("Encrypting locally inside the isolated worker…");
      const { value, error: cause, report: measured } = await measureOperation("encrypt", () => encryptBinaryFileWithWorker(selectedFile, session));
      setReport(measured);
      if (!value) {
        return showError(cause, "The file could not be protected.");
      }

      // A short preview of the user's own file, only for the before/after comparison.
      const originalPreview = new Uint8Array(await selectedFile.slice(0, PREVIEW_BYTES).arrayBuffer());
      setDemo({
        info: describePackage(value.packageBytes),
        originalPreview,
        nameFound: packageContainsText(value.packageBytes, value.fileName),
        typeFound: packageContainsText(value.packageBytes, value.contentType),
      });
      setEncrypted(value);
      setStatusKind("success");
      setStatus("Signed and protected. Your .pqs file is ready to download.");
    } else {
      setStatus("Checking the signature, then decrypting inside the isolated worker…");
      const { value, error: cause, report: measured } = await measureOperation("decrypt", () => decryptBinaryPackageWithWorker(selectedFile, session));
      setReport(measured);
      if (!value) {
        return showError(cause, "The protected file could not be opened.");
      }

      setDecrypted(value);
      setStatusKind("success");
      setStatus("Signature verified and the original file was restored.");
    }
  };

  const openPackageBytes = (bytes: ArrayBuffer, name: string) => {
    const session = sessionRef.current;
    if (!session) return Promise.reject(new Error("The crypto worker is not ready."));
    return decryptBinaryPackageWithWorker(new File([bytes], name, { type: "application/octet-stream" }), session);
  };

  const download = (bytes: ArrayBuffer, name: string, type: string) => {
    const url = URL.createObjectURL(new Blob([bytes], { type }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = name;
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  };

  function showError(cause: unknown, fallback: string) {
    const value = cause as Error & { code?: string };
    setError(value?.code ? `${value.name ?? "OperationError"} [${value.code}]: ${value.message}` : cause instanceof Error ? cause.message : fallback);
    setStatusKind("error");
    setStatus("The operation was stopped safely.");
  }

  return (
    <main className="min-h-screen bg-background px-4 py-6 text-foreground sm:px-6 sm:py-10">
      <div className="mx-auto max-w-4xl space-y-8">
        <nav className="flex items-center justify-between gap-4" aria-label="Page navigation">
          <a href="#start" className="inline-flex items-center gap-2 text-sm font-semibold text-teal-200 hover:text-teal-100"><FileLock2 className="h-5 w-5" aria-hidden="true" />Private file demo</a>
        </nav>

        <header className="max-w-3xl space-y-5">
          <div className="flex items-center gap-3 text-teal-300"><ShieldCheck className="h-6 w-6" aria-hidden="true" /><span className="text-sm font-semibold uppercase tracking-[0.18em]">Secure file sending</span></div>
          <h1 className="font-display text-4xl font-bold tracking-tight sm:text-5xl">Protect a file before it leaves your browser.</h1>
          <p className="max-w-2xl text-lg leading-relaxed text-muted-foreground">This prototype encrypts PDFs and other files on your device. The server would receive only a locked <code>.pqs</code> package, never the readable file or private keys.</p>
        </header>

        <section className="grid gap-3 sm:grid-cols-2" aria-label="Choose an action">
          <ModeButton active={mode === "encrypt"} icon={<FileKey2 className="h-5 w-5" />} title="Encrypt PDF / protect a file" text="Lock a file locally and download a .pqs package." onClick={() => chooseMode("encrypt")} />
          <ModeButton active={mode === "decrypt"} icon={<Upload className="h-5 w-5" />} title="Decrypt .pqs / open a protected file" text="Open a package locally and restore the original file." onClick={() => chooseMode("decrypt")} />
        </section>

        <section id="start" className="scroll-mt-6 rounded-2xl border border-teal-300/30 bg-teal-400/5 p-5 shadow-xl shadow-teal-950/20 sm:p-7">
          <div className="flex items-start gap-4">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-teal-400/15 font-bold text-teal-200">1</div>
            <div className="min-w-0 flex-1">
              <h2 className="font-display text-2xl font-semibold">{mode === "encrypt" ? "Choose the file you want to protect" : "Choose the protected .pqs file"}</h2>
              <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{mode === "encrypt" ? "Your PDF or other binary file is read and processed by the isolated worker." : "The package signature is checked before the worker attempts decryption."}</p>
              <label onDragOver={(event) => { event.preventDefault(); setDragActive(true); }} onDragLeave={() => setDragActive(false)} onDrop={(event) => { event.preventDefault(); setDragActive(false); acceptFile(event.dataTransfer.files?.[0]); }} className={`mt-5 flex min-h-40 cursor-pointer flex-col items-center justify-center rounded-2xl border-2 border-dashed p-6 text-center transition ${dragActive ? "border-teal-300 bg-teal-300/10" : "border-border bg-background/30 hover:border-teal-300/60"}`}>
                <Upload className="h-8 w-8 text-teal-300" aria-hidden="true" />
                <span className="mt-3 font-semibold">Drop a file here or choose one</span>
                <span className="mt-1 text-sm text-muted-foreground">{mode === "encrypt" ? "PDF and other files · maximum 25 MB" : ".pqs protected packages"}</span>
                <span className="mt-4 rounded-lg bg-teal-500 px-4 py-2 text-sm font-semibold text-white">Choose a file</span>
                <input type="file" accept={mode === "decrypt" ? ".pqs,application/octet-stream" : undefined} className="sr-only" onChange={(event) => acceptFile(event.target.files?.[0])} />
              </label>
              {selectedFile && <p className="mt-4 rounded-xl border border-border bg-background/40 p-3 text-sm"><strong>{selectedFile.name}</strong><span className="ml-2 text-muted-foreground">{formatBytes(selectedFile.size)}</span></p>}
              <button type="button" onClick={() => void processFile()} disabled={!selectedFile || statusKind === "working" || !keys} className="mt-5 inline-flex min-h-12 w-full items-center justify-center gap-2 rounded-xl bg-teal-500 px-5 py-3 font-semibold text-white shadow-lg shadow-teal-500/20 transition hover:bg-teal-400 disabled:cursor-not-allowed disabled:opacity-40 sm:w-auto">{statusKind === "working" ? "Working locally…" : mode === "encrypt" ? "Protect this file" : "Open protected file"}<KeyRound className="h-5 w-5" aria-hidden="true" /></button>
            </div>
          </div>
        </section>

        <section className="rounded-2xl border border-border/60 bg-card/40 p-5 sm:p-6" aria-live="polite">
          <div className="flex items-start gap-3">
            {statusKind === "success" ? <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-300" aria-hidden="true" /> : statusKind === "error" ? <XCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-300" aria-hidden="true" /> : <KeyRound className="mt-0.5 h-5 w-5 shrink-0 text-teal-300" aria-hidden="true" />}
            <div><h2 className="font-display text-xl font-semibold">{statusKind === "success" ? "Ready" : "Status"}</h2><p className="mt-1 text-sm text-muted-foreground">{status}</p>{error && <p className="mt-3 rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200" role="alert">{error}</p>}</div>
          </div>
          {encrypted && <ResultCard title="Protected package ready" name={`${encrypted.fileName}.pqs`} detail={`${formatBytes(encrypted.packageBytes.byteLength)} encrypted bytes`} onDownload={() => download(encrypted.packageBytes, `${encrypted.fileName}.pqs`, "application/octet-stream")} />}
          {decrypted && <ResultCard title="Original file restored" name={decrypted.fileName} detail={`${formatBytes(decrypted.fileSize)} · ${decrypted.contentType}`} onDownload={() => download(decrypted.fileBytes, decrypted.fileName, decrypted.contentType)} />}
        </section>

        {(statusKind === "working" || report) && <OperationPipeline kind={mode} working={statusKind === "working"} report={report} />}

        {encrypted && demo && (
          <>
            <ByteComparison fileName={encrypted.fileName} original={demo.originalPreview} encrypted={new Uint8Array(encrypted.packageBytes, demo.info.payloadOffset, Math.min(PREVIEW_BYTES, demo.info.payloadBytes))} />
            <PackageInspector info={demo.info} fileName={encrypted.fileName} contentType={encrypted.contentType} fileSize={encrypted.fileSize} nameFound={demo.nameFound} typeFound={demo.typeFound} />
            <TamperLab packageBytes={encrypted.packageBytes} fileName={encrypted.fileName} openPackage={openPackageBytes} onDownload={download} />
            <AlgorandAnchor packageBytes={encrypted.packageBytes} />
          </>
        )}

        <details className="rounded-2xl border border-border/60 bg-card/30 p-5 sm:p-6"><summary className="cursor-pointer font-display text-lg font-semibold">Technical details</summary><div className="mt-4 space-y-3 text-sm leading-relaxed text-muted-foreground"><p>Private keys stay in a Web Worker. The binary envelope uses <strong className="text-foreground">PQS1</strong>, format version 1, a big-endian header length, canonical UTF-8 JSON, and raw encrypted bytes.</p><p>The cryptographic profile is X25519 + ML-KEM-1024, HKDF-SHA-256, AES-256-GCM, and a separate ML-DSA-65 signature. File name, MIME type, and size are inside the encrypted plaintext metadata.</p><p>Session recipient key ID: <code className="break-all">{keys?.recipientKeyId ?? "initializing"}</code><br />Session signer key ID: <code className="break-all">{keys?.signerKeyId ?? "initializing"}</code></p><p>Encryption, signing, verification and decryption are local-only: they make no network requests, and there is no production key directory.</p><p>Optional timestamp: the page can record the SHA-256 fingerprint of an encrypted <code>.pqs</code> package on <strong className="text-foreground">Algorand TestNet</strong>, as a zero-amount transaction whose note is <code>pqs1:sha256:&lt;fingerprint&gt;</code>. Only the fingerprint is sent to this server, which signs the transaction with its TestNet account. The file, the package and all keys stay in the browser. Anyone can later recompute the fingerprint and compare it with the public record to prove the package existed unchanged at that time. The fingerprint reveals nothing about the file's contents. Contacting the server and Algorand happens only when this step is used.</p><p>Worker isolation does not by itself protect against XSS, compromised dependencies, hostile extensions, or a compromised device.</p></div></details>

        <section className="rounded-2xl border border-amber-400/30 bg-amber-400/10 p-5 text-sm text-amber-100"><div className="flex gap-3"><AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" aria-hidden="true" /><div><p className="font-semibold">Prototype boundary</p><p className="mt-1 text-amber-100/80">This is a browser prototype, not production-hardened file sharing. A real service still needs authenticated recipient key discovery, key rotation and revocation, replay protection, secure deployment, and independent security review.</p></div></div></section>
      </div>
    </main>
  );
}

function ModeButton({ active, icon, title, text, onClick }: { active: boolean; icon: ReactNode; title: string; text: string; onClick: () => void }) {
  return <button type="button" onClick={onClick} className={`rounded-2xl border p-5 text-left transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300 ${active ? "border-teal-300 bg-teal-400/10" : "border-border/60 bg-card/30 hover:border-teal-300/50"}`} aria-pressed={active}><span className="flex items-center gap-3 font-semibold">{icon}{title}</span><span className="mt-2 block text-sm leading-relaxed text-muted-foreground">{text}</span></button>;
}

function ResultCard({ title, name, detail, onDownload }: { title: string; name: string; detail: string; onDownload: () => void }) {
  return <div className="mt-6 rounded-xl border border-emerald-300/30 bg-emerald-300/5 p-4"><p className="font-semibold text-emerald-200">{title}</p><p className="mt-1 break-all font-mono text-sm">{name}</p><p className="mt-1 text-xs text-muted-foreground">{detail}</p><button type="button" onClick={onDownload} className="mt-4 inline-flex min-h-11 items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-400"><Download className="h-4 w-4" aria-hidden="true" />Download</button></div>;
}

function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
