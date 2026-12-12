import { useEffect, useState, type ReactNode } from "react";
import { ArrowRight, Check, CircleSlash, Download, ExternalLink, Eye, Link2, EyeOff, Lock, LoaderCircle, PenLine, Send, ShieldAlert, ShieldCheck, Timer, WifiOff, X } from "lucide-react";
import type { BinaryDecryptedFile } from "@/lib/binaryEnvelope";
import { hexRows, tamperPackage, type PackageDescription, type TamperKind, type TamperResult } from "@/lib/demoInspection";

/* ------------------------------------------------------------------ */
/* Measurement                                                         */
/* ------------------------------------------------------------------ */

export type OperationKind = "encrypt" | "decrypt";

export type OperationReport = {
  kind: OperationKind;
  ok: boolean;
  ms: number;
  networkRequests: number;
  failedStep?: number;
  errorCode?: string;
};

/** Runs an operation and records how long it took and how many network requests the page made meanwhile. */
export async function measureOperation<T>(kind: OperationKind, run: () => Promise<T>): Promise<{ value?: T; error?: unknown; report: OperationReport }> {
  let networkRequests = 0;
  let observer: PerformanceObserver | null = null;
  try {
    observer = new PerformanceObserver((list) => { networkRequests += list.getEntries().length; });
    observer.observe({ type: "resource" });
  } catch {
    observer = null;
  }
  const started = performance.now();
  let value: T | undefined;
  let error: unknown;
  try {
    value = await run();
  } catch (cause) {
    error = cause;
  }
  const ms = performance.now() - started;
  if (observer) {
    networkRequests += observer.takeRecords().length;
    observer.disconnect();
  }
  const code = (error as { code?: string } | undefined)?.code;
  return {
    value,
    error,
    report: { kind, ok: error === undefined, ms, networkRequests, failedStep: error === undefined ? undefined : failedStepFor(kind, error), errorCode: code },
  };
}

function failedStepFor(kind: OperationKind, error: unknown): number {
  if (kind === "encrypt") return 0;
  const { name, code } = error as { name?: string; code?: string };
  if (name === "SignatureError") return 1;
  if (code === "AUTHENTICATION_FAILED") return 4;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Pipeline                                                            */
/* ------------------------------------------------------------------ */

const STEPS: Record<OperationKind, { label: string; detail: string }[]> = {
  encrypt: [
    { label: "Read file in isolated worker", detail: "Web Worker" },
    { label: "Hybrid key agreement", detail: "X25519 + ML-KEM-1024" },
    { label: "Derive file key", detail: "HKDF-SHA-256" },
    { label: "Encrypt & authenticate", detail: "AES-256-GCM" },
    { label: "Sign the package", detail: "ML-DSA-65" },
    { label: "Write .pqs envelope", detail: "PQS1 v1" },
  ],
  decrypt: [
    { label: "Parse .pqs envelope", detail: "PQS1 v1" },
    { label: "Verify sender signature", detail: "ML-DSA-65" },
    { label: "Recover shared secret", detail: "X25519 + ML-KEM-1024" },
    { label: "Derive file key", detail: "HKDF-SHA-256" },
    { label: "Decrypt & authenticate", detail: "AES-256-GCM" },
    { label: "Restore original file", detail: "name · type · size" },
  ],
};

type StepState = "working" | "done" | "failed" | "skipped";

export function OperationPipeline({ kind, working, report }: { kind: OperationKind; working: boolean; report: OperationReport | null }) {
  const steps = STEPS[kind];
  const stateFor = (index: number): StepState => {
    if (working || !report) return "working";
    if (report.ok || report.failedStep === undefined) return "done";
    if (index < report.failedStep) return "done";
    return index === report.failedStep ? "failed" : "skipped";
  };
  return (
    <section className="rounded-2xl border border-border/60 bg-card/40 p-5 sm:p-6" aria-label="What happened">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-display text-xl font-semibold">{kind === "encrypt" ? "What just happened on this device" : "How the package was opened"}</h2>
        {report && !working && <MetricBadges report={report} />}
      </div>
      <ol className="mt-5 grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
        {steps.map((step, index) => <PipelineStep key={step.label} index={index} last={index === steps.length - 1} state={stateFor(index)} {...step} />)}
      </ol>
      {!working && report && !report.ok && report.failedStep !== undefined && report.failedStep < steps.length - 1 && (
        <p className="mt-4 text-sm text-red-200">Stopped at “{steps[report.failedStep]!.label}”. The steps after it were never run, so nothing was decrypted.</p>
      )}
    </section>
  );
}

function PipelineStep({ index, label, detail, state, last }: { index: number; label: string; detail: string; state: StepState; last: boolean }) {
  const styles: Record<StepState, string> = {
    working: "border-teal-300/30 bg-teal-400/5 animate-pulse",
    done: "border-emerald-300/40 bg-emerald-300/10",
    failed: "border-red-400/60 bg-red-400/15",
    skipped: "border-border/40 bg-background/20 opacity-45",
  };
  const icon = { working: <LoaderCircle className="h-4 w-4 animate-spin text-teal-300" />, done: <Check className="h-4 w-4 text-emerald-300" />, failed: <X className="h-4 w-4 text-red-300" />, skipped: <CircleSlash className="h-4 w-4 text-muted-foreground" /> }[state];
  return (
    <li className={`relative rounded-xl border p-3 transition ${styles[state]}`}>
      <div className="flex items-center justify-between text-xs text-muted-foreground"><span>Step {index + 1}</span><span aria-hidden="true">{icon}</span></div>
      <p className="mt-1 text-sm font-semibold leading-snug">{label}</p>
      <p className="mt-1 font-mono text-[11px] text-teal-200/80">{detail}</p>
      {state === "skipped" && <p className="mt-1 text-[11px] text-muted-foreground">not attempted</p>}
      {!last && <ArrowRight className="absolute -right-2.5 top-1/2 hidden h-4 w-4 -translate-y-1/2 text-muted-foreground lg:block" aria-hidden="true" />}
    </li>
  );
}

function MetricBadges({ report }: { report: OperationReport }) {
  return (
    <div className="flex flex-wrap gap-2 text-sm">
      <span className="inline-flex items-center gap-1.5 rounded-full border border-border/60 bg-background/40 px-3 py-1"><Timer className="h-4 w-4 text-teal-300" aria-hidden="true" />{formatMs(report.ms)}</span>
      <span className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 ${report.networkRequests === 0 ? "border-emerald-300/40 bg-emerald-300/10 text-emerald-100" : "border-amber-300/40 bg-amber-300/10 text-amber-100"}`} title="Network requests made by this page while the operation ran">
        <WifiOff className="h-4 w-4" aria-hidden="true" />{report.networkRequests === 0 ? "0 network requests" : `${report.networkRequests} network requests`}
      </span>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Before / after bytes                                                */
/* ------------------------------------------------------------------ */

export function ByteComparison({ fileName, original, encrypted }: { fileName: string; original: Uint8Array; encrypted: Uint8Array }) {
  return (
    <section className="rounded-2xl border border-border/60 bg-card/40 p-5 sm:p-6" aria-label="Before and after">
      <h2 className="font-display text-xl font-semibold">Before and after</h2>
      <p className="mt-1 text-sm text-muted-foreground">The first bytes of your file next to the first bytes of the encrypted content in the <code>.pqs</code> package.</p>
      <div className="mt-5 grid gap-4 md:grid-cols-2">
        <HexPanel tone="plain" icon={<Eye className="h-4 w-4" />} title={`Your file · ${fileName}`} caption="Readable by anyone who intercepts it" bytes={original} />
        <HexPanel tone="cipher" icon={<EyeOff className="h-4 w-4" />} title="Encrypted content in the .pqs" caption="Looks like random noise without the recipient's key" bytes={encrypted} />
      </div>
    </section>
  );
}

function HexPanel({ tone, icon, title, caption, bytes }: { tone: "plain" | "cipher"; icon: ReactNode; title: string; caption: string; bytes: Uint8Array }) {
  const colors = tone === "plain" ? "border-amber-300/40 bg-amber-300/5" : "border-teal-300/40 bg-teal-300/5";
  return (
    <div className={`min-w-0 rounded-xl border p-4 ${colors}`}>
      <p className={`flex items-center gap-2 truncate font-semibold ${tone === "plain" ? "text-amber-200" : "text-teal-200"}`}>{icon}<span className="truncate">{title}</span></p>
      <p className="text-xs text-muted-foreground">{caption}</p>
      <pre className="mt-3 overflow-x-auto font-mono text-xs leading-relaxed sm:text-sm">
        {hexRows(bytes, 8).map((row) => (
          <div key={row.offset}><span className="text-muted-foreground">{row.offset.toString(16).padStart(4, "0")}  </span>{row.hex.join(" ").padEnd(23, " ")}  <span className={tone === "plain" ? "text-amber-100" : "text-teal-100/70"}>{row.ascii}</span></div>
        ))}
      </pre>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* What the server / attacker sees                                     */
/* ------------------------------------------------------------------ */

export function PackageInspector({ info, fileName, contentType, fileSize, nameFound, typeFound }: { info: PackageDescription; fileName: string; contentType: string; fileSize: number; nameFound: boolean; typeFound: boolean }) {
  const visible: [string, string][] = [
    ["Format", `PQS1 envelope · ${formatBytes(info.totalBytes)} total`],
    ["Recipient key ID", info.recipientKeyId],
    ["Sender key ID", info.signerKeyId],
    ["Key agreement", `${info.keyAgreementAlgorithm} · ${info.kemCiphertextBytes.toLocaleString()} B ML-KEM ciphertext + ${info.ephemeralKeyBytes} B X25519 key`],
    ["Key derivation", info.keyDerivationAlgorithm],
    ["Content cipher", `${info.contentAlgorithm} · ${info.nonceBytes} B nonce · ${formatBytes(info.payloadBytes)} ciphertext`],
    ["Signature", `ML-DSA-65 · ${info.signatureBytes.toLocaleString()} B signature + ${info.signerPublicKeyBytes.toLocaleString()} B public key`],
  ];
  const hidden: [string, string, boolean | null][] = [
    ["File name", fileName, nameFound],
    ["File type", contentType, typeFound],
    ["Exact file size", formatBytes(fileSize), null],
    ["File contents", "every byte", null],
  ];
  return (
    <section className="rounded-2xl border border-border/60 bg-card/40 p-5 sm:p-6" aria-label="What the server sees">
      <h2 className="font-display text-xl font-semibold">What the server, or an attacker, can see</h2>
      <p className="mt-1 text-sm text-muted-foreground">Everything below was read from the <code>.pqs</code> bytes alone, without any key.</p>
      <div className="mt-5 grid gap-4 md:grid-cols-[3fr_2fr]">
        <div className="rounded-xl border border-border/60 bg-background/30 p-4">
          <p className="flex items-center gap-2 font-semibold"><Eye className="h-4 w-4 text-teal-300" aria-hidden="true" />Readable routing data</p>
          <dl className="mt-3 space-y-2 text-sm">
            {visible.map(([label, value]) => <div key={label} className="grid gap-0.5 sm:grid-cols-[9rem_1fr]"><dt className="text-muted-foreground">{label}</dt><dd className="break-all font-mono text-xs sm:text-[13px]">{value}</dd></div>)}
          </dl>
        </div>
        <div className="rounded-xl border border-emerald-300/30 bg-emerald-300/5 p-4">
          <p className="flex items-center gap-2 font-semibold text-emerald-200"><Lock className="h-4 w-4" aria-hidden="true" />Locked inside the encryption</p>
          <ul className="mt-3 space-y-3 text-sm">
            {hidden.map(([label, value, found]) => (
              <li key={label}>
                <p className="font-medium">{label}</p>
                <p className="break-all font-mono text-xs text-muted-foreground">{value}</p>
                {found !== null && <p className={`mt-0.5 text-xs ${found ? "text-red-300" : "text-emerald-300"}`}>{found ? "⚠ found in package bytes" : "✓ searched the package: not found"}</p>}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* Tamper lab                                                          */
/* ------------------------------------------------------------------ */

type Attempt = { id: number; action: "deliver" | TamperKind; tamper?: TamperResult; report: OperationReport; restored?: BinaryDecryptedFile; errorMessage?: string };

export function TamperLab({ packageBytes, fileName, openPackage, onDownload }: {
  packageBytes: ArrayBuffer;
  fileName: string;
  openPackage: (bytes: ArrayBuffer, name: string) => Promise<BinaryDecryptedFile>;
  onDownload: (bytes: ArrayBuffer, name: string, type: string) => void;
}) {
  const [busy, setBusy] = useState<Attempt["action"] | null>(null);
  const [attempt, setAttempt] = useState<Attempt | null>(null);

  const run = async (action: Attempt["action"]) => {
    if (busy) return;
    setBusy(action);
    setAttempt(null);
    const tamper = action === "deliver" ? undefined : tamperPackage(packageBytes, action);
    const bytes = tamper ? tamper.bytes : packageBytes;
    const { value, error, report } = await measureOperation("decrypt", () => openPackage(bytes, `${fileName}.pqs`));
    setAttempt({ id: Date.now(), action, tamper, report, restored: value, errorMessage: error instanceof Error ? error.message : error ? String(error) : undefined });
    setBusy(null);
  };

  const buttons: { action: Attempt["action"]; label: string; text: string; icon: ReactNode; className: string }[] = [
    { action: "deliver", label: "Deliver it untouched", text: "The recipient opens the original package.", icon: <Send className="h-5 w-5" />, className: "border-emerald-300/40 hover:border-emerald-300 hover:bg-emerald-300/10" },
    { action: "content", label: "Change 1 byte of the content", text: "An attacker edits the encrypted file in transit.", icon: <PenLine className="h-5 w-5" />, className: "border-red-400/40 hover:border-red-400 hover:bg-red-400/10" },
    { action: "signature", label: "Forge the signature", text: "An attacker alters the sender's signature.", icon: <ShieldAlert className="h-5 w-5" />, className: "border-red-400/40 hover:border-red-400 hover:bg-red-400/10" },
  ];

  return (
    <section className="rounded-2xl border border-red-400/30 bg-red-400/5 p-5 sm:p-7" aria-label="Tamper lab">
      <div className="flex items-center gap-3 text-red-200"><ShieldAlert className="h-6 w-6" aria-hidden="true" /><span className="text-sm font-semibold uppercase tracking-[0.18em]">Try to attack it</span></div>
      <h2 className="mt-2 font-display text-2xl font-semibold">Intercept the package on its way to the recipient</h2>
      <p className="mt-1 text-sm text-muted-foreground">Pick what happens to <code>{fileName}.pqs</code> in transit. The recipient side then tries to open it with its own key.</p>
      <div className="mt-5 grid gap-3 sm:grid-cols-3">
        {buttons.map((button) => (
          <button key={button.action} type="button" disabled={busy !== null} onClick={() => void run(button.action)} className={`rounded-xl border bg-background/30 p-4 text-left transition disabled:cursor-wait disabled:opacity-50 ${button.className}`}>
            <span className="flex items-center gap-2 font-semibold">{busy === button.action ? <LoaderCircle className="h-5 w-5 animate-spin" /> : button.icon}{button.label}</span>
            <span className="mt-1 block text-sm text-muted-foreground">{button.text}</span>
          </button>
        ))}
      </div>

      {attempt && <AttemptResult attempt={attempt} onDownload={onDownload} />}
    </section>
  );
}

function AttemptResult({ attempt, onDownload }: { attempt: Attempt; onDownload: (bytes: ArrayBuffer, name: string, type: string) => void }) {
  const { tamper, report, restored } = attempt;
  return (
    <div className="mt-6 space-y-4">
      {tamper && (
        <p className="rounded-lg border border-border/60 bg-background/40 p-3 font-mono text-xs sm:text-sm">
          {tamper.description} Byte at offset 0x{tamper.offset.toString(16).padStart(6, "0")}: <span className="text-amber-200">{hex(tamper.before)}</span> → <span className="text-red-300">{hex(tamper.after)}</span>
        </p>
      )}
      {report.ok && restored ? (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-emerald-300/50 bg-emerald-300/10 p-5">
          <div className="flex items-start gap-3">
            <ShieldCheck className="h-8 w-8 shrink-0 text-emerald-300" aria-hidden="true" />
            <div><p className="text-lg font-semibold text-emerald-100">Signature verified. Original file restored.</p><p className="text-sm text-emerald-100/80">{restored.fileName} · {formatBytes(restored.fileSize)} · {restored.contentType}</p></div>
          </div>
          <button type="button" onClick={() => onDownload(restored.fileBytes, restored.fileName, restored.contentType)} className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-400"><Download className="h-4 w-4" aria-hidden="true" />Download restored file</button>
        </div>
      ) : (
        <div className="flex items-start gap-3 rounded-xl border border-red-400/60 bg-red-500/15 p-5" role="alert">
          <ShieldAlert className="h-8 w-8 shrink-0 text-red-300" aria-hidden="true" />
          <div>
            <p className="text-lg font-semibold text-red-100">{report.failedStep === 1 ? "Blocked. The signature does not match." : "Blocked. The package was rejected."}</p>
            <p className="text-sm text-red-100/80">{report.failedStep === 1 ? "The recipient detected the change before decrypting anything. No tampered file is ever shown." : attempt.errorMessage}</p>
            {report.errorCode && <p className="mt-1 font-mono text-xs text-red-200/70">{report.errorCode}</p>}
          </div>
        </div>
      )}
      <OperationPipeline kind="decrypt" working={false} report={report} />
    </div>
  );
}

/* ------------------------------------------------------------------ */

function hex(byte: number) {
  return byte.toString(16).padStart(2, "0");
}

export function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatMs(ms: number) {
  return ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(2)} s`;
}

/* ------------------------------------------------------------------ */
/* Algorand anchor                                                     */
/* ------------------------------------------------------------------ */

type AnchorResult = { txId: string; round: number; explorerUrl: string; note: string };

export function AlgorandAnchor({ packageBytes }: { packageBytes: ArrayBuffer }) {
  const [hash, setHash] = useState<string | null>(null);
  const [configured, setConfigured] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AnchorResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setResult(null);
    setError(null);
    void crypto.subtle.digest("SHA-256", packageBytes).then((digest) => {
      if (active) setHash(Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join(""));
    });
    void fetch("/v1/anchor/status").then((r) => r.json()).then((s: { configured: boolean }) => { if (active) setConfigured(s.configured); }).catch(() => { if (active) setConfigured(false); });
    return () => { active = false; };
  }, [packageBytes]);

  const anchor = async () => {
    if (!hash || busy) return;
    setBusy(true);
    setError(null);
    try {
      const response = await fetch("/v1/anchor", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ sha256: hash }) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error ?? `Server answered ${response.status}`);
      setResult(body as AnchorResult);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Anchoring failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="rounded-2xl border border-sky-300/30 bg-sky-400/5 p-5 sm:p-7" aria-label="Timestamp on Algorand">
      <div className="flex items-center gap-3 text-sky-200"><Link2 className="h-6 w-6" aria-hidden="true" /><span className="text-sm font-semibold uppercase tracking-[0.18em]">Optional · Algorand TestNet</span></div>
      <h2 className="mt-2 font-display text-2xl font-semibold">Prove when this package existed</h2>
      <p className="mt-1 text-sm text-muted-foreground">Only the SHA-256 fingerprint of the encrypted package is written to the blockchain. It reveals nothing about the file, but anyone can later check that this exact package existed at this time and was not changed.</p>
      <p className="mt-4 rounded-lg border border-border/60 bg-background/40 p-3 font-mono text-xs break-all sm:text-sm"><span className="text-muted-foreground">sha256 </span>{hash ?? "computing…"}</p>
      {configured === false ? (
        <p className="mt-4 text-sm text-amber-200">Anchoring is not configured on this server (set ALGORAND_MNEMONIC and fund the account).</p>
      ) : (
        <button type="button" onClick={() => void anchor()} disabled={!hash || busy || configured === null || result !== null} className="mt-4 inline-flex min-h-11 items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-white hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50">
          {busy ? <LoaderCircle className="h-4 w-4 animate-spin" /> : <Link2 className="h-4 w-4" />}{busy ? "Waiting for Algorand to confirm…" : result ? "Anchored" : "Timestamp fingerprint on Algorand"}
        </button>
      )}
      {error && <p className="mt-3 rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200" role="alert">{error}</p>}
      {result && (
        <div className="mt-4 rounded-xl border border-emerald-300/40 bg-emerald-300/10 p-4 text-sm">
          <p className="font-semibold text-emerald-100">Recorded in Algorand round {result.round.toLocaleString()}</p>
          <p className="mt-1 break-all font-mono text-xs text-muted-foreground">tx {result.txId}</p>
          <a href={result.explorerUrl} target="_blank" rel="noreferrer" className="mt-3 inline-flex items-center gap-2 font-semibold text-sky-200 underline-offset-4 hover:underline"><ExternalLink className="h-4 w-4" aria-hidden="true" />View on the public explorer</a>
        </div>
      )}
    </section>
  );
}
