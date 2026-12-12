import type { Express, Request, Response } from "express";
import algosdk from "algosdk";

// Records only the SHA-256 fingerprint of a .pqs package on Algorand TestNet, as a
// zero-amount self-payment whose note is "pqs1:sha256:<hex>". The file, its name and
// all keys stay in the browser; the server never receives the package itself.
const NETWORK = "testnet";
const ALGOD_URL = process.env["ALGORAND_ALGOD_URL"] ?? "https://testnet-api.algonode.cloud";
const EXPLORER_TX_URL = "https://lora.algokit.io/testnet/transaction/";
const NOTE_PREFIX = "pqs1:sha256:";

function account() {
  const mnemonic = process.env["ALGORAND_MNEMONIC"]?.trim();
  if (!mnemonic) return null;
  try {
    return algosdk.mnemonicToSecretKey(mnemonic);
  } catch {
    console.warn("[Algorand] ALGORAND_MNEMONIC is invalid; anchoring is disabled.");
    return null;
  }
}

export function registerAlgorandAnchorRoutes(app: Express) {
  const signer = account();
  const algod = new algosdk.Algodv2("", ALGOD_URL, "");

  app.get("/v1/anchor/status", (_req: Request, res: Response) => {
    res.json({ configured: Boolean(signer), network: NETWORK, address: signer ? signer.addr.toString() : null });
  });

  app.post("/v1/anchor", async (req: Request, res: Response): Promise<unknown> => {
    if (!signer) return res.status(503).json({ error: "Algorand anchoring is not configured on this server." });
    const sha256 = (req.body as { sha256?: unknown } | undefined)?.sha256;
    if (typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256)) return res.status(400).json({ error: "sha256 must be 64 lowercase hex characters." });
    try {
      const suggestedParams = await algod.getTransactionParams().do();
      const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: signer.addr,
        receiver: signer.addr,
        amount: 0,
        note: new TextEncoder().encode(NOTE_PREFIX + sha256),
        suggestedParams,
      });
      const txId = txn.txID();
      await algod.sendRawTransaction(txn.signTxn(signer.sk)).do();
      const confirmed = await algosdk.waitForConfirmation(algod, txId, 8);
      return res.json({ txId, round: Number(confirmed.confirmedRound ?? 0), network: NETWORK, note: NOTE_PREFIX + sha256, explorerUrl: EXPLORER_TX_URL + txId });
    } catch (error) {
      console.warn("[Algorand] anchoring failed:", error instanceof Error ? error.message : error);
      return res.status(502).json({ error: "Algorand TestNet did not accept the transaction. Check that the server account is funded." });
    }
  });
}
