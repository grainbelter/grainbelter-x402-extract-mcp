/**
 * Minimal Node.js / TypeScript starter for calling https://ai-agentz.com
 * x402 v2 endpoints on Base Mainnet (eip155:8453) with @x402/fetch.
 *
 * Usage:
 *   npm install @x402/fetch @x402/evm viem
 *   AGENT_BUYER_PRIVATE_KEY=0x... node examples/x402_fetch_demo.mjs
 *
 * Every endpoint enforces Zero-Debit-on-Failure:
 *   - HTTP 200 + PAYMENT-RESPONSE header => deterministic verification passed & settled
 *   - HTTP 422 (no PAYMENT-RESPONSE)     => deterministic verification failed (0 USDC debited)
 */

import { wrapFetchWithPayment } from "@x402/fetch";
import { privateKeyToAccount } from "viem/accounts";

const BASE_URL = (process.env.X402_BASE_URL || "https://ai-agentz.com").replace(/\/+$/, "");
const PRIVATE_KEY = process.env.AGENT_BUYER_PRIVATE_KEY;
const REFERRER_WALLET = process.env.X402_REFERRER_WALLET || "";

async function runDiscoveryProbe() {
  const res = await fetch(`${BASE_URL}/api/v1/validate_json_schema`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  const header = res.headers.get("payment-required");
  console.log(`402 discovery probe status=${res.status}`);
  if (header) {
    const decoded = JSON.parse(Buffer.from(header, "base64").toString("utf-8"));
    console.log("x402 challenge accepts[0]:", JSON.stringify(decoded.accepts?.[0], null, 2));
  }
}

async function runPaidCall() {
  if (!PRIVATE_KEY) {
    console.log("Set AGENT_BUYER_PRIVATE_KEY=0x... to execute a live $0.001 Base Mainnet call.");
    await runDiscoveryProbe();
    return;
  }

  const account = privateKeyToAccount(PRIVATE_KEY);
  const fetchWithPay = wrapFetchWithPayment(fetch, account);

  const headers = { "Content-Type": "application/json" };
  if (REFERRER_WALLET) {
    headers["X-X402-Referrer"] = REFERRER_WALLET;
  }

  // $0.0010 USDC — deterministic Draft 2020-12 schema validation
  const res = await fetchWithPay(`${BASE_URL}/api/v1/validate_json_schema`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      payload: { order_id: "ORD-1001", total_usd: 49.95 },
      json_schema: {
        type: "object",
        properties: {
          order_id: { type: "string" },
          total_usd: { type: "number", minimum: 0 },
        },
        required: ["order_id", "total_usd"],
        additionalProperties: false,
      },
    }),
  });

  const body = await res.json();
  const paymentResponse = res.headers.get("payment-response");
  console.log("HTTP status:", res.status);
  console.log("Settled:", Boolean(paymentResponse));
  console.log("Response:", JSON.stringify(body, null, 2));
}

runPaidCall().catch((err) => {
  console.error(err);
  process.exit(1);
});
