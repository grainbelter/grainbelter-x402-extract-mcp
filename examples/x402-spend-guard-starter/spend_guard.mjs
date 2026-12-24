#!/usr/bin/env node
// MIT Starter Wrapper (Node 22+, zero dependencies): KYA Card + Tool #29 Spend Policy Co-Signer.
const BASE_URL = (process.env.MCPMULTITOOL_BASE_URL || "https://mcpmultitool.com").replace(/\/+$/, "");

export async function checkKyaStatus(cardId) {
  const res = await fetch(`${BASE_URL}/api/v1/kya/${encodeURIComponent(cardId)}`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) throw new Error(`KYA lookup failed (${res.status})`);
  return res.json();
}

export async function authorizeSpend({ apiKey, policy, proposedSpend, recentSpendHistory = [], counterpartyKyaCardId }) {
  if (counterpartyKyaCardId) {
    const kya = await checkKyaStatus(counterpartyKyaCardId);
    if (kya.status !== "active") {
      return { allowed: false, reason: "COUNTERPARTY_KYA_INACTIVE", kya };
    }
  }
  const res = await fetch(`${BASE_URL}/api/v1/agent_spend_policy_cosigner`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({
      policy,
      proposed_spend: proposedSpend,
      recent_spend_history: recentSpendHistory,
    }),
  });
  const body = await res.json();
  const data = body.data || {};
  return {
    allowed: data.verdict === "APPROVE_COSIGN",
    verdict: data.verdict,
    rule_codes: data.rule_codes || [],
    nonce: data.nonce,
    expires_at_utc: data.expires_at_utc,
    receipt: data.receipt,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const showcase = await checkKyaStatus("official-mcpmultitool");
  console.log(`Live Showcase KYA: ${showcase.card_id} (${showcase.status}) org=${showcase.org_domain}`);
  const apiKey = (process.env.MCPMULTITOOL_API_KEY || "").trim();
  if (!apiKey) {
    console.log("Set MCPMULTITOOL_API_KEY=agz_live_... to run a live Tool #29 spend policy co-sign.");
  } else {
    const out = await authorizeSpend({
      apiKey,
      policy: { max_single_tx: "100.00", max_window_spend: "500.00", window_seconds: 86400 },
      proposedSpend: { merchant_domain: "mcpmultitool.com", amount: "25.00", memo: "Monthly agent compliance bundle" },
      counterpartyKyaCardId: "official-mcpmultitool",
    });
    console.log("Co-Signer Verdict:", JSON.stringify({ ...out, receipt: "[signed ES256+Ed25519]" }, null, 2));
  }
}
