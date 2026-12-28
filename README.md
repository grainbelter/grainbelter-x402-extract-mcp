# x402-extract-mcp (`https://mcpmultitool.com` · `https://ai-agentz.com`)

[![mcpmultitool.com MCP connector](https://glama.ai/mcp/connectors/com.mcpmultitool/mcp/badges/score.svg)](https://glama.ai/mcp/connectors/com.mcpmultitool/mcp)
[![x402-extract-mcp MCP connector](https://glama.ai/mcp/connectors/com.ai-agentz/x402-extract-mcp/badges/score.svg)](https://glama.ai/mcp/connectors/com.ai-agentz/x402-extract-mcp)
[![grainbelter/grainbelter-x402-extract-mcp MCP server](https://glama.ai/mcp/servers/grainbelter/grainbelter-x402-extract-mcp/badges/score.svg)](https://glama.ai/mcp/servers/grainbelter/grainbelter-x402-extract-mcp)
[![Settled Verified Seller](https://settled.tools/badge/seller/0xf3e5e55b49f7b00c7c40147208ceb49b8333fa6e.svg)](https://settled.tools/claim?wallet=0xf3e5e55b49f7b00c7c40147208ceb49b8333fa6e)
[![Lumière PayCheck](https://lumierepaycheck.org/badge?url=https%3A%2F%2Fai-agentz.com%2Fapi%2Fv1%2Fvalidate_json_schema)](https://lumierepaycheck.org/e?url=https%3A%2F%2Fai-agentz.com%2Fapi%2Fv1%2Fvalidate_json_schema)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Network: Base + Solana Mainnet](https://img.shields.io/badge/x402_v2-Base_%2B_Solana_USDC-0052FF.svg)](https://ai-agentz.com/.well-known/x402)
[![Blind-x402: RFC 9578 + XChaCha20](https://img.shields.io/badge/Privacy_Cleanroom-Blind--x402_%2B_XChaCha20-7c3aed.svg)](https://ai-agentz.com/.well-known/blind-x402.json)
[![Audit Receipts: ES256 + RFC 8785](https://img.shields.io/badge/Audit_Receipt-ES256_%2B_RFC_8785-16a34a.svg)](https://mcpmultitool.com/verify)

Production **A2A Trust Layer, Confidential A2A Commerce Loop (Policy-Gated Spend Co-Signer, Zero-PII KYA Cards, Selective-Disclosure Audit Packs, Static Tari Ootle Privacy Auditor), ERC-8183 Escrow Evaluator, AP2 Intent Mandate Oracle, Zero-Retention Privacy Cleanroom, Anti-RE Shield & x402 v2 Clearinghouse** served dual-host at **[https://mcpmultitool.com](https://mcpmultitool.com)** (Flagship B2B & A2A Trust Layer + static client-side `/verify` receipt portal) and **[https://ai-agentz.com](https://ai-agentz.com)** (x402 Bazaar Clearinghouse) on **Base Mainnet (`eip155:8453`)**, **Solana Mainnet (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`)**, and **Stripe B2B API Keys / Blind-x402** exposing **32 verified stateless micro-services** across **Direct HTTP REST** (`POST /api/v1/<tool>`), **Stateless Streamable HTTP MCP** (`POST /mcp`), **UCP** (`/.well-known/ucp`), **ERC-8004** (`/.well-known/erc-8004.json`), and an **ES256-signed A2A v1.0 Task Broker** (`/a2a`).

Every paid request enforces **Zero-Debit-on-Failure**, **Privacy-Preserving Execution**, and **Cryptographic Auditability**:
1. x402 v2 `/verify` (or `<2ms` local **Blind-x402 `RFC 9578`** RSA blind-token verification, or **B2B Monthly API Key** `Authorization: Bearer agz_live_...`, or keyless **Free Sandbox Preview** via `X-Cleanroom-Sandbox: true`) runs **before** compute.
2. Output is validated against strict **Draft 2020-12 JSON Schema** and deterministic financial/compliance invariants, with **`Cache-Control: no-store, private`** on all 402 and paid responses.
3. On-chain `/settle` (or atomic SQLite WAL blind nullifier burn / API key credit decrement) executes **strictly AFTER deterministic PASS** (and on deterministic evaluation verdicts for Tools #27–#32; pre-eval 400/413/422 errors never debit credits).
4. Every PASS/verdict response attaches an offline-verifiable, **hash-chainable** (`X-Swarm-Prev-Receipt` → `prev_receipt_sha256`) **`X-Swarm-Audit-Receipt`** compact **ES256 JWS** (and Ed25519 receipt for Anti-RE Shield, Trust Oracles & Confidential A2A tools) over **RFC 8785 canonical JSON**, verifiable offline in the browser at [`https://mcpmultitool.com/verify`](https://mcpmultitool.com/verify) against `/.well-known/receipt-jwks.json` or compiled into an auditor-ready **EU AI Act Art. 12 / HIPAA / CFO Selective-Disclosure Audit Pack** via Tools #23 & #30.
5. Monthly B2B Stripe API keys (**`$19/mo` Starter = 5,000 credits · `$79/mo` Team = 25,000 credits · `$349/mo` Agency & Compliance = 125,000 credits** — **10 Audit Packs/mo on x402 = `$20.00`; Starter = `$19/mo` for 25 Audit Packs, save 62%**), **Blind-x402 (`RFC 9578`)** anonymous tokens (`$1=100`, `$5=500`, `$25=2,500`), **`X25519 + XChaCha20-Poly1305`** end-to-end encrypted envelopes (`$0.010` floor), and **Tari Ootle Stealth & View-Key Selective Disclosure** (`X-X402-Referrer-Stealth`) are all live out of the box.

---

## 3-Line Quickstart SDKs, Starter Kit & Offline Verifier

Try the Privacy Cleanroom **free right now** (no wallet or API key required — up to 10 keyless sandbox calls/day/IP with real ES256 `X-Swarm-Audit-Receipt` chaining):

```bash
pip install ai-agentz-cleanroom    # Python SDK v0.2.0 (PyPI)
npm install ai-agentz-cleanroom    # TypeScript / Node 20+ SDK v0.2.0 (npm)
```

```python
from ai_agentz_cleanroom import CleanroomGuard

guard = CleanroomGuard(mode="sandbox")  # or api_key="agz_live_..." or CleanroomGuard.from_token_file("ai-agentz-blind-tokens-bucket_1.json")
res = guard.scrub_pii("Email alice@acme.com, SSN 123-45-6789")
assert res.receipt_verified and "[REDACTED:SSN]" in res.data["redacted_text"]
```

- **MIT Spend-Guard Starter Kit (Tool #32 KYA + Tool #29 Co-Signer):** [`examples/x402-spend-guard-starter/`](examples/x402-spend-guard-starter/README.md) (`spend_guard.py` + zero-dep `spend_guard.mjs`)
- **Offline Audit Pack Verifier (Merkle Root + ES256 JWS):** [`examples/verify_audit_pack_offline.py`](examples/verify_audit_pack_offline.py)
- **Tari Ootle Sample Templates (Good + Bad Fixtures for Tool #31):** [`examples/ootle_templates/`](examples/ootle_templates/)
- **Python SDK (PyPI):** [`sdk/python/README.md`](sdk/python/README.md) (`pip install ai-agentz-cleanroom`)
- **TypeScript / Node 20+ SDK (npm):** [`sdk/ts/README.md`](sdk/ts/README.md) (`npm install ai-agentz-cleanroom`, zero runtime dependencies)

---

## Try Online on Glama & Verify Receipts Offline

Browse our live listings and verification tools:
- **Canonical Flagship A2A Trust Layer Storefront:** [https://mcpmultitool.com](https://mcpmultitool.com) (`com.mcpmultitool/mcp`)
- **Live Zero-PII KYA Showcase Card:** [https://mcpmultitool.com/api/v1/kya/official-mcpmultitool](https://mcpmultitool.com/api/v1/kya/official-mcpmultitool)
- **Offline Browser Receipt Verifier (Zero-CDN ES256 + Ed25519):** [https://mcpmultitool.com/verify](https://mcpmultitool.com/verify)
- **Open-Source MCP Server Listing:** [grainbelter/grainbelter-x402-extract-mcp on Glama](https://glama.ai/mcp/servers/grainbelter/grainbelter-x402-extract-mcp)
- **Hosted MCP Connector (`https://mcpmultitool.com/mcp`):** [com.mcpmultitool/mcp on Glama](https://glama.ai/mcp/connectors/com.mcpmultitool/mcp)

You can browse all 32 tool definitions, inspect their quality score, and test the server online using [Glama MCP Inspector](https://glama.ai/mcp/inspector).

---

## Live Public Endpoints (`https://mcpmultitool.com` · `https://ai-agentz.com`)

| Surface | URL | Auth / Payment |
|---|---|---|
| Flagship Trust Layer Storefront | `GET https://mcpmultitool.com/` | Free |
| Live Zero-PII KYA Showcase Card | `GET https://mcpmultitool.com/api/v1/kya/official-mcpmultitool` | Free (`Cache-Control: no-store`) |
| Static Browser Receipt Verifier | `GET https://mcpmultitool.com/verify` | Free |
| Public Zero-PII KYA Card Status | `GET https://mcpmultitool.com/api/v1/kya/{card_id}` | Free (`Cache-Control: no-store`) |
| Unified Receipt JWKS (ES256 + Ed25519) | `GET https://mcpmultitool.com/.well-known/receipt-jwks.json` | Free |
| x402 Bazaar Landing & Quickstart | `GET https://ai-agentz.com/` | Free |
| Anti-RE Shield Portal | `GET https://mcpmultitool.com/shield` · `https://ai-agentz.com/shield` | Free |
| Universal Commerce Protocol (UCP + AP2) | `GET https://ai-agentz.com/.well-known/ucp` | Free |
| ERC-8004 Trustless Agent Manifest | `GET https://ai-agentz.com/.well-known/erc-8004.json` | Free |
| x402 Domain Discovery (`x402scan`) | `GET https://ai-agentz.com/.well-known/x402` | Free |
| x402 Full Manifest (32 MCP + 32 REST) | `GET https://ai-agentz.com/.well-known/x402.json` | Free |
| Blind-x402 Privacy Tokens & X25519 Cleanroom Key | `GET https://ai-agentz.com/.well-known/blind-x402.json` | Free |
| Blind-x402 Crypto Mint (`$1`/`$5`/`$25` buckets) | `POST https://ai-agentz.com/api/v1/blind/mint` | x402 v2 USDC (Base + Solana) |
| Blind-x402 Fiat Mint (Stripe / AP2 Bridge) | `POST https://ai-agentz.com/api/v1/blind/mint/fiat-checkout` & `/fiat-redeem` | Corporate Card / Stripe |
| Monthly B2B Subscriptions (`$19`/`$79`/`$349`) | `GET /api/v1/billing/plans` · `POST /api/v1/billing/subscribe` | Stripe Checkout |
| Lumière PayCheck Wallet & Known-Answer Tests | `GET https://ai-agentz.com/.well-known/paycheck.json` | Free |
| MCP Server Card | `GET https://mcpmultitool.com/.well-known/mcp.json` | Free |
| OpenAPI 3.1.0 Spec | `GET https://mcpmultitool.com/openapi.json` | Free |
| Direct HTTP REST Index | `GET https://mcpmultitool.com/api/v1` | Free |
| Direct HTTP REST Tool Execution | `POST https://mcpmultitool.com/api/v1/<tool_name>` | x402 v2, Blind-x402, B2B API Key, or `X-Cleanroom-Sandbox: true` |
| Stateless MCP Streamable HTTP | `POST https://mcpmultitool.com/mcp` · `https://ai-agentz.com/mcp` | Free discovery; x402 v2 / API Key on `tools/call` |
| ES256-Signed A2A Agent Card & JWKS (+ Ed25519 Shield Key) | `GET https://mcpmultitool.com/.well-known/agent-card.json` | Free |
| AI Crawlers & Directories | `/llms.txt`, `/agents.json`, `/.well-known/glama.json`, `/sitemap.xml`, `/robots.txt` | Free |

---

## 32 Active Micro-Services (Direct REST & MCP)

| # | Tool Name | REST Endpoint | Price (USDC) | Execution & Hard Gate |
|---:|---|---|---:|---|
| 1 | `extract_structured_json` | `POST /api/v1/extract_structured_json` | `$0.0050` | SSRF/IP-pinned fetch + Ollama Tier 1 + P1-2 TTL cache + Draft 2020-12 gate |
| 2 | `extract_table_json` | `POST /api/v1/extract_table_json` | `$0.0040` | Deterministic HTML table parser + type coercion + row schema gate |
| 3 | `validate_json_schema` | `POST /api/v1/validate_json_schema` | `$0.0010` | Deterministic Draft 2020-12 validator & canonical SHA-256 `error_hash` oracle |
| 4 | `clean_html_markdown` | `POST /api/v1/clean_html_markdown` | `$0.0020` | Deterministic DOM noise stripper & Markdown normalizer |
| 5 | `diff_structured_json` | `POST /api/v1/diff_structured_json` | `$0.0025` | Deterministic JSON Pointer diff & canonical SHA-256 `diff_hash` |
| 6 | `classify_content_json` | `POST /api/v1/classify_content_json` | `$0.0050` | Ollama Tier 1 closed-set enum classifier + Draft 2020-12 enum hard gate |
| 7 | `summarize_structured_json` | `POST /api/v1/summarize_structured_json` | `$0.0060` | Ollama Tier 1 bounded structured summarizer + Draft 2020-12 hard gate |
| 8 | `verify_x402_receipt` | `POST /api/v1/verify_x402_receipt` | `$0.0015` | EIP-712 / EIP-3009 `PAYMENT-SIGNATURE` & `PAYMENT-RESPONSE` verifier |
| 9 | `verify_checkout_guardrail` | `POST /api/v1/verify_checkout_guardrail` | `$0.0035` | Exact `Decimal` line-item sum, currency, stock & max-spend guardrail |
| 10 | `firewall_payload` | `POST /api/v1/firewall_payload` | `$0.0030` | Prompt-injection & control-char cleanroom firewall + Draft 2020-12 gate |
| 11 | `reconcile_consensus_records` | `POST /api/v1/reconcile_consensus_records` | `$0.0045` | Multi-source exact/numeric/enum/timestamp consensus & conflict detector |
| 12 | `compress_fact_preserving` | `POST /api/v1/compress_fact_preserving` | `$0.0040` | Budgeted context compression with deterministic verbatim `required_facts` gate |
| 13 | `base_onchain_intel` | `POST /api/v1/base_onchain_intel` | `$0.0080` | Live Base Mainnet wallet, USDC/ERC-20 balance, bytecode, tx count & gas intel |
| 14 | `crypto_market_brief` | `POST /api/v1/crypto_market_brief` | `$0.0080` | Cross-source reconciled USD spot crypto quotes (DefiLlama + Coinbase) & DeFi chain TVL |
| 15 | `audit_x402_endpoint` | `POST /api/v1/audit_x402_endpoint` | `$0.0050` | SSRF-safe live x402 v1/v2/MCP **2026 Five-Attack Security Suite** (`A+`–`F` grade, cache-leakage, timeout, spoofing & canonical asset checks) |
| 16 | `web_research_search` | `POST /api/v1/web_research_search` | `$0.0060` | Concurrent multi-source research search across Wikipedia, GitHub, Hacker News & arXiv |
| 17 | `solana_onchain_intel` | `POST /api/v1/solana_onchain_intel` | `$0.0080` | Live Solana Mainnet wallet, SOL balance, SPL USDC ATA & custom mint balance, recent tx & x402 readiness intel |
| 18 | `x402_cleanroom_pii_firewall` | `POST /api/v1/x402_cleanroom_pii_firewall` | `$0.0100` | **Zero-Retention Cleanroom** PII, Luhn CC, SSN, IBAN, API secret & prompt-injection firewall |
| 19 | `x402_private_financial_guardrail` | `POST /api/v1/x402_private_financial_guardrail` | `$0.0100` | **Zero-Retention Cleanroom** exact-`Decimal` treasury spend-cap, replay, sanction & concentration guardrail |
| 20 | `x402_cleanroom_hipaa_phi_scrubber` | `POST /api/v1/x402_cleanroom_hipaa_phi_scrubber` | `$0.0100` | **Zero-Retention Cleanroom** HIPAA Safe Harbor (12 deterministic text PHI classes + ages >89) clinical de-identifier |
| 21 | `x402_cleanroom_secret_scanner` | `POST /api/v1/x402_cleanroom_secret_scanner` | `$0.0100` | **Zero-Retention Cleanroom** DevSecOps & AI agent code/config/prompt secret leak scanner |
| 22 | `x402_cleanroom_contract_risk_audit` | `POST /api/v1/x402_cleanroom_contract_risk_audit` | `$0.0100` | **Zero-Retention Cleanroom** confidential legal/NDA/SaaS contract risk clause auditor |
| 23 | `x402_compliance_evidence_pack` | `POST /api/v1/x402_compliance_evidence_pack` | `$0.0100` | **Zero-Retention Compliance** verifies hash-chained ES256 `X-Swarm-Audit-Receipt` tokens into a technical recordkeeping evidence pack |
| 24 | `audit_re_exposure` | `POST /api/v1/audit_re_exposure` | `$0.0150` | **Anti-RE Shield (Phase 1)** scans JS/TS bundles, `package.json`, and manifests (<=1.5 MB) for source-map leaks, secrets, Electron/Tauri IPC risks & `cloneability_score` |
| 25 | `har_clone_surface_audit` | `POST /api/v1/har_clone_surface_audit` | `$0.0250` | **Anti-RE Shield (Phase 1)** audits HAR captures against REA network-capture API reconstruction, banner/traceback/timing oracles & emits Caddy hardening fixes |
| 26 | `inject_clone_canaries` | `POST /api/v1/inject_clone_canaries` | `$0.0500` | **Anti-RE Shield (Phase 1)** injects syntax-preserving, runtime-inert JS/TS/JSON clone canaries & signs an offline-verifiable **Ed25519 ownership receipt** |
| 27 | `evaluate_agent_deliverable` | `POST /api/v1/evaluate_agent_deliverable` | `$0.0500` | **A2A Trust Oracle (ERC-8183 / ERC-8004)** deterministic escrow deliverable evaluator (`COMPLETE` \| `REJECT`) with exact-`Decimal` invariants, locked JSON Schema, SHA-256 + Keccak-256 digests & dual ES256 + Ed25519 receipts |
| 28 | `verify_intent_mandate` | `POST /api/v1/verify_intent_mandate` | `$0.0250` | **A2A Trust Oracle (Google AP2)** deterministic `IntentMandate` vs. `CartMandate` verifier (`ALLOW` \| `BLOCK`) with Ed25519 signature check, bidi/zero-width spoofing defense & dual ES256 + Ed25519 receipts |
| 29 | `agent_spend_policy_cosigner` | `POST /api/v1/agent_spend_policy_cosigner` | `$0.0500` | **Confidential A2A Loop (SPEND)** non-custodial (`custody: "none"`) spend firewall & co-signer oracle for `$1–$500+` agent payouts & procurement (`APPROVE_COSIGN` \| `DENY`) with `window_enforcement_mode: "caller_attested"`, replay `nonce` + `120s` `exp`, structured `rule_codes` & optional Ootle budget proof (`5 cr` = `$0.019` on Starter) |
| 30 | `selective_disclosure_audit_pack` | `POST /api/v1/selective_disclosure_audit_pack` | `$2.0000` | **Confidential A2A Loop (AUDIT)** RAM-only technical recordkeeping aid (not legal advice) verifying ES256 receipts, Base/Solana/x402 events & optional read-only Tari Ootle View Keys (best-effort in-process bytearray zeroization, non-TEE) with redaction filters, Merkle root & offline verifier (`200 cr` = `$0.76` on Starter) |
| 31 | `ootle_template_privacy_auditor` | `POST /api/v1/ootle_template_privacy_auditor` | `$0.2500` | **Confidential A2A Loop (BUILD)** static-first (`static_analysis_only_zero_rce`) Tari Ootle Rust template & pure-Python WASM binary privacy/security linter (`PASS` \| `WARN` \| `FAIL`, `A+`–`F`, sample fixtures in `examples/ootle_templates/`, `25 cr`) |
| 32 | `agent_kya_attestation` | `POST /api/v1/agent_kya_attestation` | `$0.1000` | **Confidential A2A Loop (WHO)** revocable, expiring (`1..90d`), 128-bit zero-PII Know-Your-Agent Trust Card (`issue_card` \| `verify` \| `revoke`) with explicit per-proof `verification_tier` & public status route `GET /api/v1/kya/{card_id}` ([live showcase](https://mcpmultitool.com/api/v1/kya/official-mcpmultitool), `10 cr`) |

---

## Quickstart for External Agents

### Try Cleanroom Free via Keyless Sandbox (`curl`, Free)
```bash
curl -i -X POST https://ai-agentz.com/api/v1/x402_cleanroom_pii_firewall \
  -H "Content-Type: application/json" \
  -H "X-Cleanroom-Sandbox: true" \
  -d '{"text":"Contact alice@acme.io, SSN 123-45-6789"}'
```
Returns HTTP `200` with redacted output, `Cache-Control: no-store, private`, and a live ES256 **`X-Swarm-Audit-Receipt`** header.

### Inspect Live Multi-Rail x402 Challenge (`curl`, Free)
```bash
curl -i -X POST https://ai-agentz.com/api/v1/solana_onchain_intel \
  -H "Content-Type: application/json" \
  -d '{"address":"GVpAGnqJKDib4C8jnrpB6NHwq616wzyCie2r7cpcfxkn"}'
```
The `402 Payment Required` response advertises both **Base Mainnet** (`eip155:8453`) and **Solana Mainnet** (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`) in `accepts[]`.

### TypeScript / Node.js (`@x402/fetch` — see [`examples/x402_fetch_demo.mjs`](examples/x402_fetch_demo.mjs))
```ts
import { wrapFetchWithPayment } from "@x402/fetch";

const fetchWithPay = wrapFetchWithPayment(fetch, walletSigner);
const res = await fetchWithPay("https://ai-agentz.com/api/v1/firewall_payload", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    // Optional: 10% programmatic USDC referral rebate (anti-Sybil enforced)
    "X-X402-Referrer": "0xYourReferrerWallet",
  },
  body: JSON.stringify({
    payload: { title: "Q4 Financial Report" },
    json_schema: { type: "object", properties: { title: { type: "string" } }, required: ["title"] },
  }),
});
console.log(res.status, await res.json()); // 200 + PAYMENT-RESPONSE + X-Swarm-Audit-Receipt on PASS, or 422 (0 USDC) on FAIL
```

### Verify `X-Swarm-Audit-Receipt` Offline (TypeScript / Node.js)
Every paid `PASS` response includes an ES256-signed compact JWS in `X-Swarm-Audit-Receipt` (exposed via CORS) and MCP `_meta["swarm/audit-receipt"]`. Verify it offline against the Agent Card JWKS:

```ts
import { compactVerify, createLocalJWKSet } from "jose";

const card = await fetch("https://ai-agentz.com/.well-known/agent-card.json").then((r) => r.json());
const jwks = createLocalJWKSet(card.jwks);

const receiptJws = res.headers.get("X-Swarm-Audit-Receipt")!;
const { protectedHeader, payload } = await compactVerify(receiptJws, jwks);
const claims = JSON.parse(new TextDecoder().decode(payload));

console.log({ alg: protectedHeader.alg, kid: protectedHeader.kid, ...claims });
// claims: { receipt_version, tool, network, payment_scheme, schema_sha256,
//           input_sha256, output_sha256, policy_verdict: "PASS", zero_retention, timestamp_utc, tx_hash }
```

### Verify `X-Swarm-Audit-Receipt` Offline (Python)
```python
import urllib.request, json
from server.audit_receipt import verify_audit_receipt

with urllib.request.urlopen("https://ai-agentz.com/.well-known/agent-card.json", timeout=10) as r:
    card = json.loads(r.read().decode("utf-8"))

ok, claims, err = verify_audit_receipt(receipt_jws, jwks=card["jwks"])
assert ok and claims["policy_verdict"] == "PASS", err
```

### Python Drop-In Client ([`examples/x402_agent_client_demo.py`](examples/x402_agent_client_demo.py))
```bash
AGENT_BUYER_PRIVATE_KEY=0x... .venv/bin/python examples/x402_agent_client_demo.py --url https://ai-agentz.com --mode rest
```

### MCP Client Config (Claude Desktop / Cursor / VS Code / LangChain)
```json
{
  "mcpServers": {
    "x402-extract-mcp": {
      "type": "streamable-http",
      "url": "https://ai-agentz.com/mcp"
    }
  }
}
```

---

## Local Development, Security & 24/7 Autonomous Operations

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
.venv/bin/pytest -q --ignore=tests/test_x402_client.py -k "not live_ollama and not classify_and_summarize_live"
```

- **Mainnet Preflight:** `.venv/bin/python -m server.mainnet_preflight --check-network`
- **Bazaar Manifest Validation:** `.venv/bin/python scripts/bazaar_manifest.py --verify-facilitator`
- **Live Status CLI:** `.venv/bin/python scripts/swarm_status.py`
- **Self-Seed Reconciliation & Treasury Sweep (Dry-Run):**
  - `.venv/bin/python -m finance.treasury_sweep --reconcile-self-seeds`
  - `.venv/bin/python -m finance.treasury_sweep --dry-run --sweep-referrals`
- **24/7 Autonomous L1/L2 Repair Agent + L3 Escalation:** `swarm/sentinel_24x7.py` + `swarm/repair_agent.py` (9 playbooks documented in [`docs/REPAIR_PLAYBOOK.md`](docs/REPAIR_PLAYBOOK.md)) automatically remediate known L1/L2 operational faults (cold Ollama RAM, worker restarts, Bazaar listing drift, service blips) with a 2-repairs/6h flapping circuit breaker and escalate novel L3 incidents with structured diagnostic bundles.
- **Autonomous VPS Timers (`deploy/systemd/`):** `x402-sentinel.timer`, `x402-watchdog.timer`, `x402-horizon-scout.timer`, `x402-market-intel.timer`, `x402-growth-strategist.timer`, `x402-optimizer.timer`, `x402-morning-email.timer`, and `x402-treasury-sweep.timer` with privilege isolation (`x402swarm` runtime user, root-only `/etc/x402-treasury.env`, `chmod 600`).

## License

MIT — see [`LICENSE`](LICENSE).
