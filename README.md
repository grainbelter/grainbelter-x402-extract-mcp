# x402-extract-mcp (`https://ai-agentz.com`)

[![x402-extract-mcp MCP connector](https://glama.ai/mcp/connectors/com.ai-agentz/x402-extract-mcp/badges/score.svg)](https://glama.ai/mcp/connectors/com.ai-agentz/x402-extract-mcp)
[![grainbelter/grainbelter-x402-extract-mcp MCP server](https://glama.ai/mcp/servers/grainbelter/grainbelter-x402-extract-mcp/badges/score.svg)](https://glama.ai/mcp/servers/grainbelter/grainbelter-x402-extract-mcp)
[![Settled Verified Seller](https://settled.tools/badge/seller/0xf3e5e55b49f7b00c7c40147208ceb49b8333fa6e.svg)](https://settled.tools/claim?wallet=0xf3e5e55b49f7b00c7c40147208ceb49b8333fa6e)
[![Lumière PayCheck](https://lumierepaycheck.org/badge?url=https%3A%2F%2Fai-agentz.com%2Fapi%2Fv1%2Fvalidate_json_schema)](https://lumierepaycheck.org/e?url=https%3A%2F%2Fai-agentz.com%2Fapi%2Fv1%2Fvalidate_json_schema)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Network: Base Mainnet](https://img.shields.io/badge/x402_v2-Base_Mainnet_(eip155:8453)-0052FF.svg)](https://ai-agentz.com/.well-known/x402)

Production **x402 v2 AI Intelligence, Research & Guardrail Micro-Service Swarm & MCP Server** on **Base Mainnet (`eip155:8453`)** exposing **16 verified micro-services** across **32 live PayAI Bazaar endpoints** (**16 Direct HTTP REST** `POST /api/v1/<tool>` + **16 Stateless Streamable HTTP MCP** `POST /mcp`) plus an **ES256-signed A2A v1.0 Task Broker** (`/a2a`).

Every paid request enforces **Zero-Debit-on-Failure**:
1. x402 v2 `/verify` runs **before** compute (no unauthenticated LLM/CPU burn).
2. Output is validated against strict **Draft 2020-12 JSON Schema** and deterministic financial/fact-retention invariants.
3. On-chain `/settle` executes **strictly AFTER deterministic PASS**. Any verification failure returns HTTP `422` (REST) or `isError: true` (MCP) with **`0` atomic USDC debited** and no `PAYMENT-RESPONSE` header.

---

## Try Online on Glama

Browse our live listings on Glama:
- **Open-Source MCP Server Listing:** [grainbelter/grainbelter-x402-extract-mcp on Glama](https://glama.ai/mcp/servers/grainbelter/grainbelter-x402-extract-mcp)
- **Hosted MCP Connector (`https://ai-agentz.com/mcp`):** [com.ai-agentz/x402-extract-mcp on Glama](https://glama.ai/mcp/connectors/com.ai-agentz/x402-extract-mcp)

You can browse all 16 tool definitions, inspect their quality score, and test the server online using [Glama MCP Inspector](https://glama.ai/mcp/inspector).

---

## Live Public Endpoints (`https://ai-agentz.com`)

| Surface | URL | Auth / Payment |
|---|---|---|
| Landing & Quickstart | `GET https://ai-agentz.com/` | Free |
| x402 Domain Discovery (`x402scan`) | `GET https://ai-agentz.com/.well-known/x402` | Free |
| x402 Full Manifest (16 MCP + 16 REST) | `GET https://ai-agentz.com/.well-known/x402.json` | Free |
| Lumière PayCheck Wallet & Known-Answer Tests | `GET https://ai-agentz.com/.well-known/paycheck.json` | Free |
| MCP Server Card | `GET https://ai-agentz.com/.well-known/mcp.json` | Free |
| OpenAPI 3.1.0 Spec | `GET https://ai-agentz.com/openapi.json` | Free |
| Direct HTTP REST Index | `GET https://ai-agentz.com/api/v1` | Free |
| Direct HTTP REST Tool Execution | `POST https://ai-agentz.com/api/v1/<tool_name>` | x402 v2 USDC (Base Mainnet) |
| Stateless MCP Streamable HTTP | `POST https://ai-agentz.com/mcp` | Free discovery; x402 v2 on `tools/call` |
| ES256-Signed A2A Agent Card | `GET https://ai-agentz.com/.well-known/agent.json` | Free |
| AI Crawlers & Directories | `/llms.txt`, `/agents.json`, `/.well-known/glama.json`, `/sitemap.xml`, `/robots.txt` | Free |

---

## 16 Active Micro-Services (Direct REST & MCP)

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
| 15 | `audit_x402_endpoint` | `POST /api/v1/audit_x402_endpoint` | `$0.0050` | SSRF-safe live x402 v1/v2/MCP quote decoder, Base USDC check & pre-pay risk auditor |
| 16 | `web_research_search` | `POST /api/v1/web_research_search` | `$0.0060` | Concurrent multi-source research search across Wikipedia, GitHub, Hacker News & arXiv |

---

## Quickstart for External Agents

### Inspect Live x402 Challenge (`curl`, Free)
```bash
curl -i -X POST https://ai-agentz.com/api/v1/validate_json_schema \
  -H "Content-Type: application/json" -d '{}'
```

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
console.log(res.status, await res.json()); // 200 + PAYMENT-RESPONSE on PASS, or 422 (0 USDC) on FAIL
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

## Local Development, Security & Operations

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
- **Autonomous VPS Operations (`deploy/systemd/`):** `x402-watchdog.timer`, `x402-horizon-scout.timer`, `x402-market-intel.timer`, `x402-growth-strategist.timer`, `x402-optimizer.timer`, `x402-morning-email.timer`, and `x402-treasury-sweep.timer` with privilege isolation (`x402swarm` runtime user, root-only `/etc/x402-treasury.env`, `chmod 600`).

## License

MIT — see [`LICENSE`](LICENSE).
