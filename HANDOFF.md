# HANDOFF — `x402-extract-mcp` (`https://ai-agentz.com`)

> Last updated: **2026-12-21**  
> Public repo: `https://github.com/grainbelter/grainbelter-x402-extract-mcp` (MIT)  
> Local workspace: `/home/antigravity/x402-extract-mcp` (`main`)  
> Live production server: `https://ai-agentz.com` (Base Mainnet `eip155:8453`)

> **Security note:** Never commit `.env`, `*.pem`, `*.db*`, private keys, Bearer tokens, email addresses, personal cold-wallet addresses, or raw VPS IP addresses to GitHub. Keep `SWARM_RECEIVER_PRIVATE_KEY` isolated in `~/.config/x402/treasury.env` (`chmod 600`).

---

## 1. High-Level Goal & Architecture

`x402-extract-mcp` is an autonomous **x402 v2 micro-transaction AI intelligence, research, and guardrail service swarm** running on **Base Mainnet (`eip155:8453`)** that exposes **16 verified micro-services** across **32 live endpoints**:

- **Stateless Streamable HTTP MCP:** `POST /mcp` (16 tools with MCP `ToolAnnotations`, spec-compliant x402 v2 JSON-RPC `isError: true` + `structuredContent` `PaymentRequired` signaling, MCP 2025-03-26 JSON-RPC batch array compatibility, cross-origin browser/web MCP compatibility, and `--stdio` / `MCP_TRANSPORT=stdio` support).
- **Direct HTTP REST:** `POST /api/v1/<tool>` (16 HTTP `402` endpoints matching PayAI Bazaar, `x402scan`, `x402route`, `settled.tools`, and Lumière PayCheck discovery).
- **ES256-Signed A2A v1.0 Task Broker:** `/a2a`, `/a2a/tasks`, `/a2a/peers`.
- **Discovery, Trust & Ops:** `/.well-known/x402`, `/.well-known/x402.json`, `/.well-known/paycheck.json`, `/.well-known/mcp.json`, `/.well-known/mcp/server-card.json`, `/.well-known/x402-trust.txt`, `/.well-known/agent.json`, `/.well-known/agent-card.json`, `/.well-known/glama.json`, `/.well-known/mcp-registry-auth`, `/openapi.json`, `/llms.txt`, `/agents.json`, `/sitemap.xml`, `/favicon.svg`, `/health`, `/metrics`, `/dashboard`.

### Core Invariants
1. **Zero-Debit-on-Failure:** Every paid request validates input and executes deterministic verification (`Draft 2020-12` JSON Schema, financial guardrails, firewall, consensus, SSRF checks, upstream quorum) **before** `/settle`. Failures return `422` (REST) or `isError: true` (MCP) with `0` atomic USDC debited.
2. **Unsatisfiable-Schema Circuit-Breaker Guard:** `trip_circuit_breaker=True` is restricted to `tier1`/`tier2` LLM failures with per-payer dampening (`CB_PAYER_COOLDOWN_SECONDS=300`) and a multi-payer quorum (`CB_MIN_DISTINCT_PAYERS=2` over `CB_ERROR_WINDOW_SECONDS=3600`).
3. **3-Wallet Treasury Isolation:**
   - Funding wallet: strictly for outbound funding if ever needed; never receives sweeps.
   - Hot operational wallet (`X402_PAY_TO`): receives x402 settlements on Base Mainnet (`eip155:8453`).
   - Cold/sweep wallet (`TREASURY_COLD_WALLET_ADDRESS`): receives `owner_sweep` payouts (kept out of git).
   - Revenue split tracked in SQLite (`finance/ledger.db`): 60% operating reinvestment / 30% swarm reserve / 10% owner sweep, with circular self-seed settlements isolated at `0/0/0`.
4. **Sub-20ms Non-Blocking 402 & Clean Demand Signals:** Synthetic uptime/directory prober `User-Agent`s (`x402-watchdog`, `lumiere-paycheck-prober`, `x402-list-monitor`, `x402-observer`, `x402-router-crawler`, `payai-bazaar`, etc.) are filtered from `demand_signals`, and demand persistence runs asynchronously off the HTTP `402` critical path.

---

## 2. Complete Current File Tree

*(Excludes `.git/`, `.venv/`, `node_modules/`, `__pycache__/`, `.pytest_cache/`, `.env`, and `*.db*`.)*

```text
.
├── .agents/
│   └── skills/
│       └── triad/
│           └── SKILL.md
├── benchmarks/
│   ├── .gitkeep
│   ├── phase2_extraction_bench.json
│   ├── shadow_set.readonly.json
│   └── shadow_set.sha256
├── colab/
│   └── x402_24x7_colab_sentinel.ipynb
├── deploy/
│   ├── caddy/
│   │   └── Caddyfile
│   └── systemd/
│       ├── x402-extract-mcp.service
│       ├── x402-growth-strategist.service
│       ├── x402-growth-strategist.timer
│       ├── x402-horizon-scout.service
│       ├── x402-horizon-scout.timer
│       ├── x402-market-intel.service
│       ├── x402-market-intel.timer
│       ├── x402-morning-email.service
│       ├── x402-morning-email.timer
│       ├── x402-optimizer.service
│       ├── x402-optimizer.timer
│       ├── x402-sentinel.service
│       ├── x402-sentinel.timer
│       ├── x402-treasury-sweep.service
│       ├── x402-treasury-sweep.timer
│       ├── x402-watchdog.service
│       └── x402-watchdog.timer
├── examples/
│   ├── x402_agent_client_demo.py
│   └── x402_fetch_demo.mjs
├── finance/
│   ├── __init__.py
│   ├── ledger.py
│   └── treasury_sweep.py
├── scripts/
│   ├── bazaar_manifest.py
│   ├── check_ollama.py
│   ├── colab_24x7_sentinel.py
│   ├── deploy_mainnet_24x7.sh
│   ├── install_phase1.sh
│   ├── publish_discovery.py
│   ├── send_morning_briefing_email.py
│   ├── swarm_status.py
│   └── vps_watchdog.py
├── server/
│   ├── __init__.py
│   ├── agent_card.py
│   ├── cdp_auth.py
│   ├── main.py
│   ├── mainnet_preflight.py
│   ├── metrics.py
│   └── x402_middleware.py
├── swarm/
│   ├── __init__.py
│   ├── a2a_broker.py
│   ├── action_aci.py
│   ├── context_mgr.py
│   ├── control.py
│   ├── dual_loop.py
│   ├── extractor.py
│   ├── growth_strategist.py
│   ├── horizon_scout.py
│   ├── live_intel_tools.py
│   ├── market_strategist.py
│   ├── optimizer.py
│   ├── sentinel_24x7.py
│   ├── tools.py
│   └── verifier.py
├── tests/
│   ├── __init__.py
│   ├── conftest.py
│   ├── mock_facilitator.py
│   ├── test_bazaar_discovery.py
│   ├── test_boundary_tools.py
│   ├── test_canary_launch.py
│   ├── test_cb_quorum_guard.py
│   ├── test_cdp_facilitator_auth.py
│   ├── test_dual_loop_integration.py
│   ├── test_growth_strategist.py
│   ├── test_horizon_and_market_agents.py
│   ├── test_mcp_spec_payment_signaling.py
│   ├── test_morning_briefing_email.py
│   ├── test_p0_hardening.py
│   ├── test_p1_profitability.py
│   ├── test_phase4.py
│   ├── test_profitability_hardening_loop.py
│   ├── test_profitability_live_intel.py
│   ├── test_rest_api_and_discovery.py
│   ├── test_sentinel_24x7_and_colab.py
│   ├── test_stage1a_unit.py
│   ├── test_stage2.py
│   ├── test_stage3.py
│   ├── test_stdio_transport.py
│   ├── test_triad_improvements.py
│   ├── test_vps_watchdog.py
│   └── test_x402_client.py
├── .dockerignore
├── .env.example
├── .gitignore
├── Dockerfile
├── HANDOFF.md
├── LICENSE
├── README.md
├── glama.json
├── pytest.ini
├── requirements.txt
└── server.json
```

---

## 3. Built & Verified State

- **16 Active Paid Micro-Services (REST + MCP):**
  - *Tools #1–#12 (prices kept stable for trust-history continuity):* `extract_structured_json` (`$0.005`), `extract_table_json` (`$0.004`), `validate_json_schema` (`$0.001`), `clean_html_markdown` (`$0.002`), `diff_structured_json` (`$0.0025`), `classify_content_json` (`$0.005`), `summarize_structured_json` (`$0.006`), `verify_x402_receipt` (`$0.0015`), `verify_checkout_guardrail` (`$0.0035`), `firewall_payload` (`$0.003`), `reconcile_consensus_records` (`$0.0045`), `compress_fact_preserving` (`$0.004`).
  - *Tools #13–#16 (Live External Intelligence — `$0` marginal cost, high real 30d x402 buyer spend categories):*
    - `base_onchain_intel` (`$0.008`): Live Base Mainnet wallet, USDC/ERC-20 balance, contract bytecode, tx count, block height & gas price via multi-RPC failover + 30s cache.
    - `crypto_market_brief` (`$0.008`): Cross-source reconciled USD spot crypto quotes (`DefiLlama` + `Coinbase` spread in bps) and live DeFi chain TVL (`Base`, `Ethereum`, `Solana`, `Arbitrum`).
    - `audit_x402_endpoint` (`$0.005`): SSRF-safe live pre-pay x402 v1/v2/MCP quote decoder, canonical Base USDC asset check, Bazaar Draft 2020-12 schema check, and `can_pay` / `risk_flags` verdict.
    - `web_research_search` (`$0.006`): Concurrent multi-source research search across `Wikipedia`, `GitHub`, `Hacker News`, and `arXiv` with deduplicated citations.
- **Dual-Facilitator Coinbase CDP + PayAI Settlement Engine (`server/cdp_auth.py`, `server/x402_middleware.py`):**
  - Dependency-free per-request Coinbase CDP JWT signing (`EdDSA` Ed25519 base64 and `ES256` EC P-256 PEM) strictly scoped to `https://*.coinbase.com`, with instant automatic failover to `https://facilitator.payai.network` and `https://x402.roundhouse.md` without leaking auth headers across hosts.
- **Directory & Trust Listings:**
  - **Coinbase CDP x402 Bazaar (`api.cdp.coinbase.com` / `agentic.market`):** **32 / 32** live (`16 REST + 16 MCP` endpoints on Base Mainnet `eip155:8453`, primary `EdDSA` JWT settlement with automatic PayAI & Roundhouse failover).
  - **PayAI Bazaar:** **32 / 32** live (`16 REST + 16 MCP` endpoints on Base Mainnet `eip155:8453`).
  - **Official MCP Registry:** `com.ai-agentz/x402-extract-mcp` live.
  - **Glama:** Both Open-Source Server and Hosted Connector rated **B**.
  - **Settled (`settled.tools`):** Verified delivery on Base Mainnet + claimed seller wallet.
  - **Lumière PayCheck (`lumierepaycheck.org`):** `/.well-known/paycheck.json` published with declared `payTo` wallet, working test requests, and deterministic known-answer tests (`<= $0.01` free paid test tier).
  - **X402 Router (`x402route.com`):** Trust Grade **A** (`98/100`), `100%` uptime, per-tool `resourceDetails` & `x-payment-info` published.
  - **Poncho Storefront (`tryponcho.com/m/ai-agentz.com`), `x402scan.com`, `x402-list.com`, `x402-trust.com`, `agent-tools.cloud`.**

---

## 4. Next 3–5 Tasks (Priority Order)

1. **Track Lumière PayCheck Grade C → A transitions & Settled weekly scout purchases:** Confirm all 16 endpoints advance from `C (unconfirmed)` to `A (proceed, values checked against known answers)` as queued free paid tests execute.
2. **Monitor Coinbase CDP + PayAI Bazaar Organic Conversion:** Track third-party agent conversions across the newly indexed 32 Coinbase CDP Bazaar endpoints (`agentic.market` / AWS Bedrock AgentCore x402 connector / `@coinbase/cdp-sdk` buyers).
3. **Follow up on open directory PRs:** `xpaysh/awesome-x402#2720` and `punkpeye/awesome-mcp-servers#23671` (both `OPEN`, `MERGEABLE`).
4. **Unlock P2 Affiliate/Partner Recruiting at `>= $1.00/day` organic gross:** Once daily organic third-party settlements cross `1,000,000` atomic USDC (`$1.00/day`), activate outbound 10% `X-X402-Referrer` partner integrations.

---

## 5. Key Commands (Run, Build, Test Locally)

```bash
# Run full pytest suite
.venv/bin/pytest -q

# Run targeted CDP auth, live-intel & MCP payment signaling tests
.venv/bin/pytest tests/test_cdp_facilitator_auth.py tests/test_profitability_live_intel.py tests/test_mcp_spec_payment_signaling.py -v

# Validate all 16 x402 Bazaar schemas, probe CDP /supported, and check PayAI + CDP Bazaar listings
.venv/bin/python -m scripts.publish_discovery --check-payai --check-cdp --probe-cdp-supported

# Seed all 16 REST + 16 MCP endpoints into Coinbase CDP Bazaar ($0.00 net circular self-seed)
.venv/bin/python -m scripts.publish_discovery --seed-cdp-catalog --confirm-live-spend

# Start server locally (HTTP / Streamable MCP on port 8000, or --stdio)
.venv/bin/python -m server.main
PYTHONUNBUFFERED=1 .venv/bin/python -u -m server.main --stdio

# Growth strategist & treasury dry-runs
.venv/bin/python -m swarm.growth_strategist --db finance/ledger.db --dry-run --json
.venv/bin/python -m finance.treasury_sweep --dry-run --sweep-referrals
```
