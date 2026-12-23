# Launch Distribution Pack — `x402-extract-mcp` (`ai-agentz.com` · `v2.3.2`)

**Goal:** Convert developer, DevSecOps, indie-founder, and MCP/x402 traffic into paid API usage (`$0.004/day` → `$1.00+/day`) and initial B2B Stripe MRR (`$19/mo` Starter / `$79/mo` Team).

**Live Links & Proof Points (Verified `2026-12-23`):**
- **Privacy Cleanroom & Sandbox:** https://ai-agentz.com (10 free keyless sandbox calls/day/IP, zero-retention E2E `X25519 + XChaCha20-Poly1305`, EU AI Act Art. 12 offline-verifiable ES256 receipts)
- **Anti-RE Shield:** https://ai-agentz.com/shield (10-line GitHub Action CI gate + `$19/mo` Starter key via 1-click Stripe Checkout)
- **Open-Source Repo & SDKs:** https://github.com/grainbelter/grainbelter-x402-extract-mcp (`pip install ai-agentz-cleanroom`, `npm install @ai-agentz/cleanroom`)
- **Discovery Parity:** Coinbase CDP Bazaar `52/52` (`26` REST + `26` MCP), PayAI Bazaar `26/26`, Official MCP Registry (`com.ai-agentz/x402-extract-mcp`), Glama (`Grade B`), ERC-8004 (`/.well-known/erc-8004.json`), `/openapi.json` (`34` paths), `/llms.txt`
- **Security Posture:** Five-Attack x402 Self-Audit `Grade A+ (100/100)`, Zero-Debit-on-Failure, issuer-pinned Ed25519 + ES256 receipts, `190/190` pytest passing

---

## 1. Hacker News (`Show HN`)

**Title:**
`Show HN: Anti-RE Shield & Zero-Retention Privacy Cleanroom for AI Agents (MCP + x402)`

**Body:**
```text
I built ai-agentz.com (x402-extract-mcp, v2.3.2) — 26 stateless security, privacy, and structured-extraction tools accessible over REST, Streamable HTTP MCP, and Python/TypeScript SDKs.

Two things we just shipped that you can test without signing up:

1. Anti-RE Shield (https://ai-agentz.com/shield):
   A 10-line GitHub Action CI gate that audits desktop/Electron/JS bundles and HAR captures for reverse-engineering and clone surfaces (`audit_re_exposure`, `har_clone_surface_audit`) and injects deterministic Ed25519-signed ownership canaries (`inject_clone_canaries`) with offline-verifiable receipts.

2. Zero-Retention Privacy Cleanroom (https://ai-agentz.com/):
   Scrub PII, HIPAA PHI, secrets, financial payloads, and contract risks in 3 lines of Python or TypeScript with X25519 + XChaCha20-Poly1305 end-to-end envelope encryption and chained ES256 audit receipts (EU AI Act Art. 12). Free keyless sandbox gives 10 calls/day/IP.

Billing works for both humans and autonomous agents:
- Humans/CI: $19/mo Starter (2,500 calls) or $79/mo Team (15,000 calls) via 1-click Stripe Checkout, or $1 Blind-x402 privacy token packs (100 unlinkable calls via RFC 9474/9578).
- Autonomous agents: Pay-per-call USDC over Base or Solana via x402 (Coinbase CDP + PayAI dual-facilitator failover), with strict Zero-Debit-on-Failure.

Repo & MIT SDKs: https://github.com/grainbelter/grainbelter-x402-extract-mcp
Happy to answer questions about blind RSA tokens, x402 failover, or offline ES256/Ed25519 receipt verification.
```

---

## 2. DevSecOps / AppSec (`r/devsecops`, `r/netsec`, Dev.to)

**Title:**
`Drop-in 10-line GitHub Action to catch bundle/HAR clone surfaces & inject Ed25519 ownership canaries`

**Snippet (ready for CI):**
```yaml
- name: ai-agentz Anti-RE Shield Gate
  env:
    AI_AGENTZ_API_KEY: ${{ secrets.AI_AGENTZ_API_KEY }} # $19/mo Starter at https://ai-agentz.com/shield
  run: |
    pip install -q ai-agentz-cleanroom
    python -c '
    from ai_agentz_cleanroom import CleanroomGuard
    g = CleanroomGuard(mode="api_key", api_key="${AI_AGENTZ_API_KEY}")
    res = g.audit_re_exposure(artifact_manifest="dist/manifest.json")
    assert res.receipt_verified and res.data.get("risk_score", 100) < 50
    '
```

**Key Angles:**
- Zero payload retention: requests and responses are sealed end-to-end with `X25519-HKDF-SHA256-XChaCha20Poly1305`.
- Offline cryptographic verification: both ES256 audit receipts (`X-Swarm-Audit-Receipt`) and issuer-pinned Ed25519 ownership canary receipts verify locally with zero network round-trips.
- Test free right now without creating an account using the 10 calls/day keyless sandbox at https://ai-agentz.com/ or https://ai-agentz.com/shield.

---

## 3. Indie Founders & SaaS Builders (`r/SideProject`, `r/SaaS`, Indie Hackers)

**Title:**
`Stop AI scrapers & HAR cloners from lifting your web/desktop app + scrub LLM PII in 3 lines`

**Copy:**
```text
If you ship a SaaS web app, Electron desktop app, or AI agent workflow, two headaches show up fast:
1) Source maps, unstripped binaries, and chatty HAR endpoints make your product trivial to clone.
2) Sending raw user PII, secrets, or financial data straight to an LLM violates HIPAA / EU AI Act Art. 12.

We built https://ai-agentz.com/shield and https://ai-agentz.com/ so solo devs can plug both into CI or agent pipelines in minutes:
- Try 10 calls/day free with zero signup or API key (`CleanroomGuard()` in Python or TypeScript).
- Need CI or production volume? Grab a $19/mo Starter API key (2,500 calls/mo, 1-click Stripe Checkout) or a $1 anonymous 100-call Blind-x402 pack.
- Zero-Debit-on-Failure: if a check errors or times out, you are never billed.

Live playground: https://ai-agentz.com/
Shield CI guide: https://ai-agentz.com/shield
GitHub (MIT SDKs): https://github.com/grainbelter/grainbelter-x402-extract-mcp
```

---

## 4. MCP & x402 Developer Channels (`r/MCP`, x402 Discord, MCP Discord)

**Copy:**
```text
`x402-extract-mcp` v2.3.2 is live at `https://ai-agentz.com/mcp` with full dual-facilitator parity:
- 26 Streamable HTTP MCP + REST tools (6 Zero-Retention Privacy Cleanroom tools, 3 Anti-RE Shield tools, 5 on-chain/web/audit tools, 12 deterministic guardrails & extractors)
- Listed 52/52 on Coinbase CDP Bazaar + 26/26 on PayAI Bazaar (with automatic CDP <-> PayAI /settle failover)
- Supports Base USDC (`eip155:8453`), Solana USDC, RFC 9474/9578 Blind-x402 tokens, Stripe B2B API keys (`$19/mo` Starter), and a free 10/day keyless sandbox (`X-Cleanroom-Sandbox: true`)
- Official Python (`pip install ai-agentz-cleanroom`) and TypeScript (`npm install @ai-agentz/cleanroom`) SDKs v0.2.0

Discovery: `https://ai-agentz.com/.well-known/mcp/server-card.json` · `https://ai-agentz.com/.well-known/x402`
```

---

## 5. X / Twitter Launch Thread (4 Posts)

1. **Hook:**
   > Shipping an AI agent or desktop app? Two 3-line tools now live at https://ai-agentz.com:
   > 1. Zero-Retention Privacy Cleanroom (PII, HIPAA, secrets, EU AI Act Art. 12 ES256 receipts)
   > 2. Anti-RE Shield (bundle/HAR clone-surface audit + Ed25519 ownership canaries)
   > 10 free keyless sandbox calls/day — no signup. 🧵

2. **Anti-RE Shield (`/shield`):**
   > Drop a 10-line GitHub Action into CI with https://ai-agentz.com/shield to catch exposed source maps, HAR clone surfaces, and inject deterministic Ed25519 ownership canaries before every release.
   > $19/mo Starter key (2,500 calls) via 1-click Stripe Checkout. Zero-Debit-on-Failure.

3. **Zero-Retention Privacy Cleanroom (`/`):**
   > `pip install ai-agentz-cleanroom` or `npm install @ai-agentz/cleanroom`:
   > Every payload is sealed E2E with X25519 + XChaCha20-Poly1305 and returns an offline-verifiable ES256 audit receipt chain.
   > Works with Base/Solana USDC (x402), $1 anonymous Blind-x402 packs, or Stripe B2B keys.

4. **MCP / Agent Builders:**
   > Point any Streamable HTTP MCP client at `https://ai-agentz.com/mcp` — 26 tools live with 52/52 CDP Bazaar + 26/26 PayAI Bazaar parity and dual-facilitator failover.
   > Open-source SDKs + audit docs: https://github.com/grainbelter/grainbelter-x402-extract-mcp

---

## 6. Conversion & Funnel Tracking Checklist

- **Baseline (`2026-12-23`):** `3,467` cumulative 402 challenges (`2,040` MCP + `1,427` REST), `18` organic USDC settlements (`$0.0425`, `0.52%` conversion), `1` Stripe checkout session initiated, `0` failed zero-debit calls.
- **Target Gate (Priority #4 Unlock):** Sustained genuine third-party organic revenue `>= $1.00/day` before activating the `10%` `X-X402-Referrer` partner affiliate flywheel.
- **Weekly Check Command:** `curl -fsS https://ai-agentz.com/health | jq '.ledger'`
