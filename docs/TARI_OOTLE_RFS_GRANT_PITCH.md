# Tari Ootle RFS Grant Proposal: Compliant Confidential A2A Commerce Stack (`mcpmultitool.com` · `v2.5.1`)

**Canonical Brand:** `mcpmultitool.com` (`grainbelter-x402-extract-mcp`, MIT Open-Source; backward-compatible x402 Bazaar mirror at `ai-agentz.com`)  
**Repository:** https://github.com/grainbelter/grainbelter-x402-extract-mcp  
**Official MCP Registry:** `com.mcpmultitool/mcp@2.5.1` (canonical) · `com.ai-agentz/x402-extract-mcp@2.5.1` (mirror)  
**Live Zero-PII KYA Showcase Card:** https://mcpmultitool.com/api/v1/kya/official-mcpmultitool  
**Target Forum:** `community.tari.com` (Tari Ootle Request-for-Submissions / Ecosystem Grants & Build Contests)  
**Date:** December 24, 2026

---

## 1. Executive Summary

Autonomous AI agents settling over public chains (138M+ x402 payments in 2026 across Base & Solana) face an enterprise adoption wall: public ledgers expose vendor relationships, treasury balances, negotiated pricing, and regulated healthcare/legal workflows. Conversely, enterprises and regulators reject unaccountable anonymous payment rails.

**Tari Ootle (Tari L2)** is uniquely positioned to solve this through **Compliant Confidentiality**—combining Rust/WASM smart-contract Templates (`TariVM`), Pedersen commitments + aggregated **Bulletproofs+** range proofs, confidential outputs, and read-only **View Keys** for selective auditability.

**`mcpmultitool.com` (`v2.5.1`, 32 live stateless MCP + REST tools)** already ships a production, non-custodial **4-Tool Compliant Confidential A2A Stack** serving B2B teams (Stripe monthly API keys) and autonomous agents (Base/Solana x402 + Blind-x402) today—bringing immediate commercial agent demand *to* Tari Ootle rather than waiting for L2 liquidity:

> **WHO (`#32`) → MAY IT SPEND (`#29`) → AUDIT IT (`#30`) → BUILD IT SAFELY (`#31`)**

---

## 2. What Is Already Built & Verified Live (Zero Vaporware)

| Production Tool / Surface | Live Endpoint (`https://mcpmultitool.com`) | Role in Compliant Confidential A2A Stack |
|---|---|---|
| **Tool `#32` `agent_kya_attestation`** (`$0.10` / `10 cr`) | `POST /api/v1/agent_kya_attestation` + `GET /api/v1/kya/{card_id}` ([live showcase](https://mcpmultitool.com/api/v1/kya/official-mcpmultitool)) | Accountable, revocable, expiring (<=90d), 128-bit zero-PII **Agent Trust Card** (`issue_card`, `verify`, `revoke`) supporting BYO proofs (`Ed25519` verified cryptographically; DNS-TXT, EAS UID, Sigstore, SOC2 hash & `ootle_credential_commitment` explicitly tagged `verification_tier: "format_commitment_only"` until live Milestone 1 bridge). Revocation requires issuer Ed25519 signature; status route returns `404` for unknown IDs and `200` (`status: "revoked"`) with `Cache-Control: no-store`. |
| **Tool `#29` `agent_spend_policy_cosigner`** (`$0.05` / `5 cr`) | `POST /api/v1/agent_spend_policy_cosigner` | Stateless, **non-custodial** (`custody: "none"`) Policy Decision Point & co-signer oracle designed for `$1–$500+` agent payouts, procurement, and batch agency budgets. Emits explicit `window_enforcement_mode: "caller_attested"`, replay `nonce`, `120s` `exp`, structured `DENY` rule codes (`RULE_TX_CAP`, `RULE_VELOCITY_CAP`, `RULE_MERCHANT_BLOCK`, `RULE_INJECTION_RISK`), and optional Tari Ootle Pedersen/Bulletproofs+ confidential-budget assertions. |
| **Tool `#30` `selective_disclosure_audit_pack`** (`$2.00` / `200 cr`) | `POST /api/v1/selective_disclosure_audit_pack` | RAM-only **technical recordkeeping aid** (not legal advice or conformity assessment) verifying ES256 audit receipts, Base/Solana/x402 logs, and optional read-only Tari Ootle View Keys with configurable redaction filters, binary Merkle root, and offline verifier (`examples/verify_audit_pack_offline.py`). |
| **Tool `#31` `ootle_template_privacy_auditor`** (`$0.25` / `25 cr`) | `POST /api/v1/ootle_template_privacy_auditor` | **Static-first** (`static_analysis_only_zero_rce`) Tari Ootle Rust template & pure-Python WASM binary privacy/security linter with strict payload/section/LEB128 bounds and repo sample fixtures (`examples/ootle_templates/`): catches public-log secret leaks (`OOTLE-PRIV-001`), missing `ConfidentialWithdrawProof` checks (`OOTLE-PRIV-002`), `AccessRule::AllowAll` flaws, forbidden WASI imports, and unstripped WASM debug sections. |
| **Static `/verify` Receipt Portal & JWKS** | `GET /verify` · `GET /.well-known/receipt-jwks.json` | Zero-CDN, CSP-hardened client-side ES256 + pure-JS RFC 8032 Ed25519 verifier for every receipt emitted across all 32 tools. |
| **Benchmarked Ootle Stealth Adapter & MIT Starter Kit** | `server/tari_stealth.py` · `examples/x402-spend-guard-starter/` | `0.070 ms` p50 local X25519 view-tag + Pedersen commitment verification (**7,650× faster** than 1.5s SLA) + copy-paste Python/Node 22 spend-guard wrappers. |

### Compliance & Security Posture (Candid Technical Scope)
- **Strictly Non-Custodial & Non-MSB:** Zero fund custody (`custody: "none"`), zero unilateral signing/sweep keys, zero payment mixing, zero traffic-analysis-evasion batching.
- **Accountable Confidentiality:** Every KYA Trust Card mandates a verifiable issuer key, finite TTL (<=90d), explicit capability scope, explicit per-proof `verification_tier`, and signed revocation.
- **Candid Memory-Handling Scope (Non-TEE):** View Keys in Tool `#30` undergo **best-effort in-process zeroization of working `bytearray` buffers**, with RAM-only processing, zero application-level logging/persistence, Caddy reverse-proxy access logs configured with zero request-body capture, and read-only view-key scope (**not** hardware TEE/SGX isolation — ASGI/Python immutable request copies remain in process heap until GC).
- **Recordkeeping Aid Framing:** Tool `#30` outputs deterministic cryptographic evidence bundles as a technical recordkeeping aid (not legal advice, CPA attestation, or formal EU AI Act conformity assessment).

---

## 3. Proposed Grant Milestones & Deliverables

### Milestone 1 — Live Tari Ootle Esmeralda Testnet → Mainnet `tari_ootle_walletd` Bridge (Weeks 1–3)
- Attach a dedicated, cgroup-isolated `tari_ootle_walletd` / `tari_swarm_daemon` node alongside `x402-extract-mcp.service` on our production VPS (`135.126.199.74`).
- Upgrade `ootle_credential_commitment` (Tool `#32`) from `format_commitment_only` to live on-chain `external_live` verification, wire Bulletproofs+ `ConfidentialOutputStatement` proofs (Tool `#29`), and enable live Esmeralda/mainnet View-Key output scanning (Tool `#30`).
- Publish verifiable latency & correctness benchmarks (`< 1.5s` p99 end-to-end).

### Milestone 2 — Open-Source Tari Ootle Reference Templates & CI GitHub Action (Weeks 4–5)
- Ship two MIT-licensed reference Tari Ootle Rust templates audited to **Grade A+ (100/100)** by Tool `#31`:
  1. `ConfidentialPolicyVault` (policy-gated agent spend vault verified by Tool `#29` replay-protected co-sign attestations).
  2. `RevocableAgentBadge` (expiring, revocable organizational KYA commitment anchor for Tool `#32`).
- Publish a drop-in **10-line GitHub Action** running `ootle_template_privacy_auditor` (`#31`) on every Tari Ootle template PR to eliminate privacy regressions across the ecosystem.

### Milestone 3 — End-to-End Developer Guide, SDKs & Public Verification Demo (Week 6)
- Expand MIT Python (`ai-agentz-cleanroom`) & TypeScript (`@ai-agentz/cleanroom`) + `examples/x402-spend-guard-starter` demos showing the full 4-step loop:
  1. Verify counterparty KYA Trust Card (`#32`, e.g., `GET /api/v1/kya/official-mcpmultitool`)
  2. Policy co-sign `$1–$500+` confidential spend (`#29`)
  3. Generate RAM-only View-Key selective-disclosure audit pack (`#30`)
  4. Verify receipts & Merkle root offline via `examples/verify_audit_pack_offline.py` and `https://mcpmultitool.com/verify`

---

## 4. Why This Matters for Tari Ootle
1. **Solves the #1 Institutional Objection:** Proves Tari Ootle delivers **Compliant Confidentiality** (selective disclosure + accountable KYA + non-custodial policy co-signing), making Ootle usable by regulated AI agencies, fintechs, and enterprises.
2. **Eliminates Ootle Developer Friction:** Tool `#31` gives every AI coding agent and Rust builder instant zero-install MCP/CI privacy auditing for Ootle templates.
3. **Live Distribution From Day 1:** Already published on the Official MCP Registry (`com.mcpmultitool/mcp`), Glama, Coinbase CDP Bazaar, and PayAI Bazaar with MIT open-source code.

