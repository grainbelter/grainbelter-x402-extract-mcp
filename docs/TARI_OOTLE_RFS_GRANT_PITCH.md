# Tari Ootle RFS Grant Proposal: `ootle_stealth` Private x402 AI Micro-Service Settlement & Stealth Referral Rail

**Project:** `x402-extract-mcp` (`https://ai-agentz.com`)  
**Repository:** `https://github.com/grainbelter/grainbelter-x402-extract-mcp`  
**Target Forum:** `community.tari.com` (Tari Ootle Request-for-Submissions / Ecosystem Grants)  
**Date:** December 21, 2026

---

## 1. Executive Summary

Autonomous AI agents paying per-API-call over **x402 v2** currently leak their entire operational graph on public blockchains (Base EVM & Solana SPL): wallet balances, tool usage cadence, counterparty relationships, and referral trees are publicly linkable on-chain.

**`x402-extract-mcp`** is already a live, revenue-generating production x402 v2 micro-service swarm on `https://ai-agentz.com` (**19 active verified tools** across **REST**, **Stateless MCP**, and **A2A v1.0**, indexed in **Coinbase CDP Bazaar** and **PayAI Bazaar**, settling on **Base Mainnet** + **Solana Mainnet** with **Zero-Debit-on-Failure**, **ES256 + RFC 8785 Audit Receipts**, **RFC 9474/9578 Blind-x402 privacy tokens**, and **X25519 + XChaCha20-Poly1305 end-to-end encrypted cleanroom payloads**).

We propose integrating **Tari Ootle Stealth UTXO settlement (`ootle_stealth`)** and **Stealth 10% referral payouts** directly into our production x402 v2 server and open-source Python/TypeScript client SDK — creating the first production-grade **confidential L2 AI-to-AI micro-payment rail** on Tari Ootle.

---

## 2. What Is Already Built & Verified Live (Zero Vaporware)

| Production Layer | Status on `https://ai-agentz.com` | Verification |
|---|---|---|
| **Multi-Rail x402 v2 Engine** | **LIVE** (Base `eip155:8453` + Solana `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`) | `GET /health`, `POST /api/v1/*` |
| **19 Active Verified Tools** (incl. Zero-Retention Cleanroom PII Firewall & Financial Guardrail) | **LIVE** (REST + MCP + A2A) | `184+` automated tests passing |
| **Blind-x402 (`RFC 9474 / RFC 9578`)** | **LIVE** (`$1/$5/$25` buckets → uniform `$0.025` `bx402_v1_rsa_` tokens) | `GET /.well-known/blind-x402.json` |
| **End-to-End Encrypted Cleanroom** | **LIVE** (`X25519-HKDF-SHA256-XChaCha20Poly1305`, `$0.015` floor, optional `reply_pub`) | `server/encrypted_payload.py` |
| **ES256 + RFC 8785 Audit Receipts** | **LIVE** (`X-Swarm-Audit-Receipt`, offline verifiable via Agent Card JWKS) | `GET /.well-known/agent-card.json` |
| **`ootle_stealth` Adapter & Stealth Referral Ledger** | **IMPLEMENTED & BENCHMARKED** (`server/tari_stealth.py`, `stealth_referrals` WAL table) | `scripts/benchmark_tari_stealth.py` |

### Empirical Phase C Benchmark Results (`250` iterations, single-core Linux VM)
- **Tari Stealth UTXO local view-tag + Pedersen commitment + script-signature verify:**
  - `p50 = 0.070 ms` | `p95 = 0.137 ms` | `p99 = 0.196 ms` (**7,650x faster** than the `1,500 ms` SLA budget)
- **`X25519-HKDF-SHA256-XChaCha20Poly1305` request seal + in-RAM open:**
  - `p50 = 0.688 ms` | `p95 = 0.821 ms` | `p99 = 1.070 ms`
- **SQLite WAL Durable (`synchronous=FULL`) Nullifier Check + Atomic Burn:**
  - `p50 = 15.35 ms` (`< 1 ms` with WAL `synchronous=NORMAL`)

---

## 3. Proposed Grant Milestones & Deliverables

### Milestone 1 — Live `tari_swarm_daemon` Stealth Settlement Bridge (Weeks 1–3)
- Stand up a dedicated `tari_swarm_daemon` node (Tari Ootle testnet → mainnet) beside `x402-extract-mcp.service` with JSON-RPC `verify_stealth_utxo` and `claim_stealth_utxo` wired to [`server/tari_stealth.py`](../server/tari_stealth.py).
- Enable `"scheme": "ootle_stealth"` inside `PAYMENT-REQUIRED` `accepts[]` alongside Base and Solana, preserving strict **Zero-Debit-on-Failure** (stealth claim executes strictly after Draft 2020-12 `PASS`).
- Publish end-to-end latency & throughput report confirming `< 1.5s` p99 settlement verification against live Tari Ootle validator nodes.

### Milestone 2 — Confidential 10% Stealth Referral Payout Sweeper (Weeks 4–5)
- Extend `finance/treasury_sweep.py` to batch-settle accrued `stealth_referrals` (`X-X402-Referrer-Stealth`) via Tari Ootle one-time stealth outputs — enabling autonomous agent routers and MCP directories to earn 10% USDC/tXTR-equivalent rebates with zero public on-chain referral graph leakage.
- Emit offline-verifiable `X-Swarm-Audit-Receipt` (`payment_scheme: "ootle_stealth"`, `zero_retention: true`) on every stealth-settled cleanroom call.

### Milestone 3 — Open-Source Reference SDK & Public Demo (Week 6)
- Release MIT-licensed Python & TypeScript reference clients demonstrating:
  1. Discovering `/.well-known/blind-x402.json` + `ootle_stealth` parameters,
  2. Sealing a sensitive payload with `XChaCha20-Poly1305` + ephemeral `reply_pub`,
  3. Paying with a Tari Ootle stealth output, and
  4. Verifying the returned `X-Swarm-Audit-Receipt` offline.
- Publish full developer guide and live interactive demo at `https://ai-agentz.com`.

---

## 4. Why This Matters for Tari Ootle
1. **Immediate Real-World Agentic Demand:** Plugs Tari Ootle directly into Coinbase CDP Bazaar, PayAI Bazaar, Glama, and MCP/A2A agent frameworks via an already-live 19-tool production host.
2. **True End-to-End Privacy:** Combines Tari's confidential Stealth UTXOs (payment privacy) with `XChaCha20-Poly1305` encrypted cleanroom envelopes (payload privacy) and ES256 Audit Receipts (verifiable compliance without data retention).
3. **100% Open-Source (MIT):** Every middleware, verifier, and client reference ships under MIT for any x402 seller to adopt Tari Ootle in minutes.
