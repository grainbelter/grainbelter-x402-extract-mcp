# 24/7 Autonomous Repair Agent Knowledge Base (`swarm/repair_agent.py`)

The 24/7 VPS Sentinel (`x402-sentinel.timer`, every 10 minutes) runs `AutonomousRepairAgent` on every detected `PROBLEM` or `ISSUE` before alerting or escalating to Antigravity.

## Escalation Tiers & Safety Guardrails

| Tier | Scope | Verification & Safety |
|---|---|---|
| **L1_AUTO** | Transient deploy-window `502/503` blips, unhealthy `x402-extract-mcp` restart, Ollama RAM re-warm, benign external scanner `400/404` suppression | Must pass post-action verification (`200 OK` on `/health` or `/api/ps`). Max **2 auto-repairs per fingerprint per 6 hours**. |
| **L2_AUTO** | Frozen (non-bankrupt) worker unfreeze after Ollama health check, Solana `feePayer` discovery refresh, Caddy validate + reload, SQLite WAL online truncation checkpoint | Strictly read-safe / state-safe. Never unfreezes `bankrupt` workers; never edits `.env`, source code, or `Caddyfile`. |
| **L3_ANTIGRAVITY** | HTTP `500` / Python tracebacks, CDP/PayAI facilitator auth or Bazaar delistings, bankrupt workers, failed L1/L2 verifications, or flapping incidents (`>= 2` repairs in 6h) | Collects a secret-redacted `diagnostic_bundle` (service state, `/health`, last 25 journalctl lines) and escalates to Antigravity's 4-hour HTTPS patrol + urgent email. |

## Strict Non-Negotiable Boundaries (Never Autonomous)
1. Never prints or transmits Bearer tokens, PEM private keys, or hex private keys (regex-redacted in all bundles).
2. Never modifies `.env` files, Python source code, or `benchmarks/shadow_set.readonly.json`.
3. Never executes live treasury sweeps or on-chain USDC transfers.
