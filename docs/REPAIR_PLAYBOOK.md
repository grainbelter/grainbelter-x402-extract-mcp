# 24/7 Dual-Domain Autonomous Repair & Self-Healing Playbook (`swarm/repair_agent.py`)

The 24/7 VPS Sentinel (`x402-sentinel.timer`, every 10 minutes), 2-minute VPS Watchdog (`x402-watchdog.timer`), and external GitHub Actions Black-Box Sentinel (`.github/workflows/external-sentinel.yml`, every 20 minutes) continuously monitor and self-heal **both production sites**:

- **`ai-agentz.com`** — `x402-extract-mcp.service` (`127.0.0.1:8000`, `finance/ledger.db`)
- **`mcpmultitool.com`** — `agy-bridge-mcp.service` (`127.0.0.1:8005`, `/opt/agy-bridge-mcp/data/bridge.db`)

Every detected `PROBLEM` or `ISSUE` (including externally ingested GitHub Actions probe failures) is evaluated by `AutonomousRepairAgent` **before** escalating to Antigravity or emailing the operator.

## Escalation Tiers & Autonomous Playbooks (13 Playbooks)

| Tier | Scope & Playbooks | Verification & Safety |
|---|---|---|
| **L1_AUTO** | `kb_transient_restart_or_upstream_5xx` (both domains), `kb_benign_external_scanner_4xx` (unpaid 400/404/405 & expected bridge 401/405 probes), `kb_ollama_warm_ram` (restart `ollama.service` + re-warm `qwen2.5:3b` in RAM), `kb_bridge_service_recovery` (`agy-bridge-mcp` + OAuth 2.1 discovery) | Must pass post-action verification (`200 OK` on `/health`, `/bridge/health`, or `/api/ps`). Max **2 auto-repairs per fingerprint per 6 hours**. |
| **L2_AUTO** | `kb_bridge_db_maintenance` (ownership fix, expired OAuth pruning, WAL checkpoint), `kb_worker_unfreeze_verified` (auto-recovers Ollama first, never unfreezes `bankrupt`), `kb_solana_rail_refresh`, `kb_caddy_validate_and_reload` (both domains + TLS ACME reload nudge), `kb_sqlite_wal_checkpoint`, `kb_disk_and_journal_reclaim` (`journalctl --vacuum-time=7d --vacuum-size=250M` + dual WAL checkpoints), `kb_systemd_unit_or_timer_recovery` (strictly whitelisted units only) | Strictly state-safe and `$0` cost. Always runs `caddy validate` before Caddy reload; never deletes active tokens/tasks/rows; never edits `.env`, source code, or `Caddyfile`. |
| **L3_ANTIGRAVITY** | `kb_l3_code_or_500_bug` (HTTP `500` / Python tracebacks), `kb_l3_facilitator_or_bazaar` (CDP/PayAI auth or Bazaar delistings), `bankrupt` workers, disk remaining `>= 90%` after cleanup, TLS cert `< 7d` remaining, failed L1/L2 verifications, or flapping incidents (`>= 2` repairs in 6h) | Collects a secret-redacted `diagnostic_bundle` (service state, `/health`, disk %, last 25 journalctl lines) and escalates cleanly to Antigravity + urgent email. |

## Strict Non-Negotiable Boundaries (Never Autonomous)
1. **All monetary spends require explicit human approval** — never executes treasury sweeps, on-chain transfers, paid catalog seeding, or tier upgrades.
2. Never prints or transmits Bearer tokens, Gemini/Stripe/PyPI/npm API keys, OAuth client secrets, PEM private keys, or hex private keys (regex-redacted in all bundles).
3. Never modifies `.env` files (`/etc/agy-bridge.env`, `/etc/x402-treasury.env`, `.env`), Python source code, `/etc/caddy/Caddyfile`, or `benchmarks/shadow_set.readonly.json`.
4. Keeps `ai-agentz.com` and `mcpmultitool.com` strictly isolated (separate systemd units, separate SQLite DBs, separate `.env` files).
