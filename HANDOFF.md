# Tandem Session Handoff (`HANDOFF.md`)

- **Last Updated By:** Antigravity (Offline Mode desktop toggle)
- **Active Branch:** `feat/hybrid-antigravity-colab-workflow`
- **Colab GPU Backend:** Idle (`L4` default / `A100` on-demand on `:11436`; run `stop_colab_ollama` when done)
- **Last Passing Check:** `~/.gemini/mcp-venv/bin/python -m pytest tests/test_hybrid_colab_workflow.py -q` (`34 passed`), `bash -n scripts/setup_tinyoffice.sh`, `python3 -m py_compile scripts/*.py`, `agy-offline on --dry-run` against a fake `:11435` Ollama, rebuild reference `10/10` files verbatim

---

## Current Context & Modified Files

- Hybrid Antigravity + OpenCode + Google Colab GPU (`L4` ↔ `A100`) + Autonomous Usage-Aware Router workflow hardened against Triad Round 1 adversarial findings:
  - `scripts/opencode_mcp_bridge.py` — 6 FastMCP tools (`get_usage_and_budget`, `smart_route_and_execute`, `delegate_to_opencode`, `ensure_colab_ollama`, `colab_ollama_status`, `stop_colab_ollama`), strict session/model/auth validation, orphan VM rollback on bootstrap/tunnel/timeout failure, pre-VM `opencode` check, per-session atomic `0600` state retention on stop failure, FD leak fixes, OpenSSH `%` escaping + `IdentitiesOnly`/`BatchMode`/`accept-new` ephemeral `known_hosts`, `agy usage` parser hardening, auth-aware fail-closed Colab routing, `A100` → `L4` capacity fallback, `devstral:24b` auto-pull on fallback, Drive-mount restart semantics, and aligned `330s`/`300s` timeouts.
  - `scripts/colab_gpu_cli.py` — `colab-gpu` CLI with session validation, non-interactive TTY guards on `auth`/`ssh`/`drive`, accurate Drive caching instructions, stop-failure banner alerts, and `t4`/`a100`-only `--high-mem`.
  - `scripts/setup_tinyoffice.sh` — Idempotent Linux (Ubuntu/Zorin OS) installer with injection-safe `colab-gpu-terminal` launcher, `/tmp` `WORKDIR` guard, `.bak.orig` preservation, strict JSON merge (never wipes on `JSONDecodeError`), `0600` config permissions, no silent `keyrings.alt` plaintext keyring downgrade, `~/.gemini/colab_gpu_cli.py` copy, accurate `systemctl restart`, and safe `gsettings` `@as []` parsing.
  - `scripts/auto-model-router.md` — Global `always_on` rule covering all 6 MCP tools, `NORMAL` fallback when `agy` CLI is absent, `auto_stop_colab` semantics, and NotebookLM cost/safety guardrails.
  - `AGENTS.md` — Reconciled contract matching code defaults, ports (`:11434`, `:11435`, `:11436`), and all 6 MCP tools.
  - `tests/test_hybrid_colab_workflow.py` — Committed `pytest` suite (`34` tests, including live stdio MCP JSON-RPC handshake and Offline Mode).
  - `scripts/offline_mode.py` (`agy-offline`) — **Offline Mode** toggle for when Antigravity quota + AI credits are exhausted: auto-picks Colab `:11436` → `ollama-fast` `:11435` → local CPU `:11434`, opens OpenCode (`--standalone` + `OPENCODE_CONFIG_CONTENT` model override) on the project, logs a `status: offline` router event; optional `--sdk` Antigravity SDK `LocalOpenAIAgentConfig` REPL.
  - `scripts/router_hud_overlay.py` — lower-right widget shows `OFFLINE <model>` in red; double-click or right-click → *Offline Mode (Local/Colab)* toggles it.

---

## OpenCode Queue

_No tasks currently pending._ To queue a new task for OpenCode, add `### Task #N [STATUS: PENDING]` with Goal, Target Files, Specification & Constraints, and Verification Command.

---

## Next Steps for Antigravity Review

- Complete Triad Round 2 adversarial re-score and export `[TRIAD-STATE] Hybrid Antigravity-OpenCode-Colab Router` to Google Drive `AI-Notebooks/`.
- Commit and push `feat/hybrid-antigravity-colab-workflow`, update `TinyOffice-Colab-Hybrid-Setup` on Google Drive, and sync `TinyOffice` via `setup_tinyoffice.sh`.
- After any Offline Mode session: read `HANDOFF.md` + `git log` to review work done by OpenCode offline, then `agy-offline off`.
- Future watchlist: pin exact commit SHAs for `google-colab-cli` / `colab-mcp` / `fastmcp`, and add optional macOS installer script if macOS workstations are added.
