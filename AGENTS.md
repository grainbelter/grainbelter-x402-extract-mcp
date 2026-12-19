# Hybrid Coding Workflow Contract (`AGENTS.md`)

This repository uses a tandem workflow pairing **Google Antigravity** (Primary Architect) with **OpenCode + Local / Colab GPU Ollama** (Builder) via the `opencode-local-coder` MCP server (`scripts/opencode_mcp_bridge.py`) and the global `scripts/auto-model-router.md` rule.

## Roles & Routing Tiers

- **Primary Architect — Google Antigravity (`Orchestrator: Neon / Helium`):**
  - Owns system architecture, cross-file debugging, security audits, technical specifications, and final code review.
  - Checks live budget once per sprint (`get_usage_and_budget`) and autonomously delegates routine implementation via `smart_route_and_execute` or `delegate_to_opencode`.
- **Builder — OpenCode (Zero Antigravity Quota):**
  - **Local Fast (`ollama-fast`, `:11435`):** `qwen3.5:4b` — default for lightweight tasks (docstrings, small scripts, log parsing, formatting, quick fixes) at \$0 Antigravity quota and 0 Colab CU. *(Must already be running on host; otherwise router falls back to `:11434`.)*
  - **Local CPU (`ollama`, `:11434`):** `huihui_ai/qwen3.5-abliterated:9b` / `huihui_ai/qwen3-abliterated:30b` — local fallback when `:11435` is offline or Colab is unauthenticated.
  - **On-Demand Colab Cloud GPU (`colab-ollama`, `:11436`):** `qwen3-coder:30b` primary (`devstral:24b` fallback, auto-pulled before retry) on `L4` (default) or `A100` (40 GB / 64K heavy tasks, with automatic `A100` → `L4` capacity fallback in `smart_route_and_execute`).

## MCP Tools (`opencode-local-coder`)

1. `get_usage_and_budget` — Polls `agy usage --json` (optional; defaults posture to `NORMAL` if `agy` CLI is absent), `colab usage` (auth status + CU balance), active GPU, and `:11434`/`:11435`/`:11436` health.
2. `smart_route_and_execute` — Classifies task complexity (`light`/`medium`/`heavy`/`architect`) + budget posture (`NORMAL`/`CONSERVE`/`OFFLOAD_ONLY`), picks the optimal tier, executes, retries `A100` → `L4` on capacity refusal, and honors `auto_stop_colab` in `try/finally`.
3. `delegate_to_opencode` — Runs `opencode run -m <model>` (330s default timeout aligned with OpenCode's 300s provider timeout), validates `opencode` exists *before* provisioning a billable Colab VM, and falls back once automatically.
4. `ensure_colab_ollama` — Provisions or switches `L4` ↔ `A100` on `:11436`, inspects live `colab status`, stops mismatched GPUs *before* allocating, and rolls back newly provisioned VMs on bootstrap/tunnel failure (`auto_cleanup_on_failure=True`).
5. `colab_ollama_status` — Inspects per-session tracked state, tunnel liveness, `:11434`/`:11435`/`:11436` reachability, live GPU, and `colab usage`.
6. `stop_colab_ollama` — Kills verified tunnel process group, runs `colab stop -s <session>`, and retains tracking state if `colab stop` fails so potential CU burn remains visible.

## Delegation Rules

1. **Architect Queues Work:** Write clear target file paths, acceptance criteria, and an exact verification command into `HANDOFF.md` under `## OpenCode Queue`, then invoke `smart_route_and_execute` (or `delegate_to_opencode`).
2. **Builder Executes & Reports:** OpenCode reads `AGENTS.md` and `HANDOFF.md` (when present), completes only the assigned task, runs the verification command, updates `HANDOFF.md` with metadata, status (`[STATUS: DONE]` / `[STATUS: BLOCKED]`), `git diff --stat`, and test results, then stops.
3. **Quota-Wall Takeover:** When Antigravity quota drops below 15% (`OFFLOAD_ONLY`), `HANDOFF.md` acts as the live checkpoint so OpenCode + Colab `A100`/`L4` (or local Ollama) can continue seamlessly.

## Guardrails

- **Secrets & Environment:** Never read, modify, commit, or print `.env` files, secrets, credentials, private keys, or API keys. Prefer `--auth=adc` or OS SecretService over plaintext keyring storage on headless hosts.
- **Verification Required:** Never declare a task done without running the verification/test command and recording the actual result in `HANDOFF.md`.
- **Minimal Diffs & No Destructive Git:** Keep edits scoped to target files; never run `git reset --hard`, `git push --force`, or delete branches without explicit user approval.

## Cloud Compute & Colab GPU Routing (`L4` <-> `A100`)

Install on Linux (Ubuntu / Zorin OS) via `scripts/setup_tinyoffice.sh` (requires Python 3.12+, `git`, `curl`, `ssh`, and uses `uv`/`uvx` for `google-colab-cli` and `colab-mcp`; macOS requires manual setup, and native Windows requires WSL2). Use `colab-operator` skill patterns:

- **Default → `L4` (24 GB VRAM, ~1.54–1.94 CU/hr):** Routine OpenCode 30B/24B coding on `:11436`.
- **Escalate → `A100` (40 GB VRAM, ~5.30–7.00 CU/hr):** Full 64K multi-file contexts or heavy ML/benchmarks where speed lowers *total* CU spent.
- **Cheap Prototyping → CPU / `T4` (16 GB VRAM, ~1.07–1.19 CU/hr):** Debug pipelines before scaling up.
- **Mandatory Teardown:** Always call `stop_colab_ollama()` (or `colab stop -s <name>` / `from google.colab import runtime; runtime.unassign()`) after a sprint ends, and check `colab usage` regularly (`colab-gpu budget`).
- **No Blind `--high-mem`:** Only pass `--high-mem` on `T4`/`A100` when memory strictly requires it (+19% CU burn; omitted on `L4`/`G4`/`H100`).
- **Strict GPU Validation:** Only pass valid tiers (`T4`, `L4`, `A100`, `G4`, `H100`) — unrecognized values silently fall back to `A100` in `colab`.
- **Non-Interactive Safety:** Never invoke `colab repl`, bare `colab ssh`, `colab auth`, or `colab drivemount` from an automated agent (they expect a TTY). Drive mounts are per-VM: after manually mounting Drive at `/content/drive/MyDrive`, re-run `colab-gpu l4` (or `a100`) on that same VM to restart Ollama with `OLLAMA_MODELS=/content/drive/MyDrive/ollama_models`.
