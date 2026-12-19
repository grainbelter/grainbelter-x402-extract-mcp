# Hybrid Coding Workflow Contract (`AGENTS.md`)

This repository uses a tandem workflow pairing **Google Antigravity** (Primary Architect) with **OpenCode + Local Ollama** (Local Builder).

## Roles

- **Primary Architect — Google Antigravity (Ultra 5x):**
  - Owns system architecture, cross-file debugging, technical specifications, high-stakes edits, and final code review.
  - Delegates routine implementation work to OpenCode to conserve Antigravity quota.
- **Local Builder — OpenCode (Zero Antigravity Quota, Zero Colab CU):**
  - **Tier 1 (Default — Local `TinyOffice` `:11434`):** `ollama/huihui_ai/qwen3-abliterated:30b` primary, `ollama/huihui_ai/qwen3.5-abliterated:9b` fallback — already installed locally for boilerplate, unit tests, log parsing, scoped refactors, docs, and quota-wall takeover.
  - **Tier 2 (Fast Local `:11435`):** `ollama-fast/qwen3.5:4b` for quick scripts and log parsing.
  - **Tier 3 (On-Demand Colab Cloud GPU `:11436`):** `colab-ollama/qwen3-coder:30b` / `colab-ollama/devstral:24b` via `gpu="L4"` or `gpu="A100"` when heavier coding quality or 40 GB VRAM is needed.

## Delegation Rules

1. **Architect Queues Work:**
   - Before delegating, Antigravity writes clear task specifications, target file paths, acceptance criteria, and an exact verification command into `HANDOFF.md` under `## OpenCode Queue`.
   - Antigravity invokes the `delegate_to_opencode` MCP tool instead of burning cloud quota on routine edits.
2. **Local Builder Executes & Reports:**
   - OpenCode reads both `AGENTS.md` and `HANDOFF.md` before making any edits.
   - OpenCode completes **only** the queued task(s) marked `PENDING` (or the specific task assigned in the prompt) without expanding scope.
   - OpenCode runs the specified verification command (tests/linters/checks).
   - OpenCode updates `HANDOFF.md` with:
     - Updated metadata (`Last Updated By`, `Active Branch`, `Last Passing Check`)
     - Task status updated (`[STATUS: DONE]` or `[STATUS: BLOCKED]` with details)
     - Output of `git diff --stat` and verification results
     - Any follow-up notes under `## Next Steps for Antigravity Review`
   - OpenCode then stops and hands control back to Antigravity.
3. **Quota-Wall Takeover:**
   - If Antigravity quota is exhausted mid-session, `HANDOFF.md` serves as the live checkpoint so OpenCode can continue seamlessly from the current branch and queue.

## Guardrails

- **Secrets & Environment:** Never read, modify, commit, or print `.env` files, secrets, credentials, private keys, or API keys.
- **Verification Required:** Never declare a task done without running the verification/test command and recording the actual result in `HANDOFF.md`.
- **Minimal Diffs:** Keep edits scoped to the target files listed in `HANDOFF.md`; avoid unrelated formatting churn or opportunistic refactors.
- **No Destructive Git Actions:** Do not run `git reset --hard`, `git push --force`, or delete branches without explicit user approval.

## Cloud Compute & Colab GPU Routing (`L4` <-> `A100`)

When local hardware cannot host 24B–30B models at 64K context (or for heavy GPU/TPU workloads), offload via `google-colab-cli` (`colab-operator` skill), `colab-mcp`, and the Colab lifecycle tools on `opencode-local-coder`:

- **Dynamic GPU Tier Selection:**
  - **Default → `L4` (24 GB VRAM, ~1.54–1.94 CU/hr):** Routine OpenCode delegation (`qwen3-coder:30b` or `devstral:24b` one at a time), unit tests, boilerplate, log parsing, and scoped refactors. Call `ensure_colab_ollama(gpu="L4")` or pass `gpu="L4"` to `delegate_to_opencode`.
  - **Escalate → `A100` (40 GB VRAM, ~5.30–7.00 CU/hr):** Full 64K multi-file contexts (heavy KV cache), back-to-back 30B + 24B switching without offloading, or compute-heavy benchmarks/training where A100 speed lowers *total* CU cost. Switch via `ensure_colab_ollama(gpu="A100")` (which stops the L4 first to prevent double-billing).
  - **Cheap Prototyping → CPU / `T4` (16 GB VRAM, ~1.07–1.19 CU/hr):** Debug scripts and pipelines before scaling to `L4`/`A100`.
- **Cost & Lifecycle Guardrails:**
  - **Mandatory Teardown:** Always call `stop_colab_ollama()` (or `colab stop -s <name>` / `from google.colab import runtime; runtime.unassign()`) as soon as a sprint or job ends — idle VMs burn Compute Units continuously.
  - **No Blind `--high-mem`:** Only pass `--high-mem` on `T4`/`A100` when memory strictly requires it (+19% CU burn; ignored on `L4`/`G4`/`H100`).
  - **Strict GPU Validation:** Only pass valid tiers (`T4`, `L4`, `A100`, `G4`, `H100`) — unrecognized values silently fall back to `A100` in `colab`.
  - **Non-Interactive Safety:** Never invoke `colab repl`, bare `colab ssh`, `colab auth`, or `colab drivemount` from an automated agent (they expect a TTY). If Google Drive is manually mounted at `/content/drive/MyDrive`, `opencode_mcp_bridge.py` automatically caches Ollama weights in `/content/drive/MyDrive/ollama_models`.

