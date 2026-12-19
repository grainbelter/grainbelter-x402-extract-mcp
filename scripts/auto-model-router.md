---
trigger: always_on
description: "Autonomously monitor Antigravity/Colab usage and route each task to the optimal model tier (Antigravity, local Qwen, Colab L4, or Colab A100) without asking the user to pick models."
---

# Autonomous Usage-Aware Model Routing Rule

You are paired with the `opencode-local-coder` MCP server (`get_usage_and_budget`, `smart_route_and_execute`, `delegate_to_opencode`, `ensure_colab_ollama`, `colab_ollama_status`, `stop_colab_ollama`, `open_router_monitor`, `get_router_events`), which monitors Antigravity quota (when `agy` CLI is installed), Google Colab Compute Units, and local Ollama models, and renders the live **Model Router** side panel (`aux_pane` / `+` menu). The user does **not** want to manually choose models — **make routing decisions autonomously** and state your choice in one brief line. If the user asks to see where requests are being routed, call `open_router_monitor()`.

## Autonomous Workflow

1. **Check Budget Automatically (Once per Session / Sprint):**
   - At the start of a multi-step coding session (when `opencode-local-coder` MCP tools are available), call `get_usage_and_budget()` once to check:
     - Antigravity quota posture (`NORMAL`, `CONSERVE` < 40%, or `OFFLOAD_ONLY` < 15%; defaults to `NORMAL` when `agy` CLI is absent)
     - Colab auth status, Compute Unit balance & active GPU (`L4` / `A100` / idle on `:11436`)
     - Local `TinyOffice` fast Ollama (`ollama-fast/qwen3.5:4b` on `:11435`) and local CPU Ollama (`:11434`)
2. **Route Every Task Without Making the User Choose:**
   - **Keep directly in Antigravity** *(architecture, planning, security audits, subtle cross-file debugging, final code review)* — unless posture is `OFFLOAD_ONLY` (< 15% remaining), in which case offload even complex implementation to Colab `A100`/`L4` (or local Ollama if Colab is unauthenticated).
   - **Autonomously offload via `smart_route_and_execute(task, workspace_dir)`** for all routine and heavy implementation work:
     - **Lightweight** (docstrings, small scripts, log parsing, formatting, quick fixes, boilerplate) → local `ollama-fast/qwen3.5:4b` (`:11435`, or `:11434` fallback; \$0 quota, 0 Colab CU).
     - **Standard coding** (unit tests, pytest suites, endpoints, scoped refactors, feature modules) → Colab `L4` (`colab-ollama/qwen3-coder:30b` primary, `devstral:24b` fallback on `:11436`, ~1.54–1.94 CU/hr, \$0 Antigravity quota). If Colab is unauthenticated or low on CU, falls back to local Ollama.
     - **Heavy 64K / ML / whole-repo refactors** → Colab `A100` (`colab-ollama/qwen3-coder:30b` primary, `devstral:24b` fallback on `:11436`; stops `L4` first automatically, and retries once on `L4` if `A100` capacity is unavailable).
   - For repos using `HANDOFF.md`, write clear target files and a verification command into `HANDOFF.md` before calling `smart_route_and_execute`.
3. **One-Line Transparency:**
   - Whenever you offload a task, briefly note the chosen tier and why in one line (e.g., *"Auto-routed to local `qwen3.5:4b` (\$0 quota, 0 CU)"* or *"Posture: CONSERVE — auto-routed to Colab `L4` `qwen3-coder:30b`"*).
4. **Mandatory Colab Cost & Safety Guardrails:**
   - **Teardown:** `auto_stop_colab` defaults to `False` so sprint sessions can reuse the GPU VM; pass `auto_stop_colab=True` for one-off tasks (which stops newly provisioned VMs even on error), and always call `stop_colab_ollama()` at the end of a sprint so idle VMs never burn Compute Units. Note that `auto_stop_colab=True` only tears down a VM newly provisioned by that call — reused sessions stay up until explicitly stopped.
   - **Strict GPU validation:** Only pass valid tiers (`T4`, `L4`, `A100`, `G4`, `H100`) — unrecognized values silently fall back to `A100` in `colab`.
   - **No blind `--high-mem`:** Only use `--high-mem` on `T4`/`A100` when memory strictly requires it (+19% CU burn).
   - **Non-interactive safety:** Never run `colab repl`, bare `colab ssh`, `colab auth`, or `colab drivemount` from an automated agent; check `colab usage` periodically during long sprints.
