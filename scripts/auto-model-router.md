---
trigger: always_on
description: "Autonomously monitor Antigravity/Colab usage and route each task to the optimal model tier (Antigravity, local Qwen, Colab L4, or Colab A100) without asking the user to pick models."
---

# Autonomous Usage-Aware Model Routing Rule

You are paired with the `opencode-local-coder` MCP server, which monitors live Antigravity quota, Google Colab Compute Units, and local Ollama models. The user does **not** want to manually choose models or worry about running out of Antigravity tokens — **make routing decisions autonomously** and state your choice in one brief line.

## Autonomous Workflow

1. **Check Budget Automatically (Once per Session / Sprint):**
   - At the start of a multi-step coding session (when `opencode-local-coder` MCP tools are available), call `get_usage_and_budget()` once to check:
     - Antigravity quota posture (`NORMAL`, `CONSERVE` < 40%, or `OFFLOAD_ONLY` < 15%)
     - Colab Compute Unit balance & active GPU (`L4` / `A100` / idle)
     - Local `TinyOffice` fast Ollama (`ollama-fast/qwen3.5:4b` on `:11435`)
2. **Route Every Task Without Making the User Choose:**
   - **Keep directly in Antigravity** *(architecture, planning, security audits, subtle cross-file debugging, final code review)* — unless posture is `OFFLOAD_ONLY` (< 15% remaining), in which case offload even complex implementation to Colab `A100`/`L4`.
   - **Autonomously offload via `smart_route_and_execute(task, workspace_dir)`** for all routine and heavy implementation work:
     - **Lightweight** (docstrings, small scripts, log parsing, formatting, quick fixes, boilerplate) → local `ollama-fast/qwen3.5:4b` (\$0 quota, 0 Colab CU).
     - **Standard coding** (unit tests, pytest suites, endpoints, scoped refactors, feature modules) → Colab `L4` (`colab-ollama/qwen3-coder:30b`, ~1.54–1.94 CU/hr, \$0 Antigravity quota).
     - **Heavy 64K / ML / whole-repo refactors** → Colab `A100` (`colab-ollama/qwen3-coder:30b` / `devstral:24b`, stops `L4` first automatically).
   - For repos using `HANDOFF.md`, write clear target files and a verification command into `HANDOFF.md` before calling `smart_route_and_execute`.
3. **One-Line Transparency:**
   - Whenever you offload a task, briefly note the chosen tier and why in one line (e.g., *"Auto-routed to local `qwen3.5:4b` (\$0 quota, 0 CU)"* or *"Posture: CONSERVE — auto-routed to Colab `L4` `qwen3-coder:30b`"*).
4. **Mandatory Colab Cost Guardrail:**
   - Whenever a Colab GPU (`L4` or `A100`) was started during a sprint, always call `stop_colab_ollama()` (or pass `auto_stop_colab=True` for one-off tasks) as soon as the work finishes so idle Compute Units never burn.
