# Hybrid Antigravity + OpenCode + Colab GPU (`L4` ↔ `A100`) — Complete Rebuild, Architecture & Troubleshooting Reference

- **Generated:** `2026-12-20 04:23:43Z`
- **Source Repository:** `grainbelter/grainbelter-x402-extract-mcp`
- **Git Branch / Base Commit:** `feat/hybrid-antigravity-colab-workflow` (`561e703`)
- **Quality Gate:** Triad Start Collaboration Round 2 — **88/100 GO** (`27/27` pytest tests passing, live stdio MCP JSON-RPC verified `6/6` tools on `opencode-local-coder` + `ColabMCP 2.14.5`)
- **Primary Workstation Target:** `tim@TinyOffice` (Ubuntu / Zorin OS desktop, CPU-only host, Google AI Ultra plan with Colab Compute Units)
- **Canonical Cloud Mirrors:**
  - GitHub branch: `https://github.com/grainbelter/grainbelter-x402-extract-mcp/tree/feat/hybrid-antigravity-colab-workflow`
  - Google Drive Setup Folder (`TinyOffice-Colab-Hybrid-Setup`): `https://drive.google.com/drive/folders/1pVTzqxYLhoL6Kj_YoJrTdQbF5eE24DHU`
  - Google Docs Triad State (`[TRIAD-STATE] Hybrid Antigravity-OpenCode-Colab Router`): `https://docs.google.com/document/d/1TcrEeZqyqE0XTUSWElJZlpKkEHxgbxy4USH51SHuC3c/edit`

> **Purpose:** This single file contains **every complete, unabridged script, config template, global rule, workspace contract, desktop launcher, skill, and pytest suite** plus cold-rebuild instructions, daily operations commands, and the full troubleshooting playbook so the entire system can be rebuilt, audited, or debugged from scratch without external context.

---

## Table of Contents

1. [System Overview & 3-Tier Autonomous Routing Architecture](#1-system-overview--3-tier-autonomous-routing-architecture)
2. [Environment, Hardware & Port Map (`TinyOffice` vs. Cloud VM vs. Colab GPU)](#2-environment-hardware--port-map-tinyoffice-vs-cloud-vm-vs-colab-gpu)
3. [Complete Cold-Rebuild Playbook (GitHub, Google Drive, or Standalone File Extraction)](#3-complete-cold-rebuild-playbook-github-google-drive-or-standalone-file-extraction)
4. [Daily Operations, MCP Tool Reference & Verification Suite](#4-daily-operations-mcp-tool-reference--verification-suite)
5. [Exhaustive Troubleshooting Playbook (Real Issues & Proven Fixes)](#5-exhaustive-troubleshooting-playbook-real-issues--proven-fixes)
6. [Complete Verbatim Source Code & Configuration Templates](#6-complete-verbatim-source-code--configuration-templates)
7. [Open Hardening Watchlist (Non-Blocking Round 2 Follow-Ups)](#7-open-hardening-watchlist-non-blocking-round-2-follow-ups)

---

## 1. System Overview & 3-Tier Autonomous Routing Architecture

The hybrid workflow pairs **Google Antigravity** (as the Primary Architect running `Orchestrator: Gemini Neon (High)` planner + `Gemini Helium (High)` executor) with **OpenCode** backed by **three distinct Ollama endpoints** — two local CPU ports on `TinyOffice` and one on-demand SSH-tunneled Google Colab GPU (`L4` or `A100`) running at 64K context.

```mermaid
flowchart TD
    U["User Prompt in Antigravity Desktop<br/>(Software Engineering Layout)<br/>Orchestrator: Neon High + Helium High"] --> R["Global Rule: ~/.gemini/config/rules/auto-model-router.md<br/>Calls get_usage_and_budget() once per sprint"]
    R --> DEC{{"smart_route_and_execute()<br/>Task Complexity + Budget Posture"}}

    DEC -->|"architect (NORMAL / CONSERVE)"| AGY["Keep directly in Antigravity<br/>Architecture, security audits,<br/>cross-file debugging, final review"]
    DEC -->|"light (all postures)<br/>or Colab unauthenticated/low CU"| FAST["Tier 1 — Local Fast CPU (:11435)<br/>ollama-fast/qwen3.5:4b<br/>$0 Antigravity quota · 0 Colab CU"]
    FAST -.->|"fallback if :11435 offline"| LOCAL["Tier 1b — Local CPU (:11434)<br/>ollama/huihui_ai/qwen3.5-abliterated:9b<br/>or huihui_ai/qwen3-abliterated:30b"]
    DEC -->|"medium (unit tests, endpoints,<br/>refactors, feature modules)"| L4["Tier 2 — Colab L4 GPU (:11436)<br/>24 GB VRAM · ~1.54-1.94 CU/hr<br/>colab-ollama/qwen3-coder:30b<br/>(fallback: devstral:24b)"]
    DEC -->|"heavy (64K multi-file, ML)<br/>or OFFLOAD_ONLY (<15% quota)"| A100["Tier 3 — Colab A100 GPU (:11436)<br/>40 GB VRAM · ~5.30-7.00 CU/hr<br/>colab-ollama/qwen3-coder:30b<br/>(auto-falls back to L4 on capacity refusal)"]

    L4 --> STOP["stop_colab_ollama() / colab-gpu stop<br/>Kills SSH tunnel + terminates Colab VM"]
    A100 --> STOP
```

### Budget Posture & Routing Matrix

| Budget Posture | Trigger Condition | `light` Tasks | `medium` Tasks | `heavy` Tasks | `architect` Tasks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`NORMAL`** | Antigravity remaining quota ≥ 40% (or `agy` CLI absent) | Local `ollama-fast/qwen3.5:4b` (`:11435`) | Colab `L4` (`qwen3-coder:30b`, `:11436`) | Colab `A100` (`qwen3-coder:30b`, `:11436`; auto-retries `L4`) | Keep in Antigravity |
| **`CONSERVE`** | Antigravity remaining quota 15%–39% | Local `ollama-fast/qwen3.5:4b` (`:11435`) | Colab `L4` (`qwen3-coder:30b`, `:11436`) | Colab `A100` (`qwen3-coder:30b`, `:11436`; auto-retries `L4`) | Keep in Antigravity (offload all non-architect work) |
| **`OFFLOAD_ONLY`** | Antigravity remaining quota < 15% | Local `ollama-fast/qwen3.5:4b` (`:11435`) | Colab `L4` (`qwen3-coder:30b`, `:11436`) | Colab `A100` (`qwen3-coder:30b`, `:11436`; auto-retries `L4`) | Offload to Colab `A100` / `L4` (or local Ollama if Colab unavailable) |

- **Fail-Closed Auth Guard:** If Colab is unauthenticated (`authenticated=False`), `cu_balance` is unknown (`None`), or `cu_balance < 2.0`, `smart_route_and_execute` **never attempts to provision a billable VM** and automatically routes to local `ollama-fast/qwen3.5:4b` (`:11435`) or local `:11434`.
- **Fallback Chain Inside `delegate_to_opencode`:**
  - `colab-ollama/qwen3-coder:30b` → auto-pulls & retries `colab-ollama/devstral:24b` once.
  - `ollama-fast/qwen3.5:4b` → falls back once to `ollama/huihui_ai/qwen3.5-abliterated:9b`.
  - `ollama/<any>` → falls back once to `ollama-fast/qwen3.5:4b` (or `devstral:24b`).

---

## 2. Environment, Hardware & Port Map (`TinyOffice` vs. Cloud VM vs. Colab GPU)

### Environment Comparison

| Component | `tim@TinyOffice` (Primary Local Workstation) | Antigravity Cloud VM (`antigravity@devbox`) | Remote Google Colab GPU VM |
| :--- | :--- | :--- | :--- |
| **OS / User** | Ubuntu / Zorin OS (`HOME=/home/tim`) | Ubuntu 24.04.5 LTS (`HOME=/home/antigravity`) | Debian/Ubuntu Colab runtime (`/content`) |
| **GPU / Hardware** | **None (100% CPU)** — `nvidia-smi` absent | 4 vCPU, 15 GiB RAM, **No GPU** | `L4` (24 GB VRAM) / `A100` (40 GB VRAM) / `T4` (16 GB VRAM) |
| **Python / Package Tools** | Python 3.12.3, `uv`, `uvx`, `~/.gemini/mcp-venv` (FastMCP) | Python 3.12.16, `uv`, `uvx`, `~/.gemini/mcp-venv` (FastMCP 4.2.10) | Python 3.13 + Ollama binary installed on demand |
| **OpenCode CLI** | `~/.opencode/bin/opencode` (`v2.6.4`) | `~/.opencode/bin/opencode` (`v2.6.4`) | Runs locally on `TinyOffice`, talks over `:11436` tunnel |
| **Google Colab CLI** | `~/.local/bin/colab` (`0.8.2.dev10+`, OAuth2 signed in as `tdbaak@gmail.com`) | Installed (`colab`), unauthenticated in remote sandbox | Managed remotely via `colab exec` & `colab ssh --proxy-mode` |
| **Antigravity Desktop** | Software Engineering layout; **Orchestrator: Neon High (planner) + Helium High (executor)**; MCP config at `/home/tim/.gemini/config/mcp_config.json` | Cloud agent sandbox | N/A |

### Port Map (Strictly Non-Colliding on `127.0.0.1`)

| Port | Provider Name in `opencode.json` | Service / Owner | Models Available | Timeout (`opencode` / bridge) |
| :--- | :--- | :--- | :--- | :--- |
| **`127.0.0.1:11434`** | `ollama` | Local `systemd` `ollama.service` (`OLLAMA_CONTEXT_LENGTH=64000` drop-in override) | `huihui_ai/qwen3.5-abliterated:9b`, `huihui_ai/qwen3-abliterated:30b`, `llama3:latest` (plus `qwen3-coder:30b`, `devstral:24b` if pulled locally) | `300000 ms` (5m) / `330 s` |
| **`127.0.0.1:11435`** | `ollama-fast` | Existing secondary local Ollama instance on `TinyOffice` | `qwen3.5:4b`, `nomic-embed-text:latest` | `300000 ms` (5m) / `330 s` |
| **`127.0.0.1:11436`** | `colab-ollama` | SSH local port-forward (`-L 127.0.0.1:11436:127.0.0.1:11434`) to Colab GPU VM via `ProxyCommand colab ssh --proxy-mode -s <session>` | `qwen3-coder:30b` (17.28 GiB), `devstral:24b` (13.35 GiB) at 64K context | `300000 ms` (5m) / `330 s` |

> **Override Port:** You can change the Colab tunnel port via `export COLAB_OLLAMA_PORT=11437` if `:11436` is ever occupied (the bridge validates range `1024..65535` and defaults to `11436`).

### Colab GPU Tier & Compute Unit Economics

| GPU Tier | VRAM | Typical CU Rate | `--high-mem` Support | Recommended Use |
| :--- | :--- | :--- | :--- | :--- |
| **`T4`** | 15–16 GB | ~1.07–1.19 CU/hr | Supported (+19% CU burn) | Cheap prototyping / pipeline debugging only (too small for 30B at 64K) |
| **`L4`** *(default)* | 22.5–24 GB | ~1.54–1.94 CU/hr *(observed ~2.73/hr dynamic)* | Ignored by Colab | Routine OpenCode coding (`qwen3-coder:30b` or `devstral:24b` one at a time at 64K) |
| **`A100`** | 40 GB | ~5.30–7.00 CU/hr | Supported (+19% CU burn) | Heavy 64K multi-file KV cache, whole-repo refactors, ML/benchmarks, `OFFLOAD_ONLY` |
| **`G4` / `H100`** | Specialized | Higher | Ignored by Colab | Validated by bridge (`SUPPORTED_GPUS`), manual escalation only |

> **Critical Colab CLI Guardrail:** Unrecognized `--gpu` values silently fall back to `A100` in `google-colab-cli`. The bridge strictly validates `gpu` against `("T4", "L4", "A100", "G4", "H100")` and rejects anything else before invoking `colab`.

### File Locations Installed on `TinyOffice`

| Path | Purpose | Permissions |
| :--- | :--- | :--- |
| `~/.gemini/opencode_mcp_bridge.py` | FastMCP server (`opencode-local-coder`) | `0755` |
| `~/.gemini/colab_gpu_cli.py` | Standalone CLI module imported by `~/.local/bin/colab-gpu` | `0755` |
| `~/.gemini/mcp-venv/` | PEP 668–isolated Python virtualenv with `fastmcp` installed | `0755` |
| `~/.gemini/config/mcp_config.json` | Antigravity MCP registry (`opencode-local-coder`, `colab-mcp`, plus existing servers like `cua-driver`, `stitch`) | `0600` (original backed up to `.bak.orig`) |
| `~/.gemini/config/rules/auto-model-router.md` | Global `always_on` Antigravity autonomous routing rule | `0644` |
| `~/.gemini/colab_ollama_state.json` | Per-session tracked GPU, tunnel PID, port, auth mode, `stop_error` flag | `0600` (atomic writes) |
| `~/.gemini/colab_ollama_tunnel.log` | SSH tunnel stderr/stdout log | `0644` |
| `~/.config/opencode/opencode.json` | OpenCode provider config (`ollama`, `ollama-fast`, `colab-ollama`) | `0600` (original backed up to `.bak.orig`) |
| `~/.ssh/id_ed25519_colab` (+ `.pub`) | Dedicated passwordless ed25519 key for Colab SSH tunneling | `0600` / `0644` |
| `~/.local/bin/colab-gpu` | Executable CLI wrapper invoking `~/.gemini/mcp-venv/bin/python ~/.gemini/colab_gpu_cli.py` | `0755` |
| `~/.local/bin/colab-gpu-terminal` | Injection-safe taskbar terminal launcher | `0755` |
| `~/.local/share/applications/colab-gpu-terminal.desktop` | Pinnable GNOME/Zorin desktop entry (`Colab GPU Terminal`) | `0755` |
| `~/.gemini/offline_mode.py` + `~/.local/bin/agy-offline` | Offline Mode toggle: continue Antigravity projects on Colab/local Ollama (OpenCode) when Antigravity quota + AI credits are exhausted | `0755` |
| `~/.local/share/applications/agy-offline.desktop` (+ copy on Desktop) | `Antigravity Offline Mode` toggle icon (`agy-offline toggle`) | `0755` |
| `~/.gemini/offline_mode.json` | Offline Mode state (enabled, model, target, port, ui, workdir, prev_model) read by the widget | `0600` (atomic writes) |
| `~/.local/opt/opencode-desktop/` + `~/.local/bin/opencode-desktop` | **OpenCode Desktop** GUI (official AppImage extracted without sudo/FUSE; launcher prepends `~/.opencode/bin` to `PATH`). Re-download with `OPENCODE_DESKTOP_UPDATE=1 bash scripts/setup_tinyoffice.sh` | `0755` |
| `~/.local/share/applications/ai.opencode.desktop.desktop` | App Menu entry *OpenCode* (`StartupWMClass=ai.opencode.desktop`) | `0644` |
| `~/.config/opencode/opencode.json` (`"model"` key) | OpenCode default model, set by `agy-offline on` (GUI/web) and restored by `agy-offline off` only if unchanged | `0600` (atomic writes) |
| `~/.gemini/offline_kickoff.log` / `~/.gemini/opencode_desktop.log` | Logs of the pre-seeded `Offline Mode · <project>` session and the Desktop app | user |
| `/etc/systemd/system/ollama.service.d/override.conf` | Systemd drop-in enforcing `OLLAMA_CONTEXT_LENGTH=64000` (fallback: `~/.config/autostart/ollama.desktop`) | `0644` |

---

## 3. Complete Cold-Rebuild Playbook (GitHub, Google Drive, or Standalone File Extraction)

### Option A — Fastest Rebuild from GitHub (Ubuntu / Zorin OS)

```bash
rm -rf /tmp/tinyoffice-setup && \
git clone -b feat/hybrid-antigravity-colab-workflow \
  https://github.com/grainbelter/grainbelter-x402-extract-mcp.git /tmp/tinyoffice-setup && \
bash /tmp/tinyoffice-setup/scripts/setup_tinyoffice.sh && \
source ~/.bashrc
```

### Option B — Offline / Google Drive Tarball Rebuild

1. Download `tinyoffice-colab-hybrid-setup.tar.gz` from Google Drive folder `TinyOffice-Colab-Hybrid-Setup` (`https://drive.google.com/drive/folders/1pVTzqxYLhoL6Kj_YoJrTdQbF5eE24DHU`).
2. Extract and run the idempotent installer:

```bash
mkdir -p ~/tinyoffice-hybrid && \
tar -xzf ~/Downloads/tinyoffice-colab-hybrid-setup.tar.gz -C ~/tinyoffice-hybrid && \
bash ~/tinyoffice-hybrid/scripts/setup_tinyoffice.sh && \
source ~/.bashrc
```

### Option C — Zero-Dependency Rebuild Using ONLY This Reference File

If neither GitHub nor the tarball is available, save this Markdown file as `HYBRID_COLAB_REBUILD_REFERENCE.md` in an empty folder and run this built-in extractor to recreate all 10 repository files byte-for-byte, then run `scripts/setup_tinyoffice.sh`:

```bash
python3 - <<'PY'
import re, pathlib
src = pathlib.Path("HYBRID_COLAB_REBUILD_REFERENCE.md").read_text(encoding="utf-8")
pattern = re.compile(
    r"<!-- BEGIN FILE: ([^ ]+) -->\n(`{3,})[^\n]*\n(.*?)\n\2\n<!-- END FILE: \1 -->",
    re.DOTALL,
)
count = 0
for rel_path, _fence, body in pattern.findall(src):
    dest = pathlib.Path(rel_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(body + "\n", encoding="utf-8")
    if rel_path.endswith((".sh", ".py")) and rel_path.startswith("scripts/"):
        dest.chmod(0o755)
    print(f"Extracted {rel_path} ({len(body.splitlines())} lines)")
    count += 1
print(f"Done: extracted {count} files.")
PY
bash scripts/setup_tinyoffice.sh && source ~/.bashrc
```

### Post-Install Activation Checklist (Run Once on `TinyOffice`)

1. **Authenticate Google Colab CLI (choose one):**
   - **Desktop Interactive OAuth2 (recommended on `TinyOffice`):**
     ```bash
     colab-gpu auth
     ```
   - **Headless / ADC Alternative (no browser/keyring prompt, recommended for servers):**
     ```bash
     sudo snap install google-cloud-cli --classic   # only if gcloud not installed
     gcloud auth application-default login \
       --scopes=openid,https://www.googleapis.com/auth/cloud-platform,https://www.googleapis.com/auth/userinfo.email,https://www.googleapis.com/auth/colaboratory
     export COLAB_GPU_AUTH=adc
     colab --auth=adc whoami
     ```
2. **Pin "Colab GPU Terminal" to the GNOME / Zorin Taskbar (optional):**
   ```bash
   FAVS=$(gsettings get org.gnome.shell favorite-apps)
   echo "$FAVS" | grep -q 'colab-gpu-terminal.desktop' || \
     gsettings set org.gnome.shell favorite-apps "$(python3 -c '
import ast, re, sys
raw = re.sub(r"^@as\s+", "", sys.argv[1].strip())
favs = list(ast.literal_eval(raw))
if "colab-gpu-terminal.desktop" not in favs:
    favs.append("colab-gpu-terminal.desktop")
print(favs)
' "$FAVS")"
   ```
   *(Or open App Menu → search **Colab GPU Terminal** → right-click → **Pin to Dash / Taskbar**.)*
3. **Activate MCP Servers & Orchestrator in Antigravity Desktop:**
   - Ensure Antigravity is in **Software Engineering** layout (not Knowledge Work).
   - **Fully quit (`Ctrl+Q`) and relaunch** Antigravity Desktop (clicking Restart on existing MCP servers only restarts already-loaded servers; a full relaunch picks up new entries added externally to `~/.gemini/config/mcp_config.json`).
   - Confirm both `opencode-local-coder` (6 tools) and `colab-mcp` appear in the MCP panel.
   - Recommended Orchestrator configuration: **Gemini Neon (High)** for Planner + **Gemini Helium (High)** for Executor.

### Platform Notes (macOS & Windows 11)

- **Ubuntu / Zorin OS / Debian Linux:** Fully automated via `scripts/setup_tinyoffice.sh` (requires Python `>= 3.12`, `git`, `curl`, `ssh`).
- **Windows 11:** Run inside **WSL2 (Ubuntu 24.04)** with `scripts/setup_tinyoffice.sh`, OR if using native Windows Ollama:
  ```powershell
  [Environment]::SetEnvironmentVariable("OLLAMA_CONTEXT_LENGTH", "64000", "User")
  ```
  Then restart the Ollama desktop app and confirm it is enabled in Windows Startup.
- **macOS:** Manual setup required (no `systemd` / `.desktop` files): install `uv`, `opencode`, `google-colab-cli`, create `~/.gemini/mcp-venv` with `fastmcp`, set `launchctl setenv OLLAMA_CONTEXT_LENGTH 64000`, copy `scripts/opencode_mcp_bridge.py` + `scripts/colab_gpu_cli.py` into `~/.gemini/`, and merge `~/.config/opencode/opencode.json` and `~/.gemini/config/mcp_config.json` from Section 6.

---

## 4. Daily Operations, MCP Tool Reference & Verification Suite

### `colab-gpu` CLI Quick Reference

| Command | Action |
| :--- | :--- |
| `colab-gpu banner` | Print live GPU status, tunnel state, Colab & local Ollama APIs, and command menu |
| `colab-gpu auth` | Interactive Google Colab OAuth2 login (`colab whoami`, requires TTY) |
| `colab-gpu budget` | Show Antigravity quota posture (`NORMAL` / `CONSERVE` / `OFFLOAD_ONLY`), Colab CU balance, active GPU, and `:11434` / `:11435` / `:11436` health |
| `colab-gpu status` | Inspect tracked session state, tunnel PID liveness, Colab & local models, live `colab status`, and `colab usage` |
| `colab-gpu l4` | Start or reuse `L4` (24 GB VRAM) + Ollama 64K + SSH tunnel on `:11436` + pull `qwen3-coder:30b` |
| `colab-gpu l4 --models` | Start `L4` + Ollama 64K + tunnel **without** pulling models immediately (fast smoke test) |
| `colab-gpu a100` | Stop mismatched GPU (`L4`/`T4`) first, wait 3s, provision `A100` (40 GB VRAM) + Ollama 64K + tunnel |
| `colab-gpu a100 --high-mem` | Same with high-RAM shape (+19% CU burn — only when strictly needed) |
| `colab-gpu t4` | Cheap prototyping GPU (`T4`, 16 GB VRAM); supports `--high-mem` |
| `colab-gpu drive` | Interactive `colab drivemount` (requires TTY). **Important:** Drive mounts are per-VM; immediately re-run `colab-gpu l4` (or `a100`) on that same VM so Ollama restarts with `OLLAMA_MODELS=/content/drive/MyDrive/ollama_models` |
| `colab-gpu ssh` | Open interactive shell inside the running Colab GPU VM (requires TTY) |
| `colab-gpu stop` | Kill verified SSH tunnel process group and run `colab stop -s ollama-coder` (**halts CU billing immediately**) |

> Global flags (must precede subcommand): `colab-gpu --auth adc --session my-sess l4`

### All 6 MCP Tools Exposed by `opencode-local-coder`

1. **`get_usage_and_budget(session="ollama-coder", auth_mode="oauth2")`**
   - Polls `agy usage --json` (optional; defaults posture to `NORMAL` if `agy` CLI is absent), `colab usage` (auth status + CU balance + active assignments), live `colab status`, and `:11434` / `:11435` / `:11436` reachability.
2. **`smart_route_and_execute(task, workspace_dir, complexity="auto", dry_run=False, auto_stop_colab=False, session="ollama-coder", auth_mode="oauth2")`**
   - Classifies task (`light` / `medium` / `heavy` / `architect`) + budget posture (`NORMAL` / `CONSERVE` / `OFFLOAD_ONLY`), selects optimal tier, executes via OpenCode, auto-retries `A100` → `L4` on capacity refusal, and honors `auto_stop_colab=True` in `try/finally` (only tears down a VM newly provisioned by that call; reused sessions stay up until explicitly stopped).
3. **`delegate_to_opencode(task, workspace_dir, model="colab-ollama/qwen3-coder:30b", gpu=None, auth_mode="oauth2", session="ollama-coder", auto_cleanup_on_failure=True)`**
   - Validates `workspace_dir`, `model`, `session`, `auth_mode`, and confirms `opencode` exists *before* provisioning any billable Colab VM. Runs `opencode run -m <model>` (`330s` default timeout, override via `OPENCODE_RUN_TIMEOUT_SECONDS`), auto-pulls `devstral:24b` on Colab fallback, and falls back once automatically.
4. **`ensure_colab_ollama(gpu="L4", session="ollama-coder", pull_models=None, high_mem=False, auth_mode="oauth2", auto_cleanup_on_failure=True)`**
   - Provisions or switches `L4` ↔ `A100` on `:11436`, inspects live `colab status`, stops mismatched GPUs before allocating, detects `/content/drive/MyDrive` cache mounts (restarting Ollama if cache path changed), opens hardened SSH tunnel (`ExitOnForwardFailure=yes`, `BatchMode=yes`, `IdentitiesOnly=yes`, `StrictHostKeyChecking=accept-new`), and rolls back newly provisioned VMs on bootstrap/tunnel failure or `colab new` timeout.
5. **`colab_ollama_status(session="ollama-coder", auth_mode="oauth2")`**
   - Reports per-session tracked state, verified tunnel PID liveness, `:11436` / `:11434` / `:11435` API reachability & models, live GPU hardware, and `colab usage`.
6. **`stop_colab_ollama(session="ollama-coder", auth_mode="oauth2")`**
   - Terminates verified tunnel process group (`os.killpg`) and calls `colab stop -s <session>`. Retains state with `stop_error` if `colab stop` fails so potential CU burn stays visible in banner/status.

### Verification Commands (Run After Any Edit or Rebuild)

```bash
# 1. Syntax & shell lint checks
python3 -m py_compile scripts/opencode_mcp_bridge.py scripts/colab_gpu_cli.py
bash -n scripts/setup_tinyoffice.sh

# 2. Validate JSON configs & permissions (must be 0600)
python3 -m json.tool ~/.config/opencode/opencode.json > /dev/null
python3 -m json.tool ~/.gemini/config/mcp_config.json > /dev/null
stat -c '%a %n' ~/.config/opencode/opencode.json ~/.gemini/config/mcp_config.json

# 3. Verify Ollama 64K auto-start (Linux systemd)
systemctl show ollama --property=Environment

# 4. Run full 27-test pytest suite
pytest -v tests/test_hybrid_colab_workflow.py

# 5. Live stdio MCP JSON-RPC smoke test (must list all 6 tools)
~/.gemini/mcp-venv/bin/python - <<'PY'
import json, subprocess
from pathlib import Path
proc = subprocess.Popen(
    [str(Path.home() / ".gemini/mcp-venv/bin/python"), str(Path.home() / ".gemini/opencode_mcp_bridge.py")],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
)
for msg in [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1.0"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
]:
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
for _ in range(2):
    line = proc.stdout.readline().strip()
    data = json.loads(line)
    if data.get("id") == 2:
        names = [t["name"] for t in data["result"]["tools"]]
        print("Verified MCP tools:", names)
        assert len(names) == 6
proc.terminate()
PY

# 6. Live local fast-tier smoke test on TinyOffice ($0 quota, 0 CU)
opencode run -m ollama-fast/qwen3.5:4b "Reply with OK and the model name."

# 7. Live Colab L4 smoke test + immediate CU teardown
colab-gpu l4 --models && colab-gpu status && colab-gpu stop
```

---

## 5. Exhaustive Troubleshooting Playbook (Real Issues & Proven Fixes)

| # | Symptom / Exact Error | Root Cause | Proven Fix |
| :- | :--- | :--- | :--- |
| 1 | `ExitOnForwardFailure=yes` / port `11434` or `11435` already in use; `colab_ollama_models` showed local `qwen3.5:4b` instead of Colab | `TinyOffice` already runs local Ollama on `:11434` (`9b`/`30b`/`llama3`) AND a second Ollama instance on `:11435` (`qwen3.5:4b`, `nomic-embed-text`). | Colab tunnel permanently moved to dedicated **`:11436`** (`COLAB_OLLAMA_PORT=11436`). Verify with `ss -tlnp \| grep 1143`. |
| 2 | `[colab] Allocation refused (precondition failed)` when switching `L4` → `A100` | An active `L4` session was still assigned in Colab (especially if `STATE_FILE` was empty or stale), hitting the concurrent-assignment limit. | Bridge now always runs `_detect_live_session()` via live `colab status -s <session>`, stops mismatched GPUs *before* calling `colab new`, aborts if stop fails, and waits 3s. If stuck manually: run `colab sessions` and `colab stop -s <name>`. |
| 3 | `[colab] Timed out after 180s` on `colab new --gpu A100` | Temporary Colab A100 capacity contention or slow VM allocation. | Bridge automatically runs rollback cleanup on `colab new` timeout (preventing silent late-allocating orphan VMs), and `smart_route_and_execute` retries once on `L4`. Run `colab sessions` to verify no orphan VM remains. |
| 4 | `CalledProcessError: curl -fsSL https://ollama.com/install.sh \| sh returned non-zero exit status 1` on Colab VM | Minimal Colab VM images occasionally lack `zstd` or `pciutils` required by Ollama's installer, and stderr was previously hidden. | Bridge now checks and `apt-get install -y -qq zstd pciutils` before installing Ollama, and surfaces captured stdout+stderr tail on any failure. |
| 5 | `Timed out waiting for response headers` on `ollama/huihui_ai/qwen3.5-abliterated:9b` | `TinyOffice` has **no NVIDIA GPU** (`ollama ps` showed `100% CPU`); 9B/30B prompt prefill on CPU exceeded OpenCode's default header timeout. | Set `"timeout": 300000` (5m) on every provider in `~/.config/opencode/opencode.json`, aligned bridge `RUN_TIMEOUT_SECONDS=330`, and routed lightweight/offline tasks to `ollama-fast/qwen3.5:4b` (`:11435`), which responded cleanly on CPU. |
| 6 | `opencode-local-coder` and `colab-mcp` missing from Antigravity's Installed MCP list after clicking "Restart" | Clicking Restart only restarts previously loaded servers (e.g. `cua-driver`, `stitch`), OR Antigravity is in Knowledge Work layout instead of Software Engineering. | Confirm `~/.gemini/config/mcp_config.json` is valid JSON, ensure **Software Engineering** layout is active, then **fully quit (`Ctrl+Q`) and relaunch** Antigravity Desktop. |
| 7 | `sudo snap install google-cloud-cli` fails with *"published using classic confinement"* | `google-cloud-cli` snap requires `--classic` flag. | Either run `sudo snap install google-cloud-cli --classic` (only needed for `--auth=adc`), OR skip `gcloud` completely on desktop Linux and use `colab-gpu auth` (OAuth2). |
| 8 | `colab-gpu auth` / `ssh` / `drive` hangs or fails when called by an agent | `google-colab-cli` interactive commands require a real TTY. | `colab_gpu_cli.py` now checks `sys.stdin.isatty()` and exits `2` immediately in non-interactive shells. Always run `colab-gpu auth` / `drive` / `ssh` in your local desktop terminal. |
| 9 | Banner warns `STOP FAILED — MAY STILL BE BILLING!` | `colab stop -s <session>` exited non-zero (network drop or API error). | State is intentionally preserved so billing risk stays visible. Run `colab sessions` and `colab stop -s <name>` manually until `Active assignments: 0` in `colab usage`. |
| 10 | Ollama on Colab re-downloads `qwen3-coder:30b` after `colab-gpu drive` | Google Drive mounts are per-VM and Ollama had already started with `OLLAMA_MODELS=/content/ollama_models`. | After running `colab-gpu drive` in an interactive terminal, immediately re-run `colab-gpu l4` (or `a100`) on that **same VM** — `_bootstrap_ollama` detects `/content/drive/MyDrive`, restarts Ollama with `OLLAMA_MODELS=/content/drive/MyDrive/ollama_models`, and caches weights across future sessions. |
| 11 | `opencode: command not found` inside non-interactive SSH or MCP calls | Ubuntu's `~/.bashrc` exits early for non-interactive shells. | `setup_tinyoffice.sh` appends `PATH` + `OLLAMA_CONTEXT_LENGTH=64000` to **both** `~/.bashrc` and `~/.profile`, and `opencode_mcp_bridge.py` explicitly searches `~/.opencode/bin` and `~/.local/bin` via `_resolve_opencode_binary()`. |
| 12 | `Colab GPU Terminal` taskbar icon failed to launch after `/tmp/tinyoffice-setup` was deleted | Early versions pointed the launcher to the `/tmp` clone directory. | Fixed in `setup_tinyoffice.sh`: copies `colab_gpu_cli.py` into `~/.gemini/colab_gpu_cli.py` and guards `/tmp/*` / `/var/tmp/*` `WORKDIR` back to `$HOME`. |
| 13 | Headless host keyring errors on `colab` OAuth2 | `setup_tinyoffice.sh` intentionally does **not** install `keyrings.alt` (`PlaintextKeyring`) to avoid silently writing plaintext OAuth tokens to disk. | On desktop Linux, unlock GNOME Keyring / SecretService. On headless servers, use `--auth=adc` (`gcloud auth application-default login` + `export COLAB_GPU_AUTH=adc`). |
| 14 | Antigravity App stops with *"Error: individual quota reached — please upgrade / top up"* | Plan quota (and AI credits, if overages are enabled) exhausted. The App chat cannot be pointed at Ollama/Colab: App BYOK accepts **Gemini API keys only**, and CLI `customModelsConfig` only works with `modelProvider: gemini` + `GEMINI_API_KEY`. | First enable **Settings → Models → Enable AI credit overages** to spend AI credits. When those are also gone, double-click the lower-right widget (or right-click → *Offline Mode (Local/Colab)*, desktop icon *Antigravity Offline Mode*, or `agy-offline on [--colab l4]`). It opens the OpenCode Desktop GUI (web UI / terminal fallback) on the project with the best reachable model (Colab `:11436` → `:11435` → `:11434`); widget shows `OFFLINE <model>`. Run `agy-offline off` once quota resets. |
| 15 | Offline Mode TUI ignores the auto-picked model | `OPENCODE_CONFIG_CONTENT` is ignored by OpenCode's shared background service. | `offline_mode.py` launches `opencode --standalone` (private server) so the inline `{"model": ...}` override is honored (verified with `opencode debug config --standalone`). GUI/web modes instead set `"model"` in `~/.config/opencode/opencode.json` and run `opencode reload`. |
| 16 | OpenCode Desktop window never appears; `~/.gemini/opencode_desktop.log` shows *no GPU adapter* | The Desktop GUI renders through Vulkan and no Vulkan driver (ICD) is installed. | `sudo apt-get install -y mesa-vulkan-drivers` (integrated Intel/AMD graphics or software lavapipe). Meanwhile `agy-offline` detects the non-zero exit within 5 s and opens the OpenCode **web UI** in the browser (one-time `opencode pair` link, never printed); force with `agy-offline on --ui web` or `--ui tui`. |
| 17 | `opencode run` / MCP delegation suddenly opens a window or fails after installing OpenCode Desktop | The Desktop **`.deb`** installs the GUI as `/usr/bin/opencode`, shadowing the CLI. | Do not install the `.deb`; `setup_tinyoffice.sh` uses the extracted AppImage. If already installed: find its package with `dpkg -S /usr/bin/opencode` and `sudo apt-get remove <that package>` (or ensure `~/.opencode/bin` precedes `/usr/bin` in `PATH`). `offline_mode.py` always prefers `~/.opencode/bin/opencode`. |
| 18 | Offline session not visible in OpenCode Desktop | The GUI has no deep link to open a folder; the session is pre-seeded by a detached `opencode run --title "Offline Mode · <project>"` in the project directory. | Check `~/.gemini/offline_kickoff.log` (model reachable?). Otherwise use **Open project** in the GUI and pick the folder; the default model is already set. |

---

## 6. Complete Verbatim Source Code & Configuration Templates

Every file below is embedded **100% verbatim** from commit `561e703` on branch `feat/hybrid-antigravity-colab-workflow` (zero lines omitted). HTML markers (`<!-- BEGIN FILE: ... -->` / `<!-- END FILE: ... -->`) wrap the 10 repository files so they can also be extracted programmatically using the script in Section 3.


### 6.1 Installer Script (`scripts/setup_tinyoffice.sh`)

- **Repository Path:** `scripts/setup_tinyoffice.sh`
- **Installed / Runtime Location:** Run directly from repo/tarball (`bash scripts/setup_tinyoffice.sh`)
- **Size:** `656` lines (`26,697` bytes)

<!-- BEGIN FILE: scripts/setup_tinyoffice.sh -->
```bash
#!/usr/bin/env bash
# =============================================================================
# One-Command Hybrid Antigravity + OpenCode + Ollama 64K + Colab GPU Installer
# Target: Ubuntu / Zorin OS (Linux desktop, e.g. tim@TinyOffice)
# Safe & idempotent: preserves original backups (*.bak.orig) and merges JSON.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
HOME_DIR="${HOME:?HOME is not set}"
MCP_VENV="$HOME_DIR/.gemini/mcp-venv"
MCP_PYTHON="$MCP_VENV/bin/python"
BRIDGE_DST="$HOME_DIR/.gemini/opencode_mcp_bridge.py"
COLAB_GPU_BIN="$HOME_DIR/.local/bin/colab-gpu"
TERMINAL_LAUNCHER="$HOME_DIR/.local/bin/colab-gpu-terminal"
DESKTOP_APP="$HOME_DIR/.local/share/applications/colab-gpu-terminal.desktop"
OPENCODE_CFG="$HOME_DIR/.config/opencode/opencode.json"
ANTIGRAVITY_MCP_CFG="$HOME_DIR/.gemini/config/mcp_config.json"
LEGACY_MCP_CFG="$HOME_DIR/.gemini/antigravity/mcp_config.json"
ROUTER_RULE_DST="$HOME_DIR/.gemini/config/rules/auto-model-router.md"
HOOK_SCRIPT_DST="$HOME_DIR/.gemini/router_telemetry_hook.py"
ANTIGRAVITY_HOOKS_CFG="$HOME_DIR/.gemini/config/hooks.json"
HUD_SCRIPT_DST="$HOME_DIR/.gemini/router_hud_overlay.py"
HUD_BIN="$HOME_DIR/.local/bin/model-router-hud"
HUD_AUTOSTART="$HOME_DIR/.config/autostart/model-router-hud.desktop"
OFFLINE_SCRIPT_DST="$HOME_DIR/.gemini/offline_mode.py"
OFFLINE_BIN="$HOME_DIR/.local/bin/agy-offline"
OFFLINE_DESKTOP="$HOME_DIR/.local/share/applications/agy-offline.desktop"

log()  { printf '\n\033[1;34m[setup]\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32m[OK]\033[0m %s\n' "$*"; }
warn() { printf '  \033[1;33m[WARN]\033[0m %s\n' "$*"; }

backup_once() {
  local target="$1"
  if [[ -f "$target" && ! -f "${target}.bak.orig" ]]; then
    cp "$target" "${target}.bak.orig"
    chmod 600 "${target}.bak.orig"
    ok "Preserved original backup -> ${target}.bak.orig"
  fi
}

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: setup_tinyoffice.sh targets Linux (Ubuntu / Zorin OS). On macOS, install uv, opencode, and google-colab-cli manually (note: google-colab-cli supports Linux and macOS, not native Windows)." >&2
  exit 1
fi

log "1/8 Checking system prerequisites (python3 >= 3.12, git, curl, ssh)..."
for cmd in python3 git curl ssh ssh-keygen; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: Required command '$cmd' not found. Install it with: sudo apt-get install -y $cmd" >&2
    exit 1
  fi
done
python3 - <<'PY'
import sys
if sys.version_info < (3, 12):
    raise SystemExit(f"ERROR: Python 3.12+ is required (found {sys.version.split()[0]}).")
print(f"  [OK] Python {sys.version.split()[0]}")
PY

export PATH="$HOME_DIR/.local/bin:$HOME_DIR/.opencode/bin:$PATH"

log "2/8 Ensuring uv / uvx, OpenCode, and google-colab-cli are installed..."
if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME_DIR/.local/bin:$PATH"
fi
UV_BIN="$(command -v uv)"
UVX_BIN="$(command -v uvx)"
ok "uv: $UV_BIN ($(uv --version))"
ok "uvx: $UVX_BIN"

if ! command -v opencode >/dev/null 2>&1; then
  curl -fsSL https://opencode.ai/install | bash
  export PATH="$HOME_DIR/.opencode/bin:$PATH"
fi
ok "opencode: $(command -v opencode) ($(opencode --version 2>/dev/null || echo installed))"

if ! command -v colab >/dev/null 2>&1 || [[ "${COLAB_CLI_FORCE_UPDATE:-0}" == "1" ]]; then
  uv tool install --force git+https://github.com/googlecolab/google-colab-cli
fi
COLAB_BIN="$(command -v colab)"
ok "colab: $COLAB_BIN ($(colab version 2>/dev/null || echo installed))"
ok "Tip: On headless Linux without SecretService/KWallet, prefer 'colab --auth=adc' (gcloud ADC) rather than plaintext keyring backends."

log "3/8 Creating isolated FastMCP Python environment at $MCP_VENV (PEP 668 safe)..."
mkdir -p "$HOME_DIR/.gemini" "$HOME_DIR/.local/bin"
if [[ ! -x "$MCP_PYTHON" ]]; then
  "$UV_BIN" venv "$MCP_VENV" --python python3
fi
"$UV_BIN" pip install --python "$MCP_PYTHON" --upgrade fastmcp
ok "fastmcp installed in $MCP_PYTHON"

log "4/8 Configuring Ollama 64K context auto-start (OLLAMA_CONTEXT_LENGTH=64000)..."
append_if_missing() {
  local file="$1"
  local marker="$2"
  local block="$3"
  touch "$file"
  if ! grep -Fq "$marker" "$file"; then
    printf '\n%s\n' "$block" >> "$file"
  fi
}

PATH_BLOCK='# Hybrid Antigravity + OpenCode + Colab GPU workflow
export PATH="$HOME/.local/bin:$HOME/.opencode/bin:$PATH"
export OLLAMA_CONTEXT_LENGTH=64000'

append_if_missing "$HOME_DIR/.bashrc" "OLLAMA_CONTEXT_LENGTH=64000" "$PATH_BLOCK"
append_if_missing "$HOME_DIR/.profile" "OLLAMA_CONTEXT_LENGTH=64000" "$PATH_BLOCK"

if systemctl list-unit-files 2>/dev/null | grep -q '^ollama\.service'; then
  log "Detected systemd ollama.service — updating drop-in override (may prompt for sudo)..."
  if sudo mkdir -p /etc/systemd/system/ollama.service.d && \
     printf '[Service]\nEnvironment="OLLAMA_CONTEXT_LENGTH=64000"\n' | sudo tee /etc/systemd/system/ollama.service.d/override.conf >/dev/null && \
     sudo systemctl daemon-reload && \
     sudo systemctl enable ollama && \
     { if systemctl is-active --quiet ollama; then sudo systemctl restart ollama; else sudo systemctl start ollama; fi; }; then
    ok "Configured /etc/systemd/system/ollama.service.d/override.conf and reloaded/restarted ollama.service"
  else
    warn "Could not update systemd ollama.service (sudo skipped/failed); shell exports still configured."
  fi
else
  mkdir -p "$HOME_DIR/.config/autostart"
  cat > "$HOME_DIR/.config/autostart/ollama.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Ollama Server (64K Context)
Comment=Auto-start local Ollama server with a 64K context window
Exec=env OLLAMA_CONTEXT_LENGTH=64000 ollama serve
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
  ok "ollama.service not found; wrote ~/.config/autostart/ollama.desktop + shell exports"
fi

log "5/8 Merging OpenCode local/tunneled Ollama 64K config ($OPENCODE_CFG)..."
mkdir -p "$(dirname "$OPENCODE_CFG")"
backup_once "$OPENCODE_CFG"
"$MCP_PYTHON" - "$OPENCODE_CFG" <<'PY'
import json, os, sys
from pathlib import Path

path = Path(sys.argv[1])
cfg = {}
if path.is_file():
    raw_text = path.read_text(encoding="utf-8")
    if raw_text.strip():
        try:
            cfg = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise SystemExit(
                f"ERROR: Existing {path} is not valid JSON ({exc}). "
                "Refusing to overwrite; fix or move the file and re-run setup_tinyoffice.sh."
            )
    if not isinstance(cfg, dict):
        raise SystemExit(f"ERROR: Existing {path} must contain a JSON object at top level.")

cfg.setdefault("$schema", "https://opencode.ai/config.json")
# Default to Colab GPU qwen3-coder:30b (:11436); bridge auto-routes to ollama-fast/qwen3.5:4b (:11435) when Colab is off
cfg["model"] = "colab-ollama/qwen3-coder:30b"
providers = cfg.setdefault("provider", {})
if not isinstance(providers, dict):
    raise SystemExit(f"ERROR: 'provider' field in {path} must be a JSON object.")

def upsert_provider(name: str, display: str, base_url: str, models: dict) -> None:
    entry = providers.get(name, {})
    if not isinstance(entry, dict):
        entry = {}
    entry["npm"] = "@ai-sdk/openai-compatible"
    entry["name"] = display
    opts = entry.get("options", {})
    if not isinstance(opts, dict):
        opts = {}
    opts["baseURL"] = base_url
    opts["timeout"] = 300000
    entry["options"] = opts
    existing_models = entry.get("models", {})
    if not isinstance(existing_models, dict):
        existing_models = {}
    existing_models.update(models)
    entry["models"] = existing_models
    providers[name] = entry

upsert_provider(
    "ollama",
    "Ollama (Local CPU :11434)",
    "http://127.0.0.1:11434/v1",
    {
        "huihui_ai/qwen3-abliterated:30b": {
            "name": "Qwen3 30B (Local :11434)",
            "limit": {"context": 64000, "output": 16384},
        },
        "huihui_ai/qwen3.5-abliterated:9b": {
            "name": "Qwen3.5 9B (Local :11434)",
            "limit": {"context": 64000, "output": 16384},
        },
        "qwen3-coder:30b": {
            "name": "Qwen3 Coder 30B (Local :11434)",
            "limit": {"context": 64000, "output": 16384},
        },
        "devstral:24b": {
            "name": "Devstral 24B (Local :11434)",
            "limit": {"context": 64000, "output": 16384},
        },
    },
)
upsert_provider(
    "ollama-fast",
    "Ollama Fast (Local CPU :11435)",
    "http://127.0.0.1:11435/v1",
    {
        "qwen3.5:4b": {
            "name": "Qwen3.5 4B (Local CPU Fast :11435)",
            "limit": {"context": 64000, "output": 8192},
        },
    },
)
upsert_provider(
    "colab-ollama",
    "Ollama (Colab GPU :11436)",
    "http://127.0.0.1:11436/v1",
    {
        "qwen3-coder:30b": {
            "name": "Qwen3 Coder 30B (Colab GPU 64K)",
            "limit": {"context": 64000, "output": 16384},
        },
        "devstral:24b": {
            "name": "Devstral 24B (Colab GPU 64K)",
            "limit": {"context": 64000, "output": 16384},
        },
    },
)
path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
os.chmod(path, 0o600)
PY
"$MCP_PYTHON" -m json.tool "$OPENCODE_CFG" >/dev/null
ok "Validated $OPENCODE_CFG (mode 600)"

log "6/8 Installing MCP bridge, dedicated Colab SSH key, and colab-gpu CLI..."
cp "$SCRIPT_DIR/opencode_mcp_bridge.py" "$BRIDGE_DST"
chmod +x "$BRIDGE_DST"
"$MCP_PYTHON" -m py_compile "$BRIDGE_DST"
ok "Installed & verified $BRIDGE_DST"

rm -f "$HOME_DIR/.gemini/router_monitor_panel.html"

if [[ -f "$SCRIPT_DIR/router_telemetry_hook.py" ]]; then
  cp "$SCRIPT_DIR/router_telemetry_hook.py" "$HOOK_SCRIPT_DST"
  chmod +x "$HOOK_SCRIPT_DST"
  "$MCP_PYTHON" -m py_compile "$HOOK_SCRIPT_DST"
  ok "Installed & verified Antigravity telemetry hook -> $HOOK_SCRIPT_DST"
fi

if [[ -f "$SCRIPT_DIR/router_hud_overlay.py" ]]; then
  cp "$SCRIPT_DIR/router_hud_overlay.py" "$HUD_SCRIPT_DST"
  chmod +x "$HUD_SCRIPT_DST"
  "$MCP_PYTHON" -m py_compile "$HUD_SCRIPT_DST"
  SYS_PY="/usr/bin/python3"
  [[ -x "$SYS_PY" ]] || SYS_PY="$(command -v python3)"
  {
    printf '#!/usr/bin/env bash\n'
    printf 'exec %q %q "$@"\n' "$SYS_PY" "$HUD_SCRIPT_DST"
  } > "$HUD_BIN"
  chmod +x "$HUD_BIN"
  mkdir -p "$(dirname "$HUD_AUTOSTART")"
  cat > "$HUD_AUTOSTART" <<EOF
[Desktop Entry]
Type=Application
Name=Model Router HUD
Comment=Always-on lower-right widget (above date/time) showing Antigravity / Colab / Local model routing
Exec=$HUD_BIN
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
  ok "Installed always-on lower-right widget -> $HUD_BIN (+ autostart $HUD_AUTOSTART)"
  if [[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]]; then
    nohup "$HUD_BIN" >/dev/null 2>&1 </dev/null &
    disown || true
    ok "Started always-on Model Router widget in lower-right corner (above date/time)"
  fi
fi

# OpenCode Desktop: familiar GUI (sessions sidebar, chat, diffs, file tree, built-in
# browser) used by Offline Mode. Official AppImage, extracted once into ~/.local/opt so it
# needs no sudo or FUSE and never shadows the `opencode` CLI used by the MCP bridge.
OPENCODE_DESKTOP_DIR="$HOME_DIR/.local/opt/opencode-desktop"
OPENCODE_DESKTOP_BIN="$HOME_DIR/.local/bin/opencode-desktop"
OPENCODE_DESKTOP_ENTRY="$HOME_DIR/.local/share/applications/ai.opencode.desktop.desktop"
case "$(uname -m)" in
  x86_64|amd64) OC_DESKTOP_ASSET="opencode-desktop-linux-x86_64.AppImage" ;;
  aarch64|arm64) OC_DESKTOP_ASSET="opencode-desktop-linux-arm64.AppImage" ;;
  *) OC_DESKTOP_ASSET="" ;;
esac
if [[ -z "$OC_DESKTOP_ASSET" ]]; then
  warn "OpenCode Desktop has no build for $(uname -m); Offline Mode will use the web UI / terminal."
elif [[ -x "$OPENCODE_DESKTOP_DIR/AppRun" && "${OPENCODE_DESKTOP_UPDATE:-0}" != "1" ]]; then
  ok "OpenCode Desktop already installed ($OPENCODE_DESKTOP_DIR; set OPENCODE_DESKTOP_UPDATE=1 to refresh)"
else
  OC_TMP="$(mktemp -d)"
  log "Downloading OpenCode Desktop GUI ($OC_DESKTOP_ASSET, ~190 MB)..."
  if curl -fsSL --retry 3 -o "$OC_TMP/oc.AppImage" \
       "https://github.com/anomalyco/opencode/releases/latest/download/$OC_DESKTOP_ASSET"; then
    chmod +x "$OC_TMP/oc.AppImage"
    if (cd "$OC_TMP" && ./oc.AppImage --appimage-extract >/dev/null 2>&1); then
      rm -rf "$OPENCODE_DESKTOP_DIR"
      mkdir -p "$(dirname "$OPENCODE_DESKTOP_DIR")"
      mv "$OC_TMP/squashfs-root" "$OPENCODE_DESKTOP_DIR"
      ok "Installed OpenCode Desktop GUI -> $OPENCODE_DESKTOP_DIR"
    else
      warn "Could not extract OpenCode Desktop AppImage; Offline Mode will use the web UI / terminal."
    fi
  else
    warn "Could not download OpenCode Desktop; Offline Mode will use the web UI / terminal."
  fi
  rm -rf "$OC_TMP"
fi
if [[ -x "$OPENCODE_DESKTOP_DIR/AppRun" ]]; then
  mkdir -p "$(dirname "$OPENCODE_DESKTOP_BIN")"
  {
    printf '#!/usr/bin/env bash\n'
    printf 'export PATH=%q:%q:"$PATH"\n' "$HOME_DIR/.opencode/bin" "$HOME_DIR/.local/bin"
    printf 'exec %q "$@"\n' "$OPENCODE_DESKTOP_DIR/AppRun"
  } > "$OPENCODE_DESKTOP_BIN"
  chmod +x "$OPENCODE_DESKTOP_BIN"
  mkdir -p "$(dirname "$OPENCODE_DESKTOP_ENTRY")"
  cat > "$OPENCODE_DESKTOP_ENTRY" <<EOF
[Desktop Entry]
Type=Application
Name=OpenCode
GenericName=OpenCode Desktop (Local/Colab coding agent)
Comment=GUI coding agent with sessions, diffs and file tree — used by Antigravity Offline Mode
Exec=$OPENCODE_DESKTOP_BIN
Icon=$OPENCODE_DESKTOP_DIR/opencode.png
StartupWMClass=ai.opencode.desktop
Categories=Development;
Terminal=false
EOF
  chmod +x "$OPENCODE_DESKTOP_ENTRY"
  MISSING_LIBS="$(ldd "$OPENCODE_DESKTOP_DIR/usr/bin/opencode" 2>/dev/null | awk '/not found/{print $1}' | tr '\n' ' ')"
  if [[ -n "$MISSING_LIBS" ]]; then
    warn "OpenCode Desktop is missing system libraries: $MISSING_LIBS"
    warn "  Install them with: sudo apt-get install -y libnss3 libgbm1 libxkbcommon0 libasound2 libatk-bridge2.0-0 libcups2"
  fi
  if ! compgen -G "/usr/share/vulkan/icd.d/*.json" >/dev/null && ! compgen -G "/etc/vulkan/icd.d/*.json" >/dev/null; then
    warn "No Vulkan driver found; OpenCode Desktop needs one (Offline Mode falls back to the web UI)."
    warn "  Install with: sudo apt-get install -y mesa-vulkan-drivers"
  fi
  ok "OpenCode Desktop launcher -> $OPENCODE_DESKTOP_BIN (App Menu: 'OpenCode')"
fi

# Offline Mode: continue Antigravity projects on Local/Colab models when Antigravity
# quota + AI credits are exhausted (toggle from widget, desktop icon, or `agy-offline`).
if [[ -f "$SCRIPT_DIR/offline_mode.py" ]]; then
  cp "$SCRIPT_DIR/offline_mode.py" "$OFFLINE_SCRIPT_DST"
  chmod +x "$OFFLINE_SCRIPT_DST"
  "$MCP_PYTHON" -m py_compile "$OFFLINE_SCRIPT_DST"
  OFFLINE_WORKDIR="$REPO_ROOT"
  if [[ "$OFFLINE_WORKDIR" == /tmp/* || "$OFFLINE_WORKDIR" == /var/tmp/* ]]; then
    OFFLINE_WORKDIR="$HOME_DIR/grainbelter-x402-extract-mcp"
  fi
  {
    printf '#!/usr/bin/env bash\n'
    printf 'export PATH=%q:%q:"$PATH"\n' "$HOME_DIR/.local/bin" "$HOME_DIR/.opencode/bin"
    printf 'export AGY_OFFLINE_WORKDIR="${AGY_OFFLINE_WORKDIR:-%s}"\n' "$OFFLINE_WORKDIR"
    printf 'exec %q %q "$@"\n' "$MCP_PYTHON" "$OFFLINE_SCRIPT_DST"
  } > "$OFFLINE_BIN"
  chmod +x "$OFFLINE_BIN"
  # Optional Antigravity SDK harness (agy-offline on --sdk); OpenCode is the default.
  if "$UV_BIN" pip install --python "$MCP_PYTHON" -q google-antigravity >/dev/null 2>&1; then
    ok "Installed optional Antigravity SDK (google-antigravity) for 'agy-offline on --sdk'"
  else
    warn "Optional google-antigravity SDK not installed; 'agy-offline' will use OpenCode (default)."
  fi
  mkdir -p "$(dirname "$OFFLINE_DESKTOP")"
  cat > "$OFFLINE_DESKTOP" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Antigravity Offline Mode
GenericName=Continue Antigravity projects on Local/Colab
Comment=Toggle Offline Mode: when Antigravity quota/credits run out, keep working on your project with Colab GPU or local Ollama (OpenCode)
Exec=$OFFLINE_BIN toggle
Icon=network-offline
Terminal=false
Categories=Development;
StartupNotify=false
EOF
  chmod +x "$OFFLINE_DESKTOP"
  DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
  if [[ -n "$DESKTOP_DIR" && -d "$DESKTOP_DIR" && "$DESKTOP_DIR" != "$HOME_DIR" ]]; then
    cp "$OFFLINE_DESKTOP" "$DESKTOP_DIR/agy-offline.desktop"
    chmod +x "$DESKTOP_DIR/agy-offline.desktop"
    gio set "$DESKTOP_DIR/agy-offline.desktop" metadata::trusted true >/dev/null 2>&1 || true
    ok "Placed 'Antigravity Offline Mode' toggle icon on desktop: $DESKTOP_DIR/agy-offline.desktop"
  fi
  ok "Installed Offline Mode toggle -> $OFFLINE_BIN (+ $OFFLINE_DESKTOP)"
fi

# Copy colab_gpu_cli.py beside bridge so /tmp clones can be deleted safely,
# and wrap with bash `exec` so spaces in $MCP_PYTHON never break shebangs.
cp "$SCRIPT_DIR/colab_gpu_cli.py" "$HOME_DIR/.gemini/colab_gpu_cli.py"
chmod +x "$HOME_DIR/.gemini/colab_gpu_cli.py"
{
  printf '#!/usr/bin/env bash\n'
  printf 'exec %q %q "$@"\n' "$MCP_PYTHON" "$HOME_DIR/.gemini/colab_gpu_cli.py"
} > "$COLAB_GPU_BIN"
chmod +x "$COLAB_GPU_BIN"
ok "Installed $COLAB_GPU_BIN (backed by ~/.gemini/colab_gpu_cli.py)"

mkdir -p "$HOME_DIR/.ssh"
chmod 700 "$HOME_DIR/.ssh"
if [[ ! -f "$HOME_DIR/.ssh/id_ed25519_colab" && ! -f "$HOME_DIR/.ssh/id_ed25519" && ! -f "$HOME_DIR/.ssh/id_ecdsa" ]]; then
  ssh-keygen -t ed25519 -N "" -f "$HOME_DIR/.ssh/id_ed25519_colab" -C "tinyoffice-colab-bridge"
  ok "Generated dedicated SSH key ~/.ssh/id_ed25519_colab for colab ssh tunneling"
else
  ok "Existing SSH key detected in ~/.ssh"
fi

log "7/8 Registering opencode-local-coder, colab-mcp, hooks & Model Router side panel in Antigravity..."
mkdir -p "$(dirname "$ANTIGRAVITY_MCP_CFG")"
backup_once "$ANTIGRAVITY_MCP_CFG"
"$MCP_PYTHON" - "$ANTIGRAVITY_MCP_CFG" "$LEGACY_MCP_CFG" "$MCP_PYTHON" "$BRIDGE_DST" "$UVX_BIN" <<'PY'
import json, os, sys
from pathlib import Path

primary, legacy, mcp_python, bridge_dst, uvx_bin = sys.argv[1:6]
primary_p = Path(primary)
legacy_p = Path(legacy)

source_p = primary_p if primary_p.is_file() else (legacy_p if legacy_p.is_file() else None)
cfg = {}
if source_p is not None:
    raw_text = source_p.read_text(encoding="utf-8")
    if raw_text.strip():
        try:
            cfg = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise SystemExit(
                f"ERROR: Existing {source_p} is not valid JSON ({exc}). "
                "Refusing to overwrite; fix or move the file and re-run setup_tinyoffice.sh."
            )
    if not isinstance(cfg, dict):
        raise SystemExit(f"ERROR: Existing {source_p} must contain a JSON object at top level.")

servers = cfg.setdefault("mcpServers", {})
if not isinstance(servers, dict):
    raise SystemExit(f"ERROR: 'mcpServers' in {source_p or primary_p} must be a JSON object.")

servers["opencode-local-coder"] = {
    "command": mcp_python,
    "args": [bridge_dst],
}
servers["colab-mcp"] = {
    "command": uvx_bin,
    "args": ["git+https://github.com/googlecolab/colab-mcp"],
    "timeout": 30000,
}

primary_p.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
os.chmod(primary_p, 0o600)
PY
"$MCP_PYTHON" -m json.tool "$ANTIGRAVITY_MCP_CFG" >/dev/null
ok "Validated $ANTIGRAVITY_MCP_CFG (mode 600)"

if [[ -f "$HOOK_SCRIPT_DST" ]]; then
  backup_once "$ANTIGRAVITY_HOOKS_CFG"
  "$MCP_PYTHON" - "$ANTIGRAVITY_HOOKS_CFG" "$HOOK_SCRIPT_DST" <<'PY'
import json, os, shlex, shutil, sys
from pathlib import Path

hooks_p = Path(sys.argv[1])
hook_script = sys.argv[2]
py_bin = shutil.which("python3") or sys.executable

cfg = {}
if hooks_p.is_file():
    raw_text = hooks_p.read_text(encoding="utf-8")
    if raw_text.strip():
        try:
            cfg = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise SystemExit(
                f"ERROR: Existing {hooks_p} is not valid JSON ({exc}). "
                "Refusing to overwrite; fix or move the file and re-run setup_tinyoffice.sh."
            )
    if not isinstance(cfg, dict):
        raise SystemExit(f"ERROR: Existing {hooks_p} must contain a JSON object at top level.")

hook_cmd = f"{shlex.quote(py_bin)} {shlex.quote(hook_script)}"
cfg["model-router-telemetry"] = {
    "enabled": True,
    "PreInvocation": [
        {
            "type": "command",
            "command": hook_cmd,
            "timeout": 5,
        }
    ],
    "Stop": [
        {
            "type": "command",
            "command": hook_cmd,
            "timeout": 5,
        }
    ],
}
hooks_p.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
os.chmod(hooks_p, 0o600)
PY
  "$MCP_PYTHON" -m json.tool "$ANTIGRAVITY_HOOKS_CFG" >/dev/null
  ok "Registered PreInvocation/Stop telemetry hook in $ANTIGRAVITY_HOOKS_CFG (mode 600)"
fi

mkdir -p "$HOME_DIR/.gemini/config/rules"
if [[ -f "$SCRIPT_DIR/auto-model-router.md" ]]; then
  backup_once "$ROUTER_RULE_DST"
  cp "$SCRIPT_DIR/auto-model-router.md" "$ROUTER_RULE_DST"
  ok "Installed global always-on router rule: $ROUTER_RULE_DST"
fi

log "8/8 Installing pinnable 'Colab GPU Terminal' taskbar launcher..."
# Never bake a temporary /tmp/* or /var/tmp/* clone path into the pinned taskbar icon.
DEFAULT_WORKDIR="$REPO_ROOT"
if [[ "$DEFAULT_WORKDIR" == /tmp/* || "$DEFAULT_WORKDIR" == /var/tmp/* ]]; then
  if [[ -d "$HOME_DIR/grainbelter-x402-extract-mcp" ]]; then
    DEFAULT_WORKDIR="$HOME_DIR/grainbelter-x402-extract-mcp"
  else
    DEFAULT_WORKDIR="$HOME_DIR"
    warn "Installer ran from temporary path ($REPO_ROOT); taskbar launcher will open in $HOME_DIR"
  fi
fi

{
  printf '#!/usr/bin/env bash\n'
  printf 'set -euo pipefail\n'
  printf 'HOME_DIR=%q\n' "$HOME_DIR"
  printf 'DEFAULT_WORKDIR=%q\n' "$DEFAULT_WORKDIR"
  printf 'COLAB_GPU_BIN=%q\n' "$COLAB_GPU_BIN"
  cat <<'EOF'
export PATH="$HOME_DIR/.local/bin:$HOME_DIR/.opencode/bin:$PATH"
export OLLAMA_CONTEXT_LENGTH=64000
WORKDIR="${1:-$DEFAULT_WORKDIR}"
[[ -d "$WORKDIR" ]] || WORKDIR="$HOME_DIR"

if command -v gnome-terminal >/dev/null 2>&1; then
  exec gnome-terminal --title="Colab GPU Terminal" --working-directory="$WORKDIR" -- \
    bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
elif command -v xfce4-terminal >/dev/null 2>&1; then
  exec xfce4-terminal --title="Colab GPU Terminal" --working-directory="$WORKDIR" -x \
    bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
elif command -v konsole >/dev/null 2>&1; then
  exec konsole --workdir "$WORKDIR" -e \
    bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
elif command -v x-terminal-emulator >/dev/null 2>&1; then
  exec x-terminal-emulator -e \
    bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
elif command -v xterm >/dev/null 2>&1; then
  exec xterm -T "Colab GPU Terminal" -e \
    bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
else
  exec bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
fi
EOF
} > "$TERMINAL_LAUNCHER"
chmod +x "$TERMINAL_LAUNCHER"

mkdir -p "$(dirname "$DESKTOP_APP")"
DESKTOP_EXEC="$TERMINAL_LAUNCHER"
if [[ "$TERMINAL_LAUNCHER" == *" "* ]]; then
  DESKTOP_EXEC="\"$TERMINAL_LAUNCHER\""
fi
cat > "$DESKTOP_APP" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Colab GPU Terminal
GenericName=Hybrid Antigravity + Colab GPU Console
Comment=Open a terminal pre-configured for Colab L4/A100 Ollama 64K & OpenCode
Exec=$DESKTOP_EXEC
Icon=utilities-terminal
Terminal=false
Categories=Development;System;TerminalEmulator;
StartupNotify=true
EOF
chmod +x "$DESKTOP_APP"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$HOME_DIR/.local/share/applications" >/dev/null 2>&1 || true
fi
PIN_STATUS="manual"
if command -v gsettings >/dev/null 2>&1; then
  if PIN_STATUS="$(python3 - <<'PY' 2>/dev/null
import ast, subprocess
desktop_id = "colab-gpu-terminal.desktop"
raw = subprocess.check_output(
    ["gsettings", "get", "org.gnome.shell", "favorite-apps"], text=True
).strip()
if raw.startswith("@as "):
    raw = raw[4:].strip()
apps = ast.literal_eval(raw)
if not isinstance(apps, list):
    raise SystemExit(1)
if desktop_id not in apps:
    apps.append(desktop_id)
    subprocess.check_call(
        ["gsettings", "set", "org.gnome.shell", "favorite-apps", str(apps)]
    )
    print("pinned")
else:
    print("already-pinned")
PY
)"; then
    ok "GNOME taskbar status: $PIN_STATUS ($DESKTOP_APP)"
  else
    warn "Could not auto-pin via gsettings; pin manually from App Menu -> 'Colab GPU Terminal'."
  fi
else
  ok "Created pinnable desktop entry: $DESKTOP_APP (pin manually from App Menu)."
fi

log "Verification summary:"
"$COLAB_GPU_BIN" banner
cat <<EOF

Next Steps on $(hostname):
  1. Reload your shell PATH:
       source ~/.bashrc
  2. Sign in to Google Colab once (opens your browser):
       colab-gpu auth
  3. Inspect combined Antigravity + Colab CU + Local Ollama budget:
       colab-gpu budget
  4. Pin the taskbar icon (if not auto-pinned):
       Open your App Menu -> search "Colab GPU Terminal" -> right-click -> Pin to Taskbar / Dash
  5. In Antigravity -> Plugins -> Installed -> MCP Servers -> Restart/Refresh:
       - opencode-local-coder (get_usage_and_budget, smart_route_and_execute,
         delegate_to_opencode, ensure_colab_ollama, colab_ollama_status, stop_colab_ollama)
       - colab-mcp
  6. Test your L4 -> A100 cloud GPU session:
       colab-gpu l4       # start L4 (24 GB VRAM) + Ollama 64K on :11436
       colab-gpu status   # verify GPU + models + CU balance
       colab-gpu drive    # optional: mount Drive per VM, then re-run 'colab-gpu l4' to cache weights
       colab-gpu a100     # switch to A100 (40 GB VRAM, stops L4 automatically)
       colab-gpu stop     # stop VM when finished to halt CU billing!
  7. When Antigravity says "individual quota reached / upgrade or top up":
       Double-click the lower-right widget (or right-click -> Offline Mode, the desktop
       icon 'Antigravity Offline Mode', or run: agy-offline on [--colab l4])
       -> opens the OpenCode Desktop app (App Menu: 'OpenCode') with Colab GPU / local Ollama;
          open session 'Offline Mode · <project>' in its sidebar; widget shows OFFLINE.
       Toggle again (agy-offline off) once Antigravity quota resets.
  8. If the OpenCode Desktop window never appears (log: ~/.gemini/opencode_desktop.log):
       sudo apt-get install -y mesa-vulkan-drivers   # Vulkan driver the GUI needs
       (Offline Mode automatically falls back to the OpenCode web UI in your browser;
        agy-offline on --ui web | --ui tui forces browser / terminal.)
EOF
```
<!-- END FILE: scripts/setup_tinyoffice.sh -->

### 6.2 FastMCP Bridge & Autonomous Router (`scripts/opencode_mcp_bridge.py`)

- **Repository Path:** `scripts/opencode_mcp_bridge.py`
- **Installed / Runtime Location:** `~/.gemini/opencode_mcp_bridge.py` (registered as `opencode-local-coder` in `~/.gemini/config/mcp_config.json`)
- **Size:** `2053` lines (`72,888` bytes)

<!-- BEGIN FILE: scripts/opencode_mcp_bridge.py -->
```python
#!/usr/bin/env python3
"""FastMCP bridge exposing OpenCode (Ollama) delegation, dynamic Colab GPU (L4/A100) backend, and autonomous usage-aware routing."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from fastmcp import FastMCP

DEFAULT_MODEL = "colab-ollama/qwen3-coder:30b"
FALLBACK_MODEL = "colab-ollama/devstral:24b"
LOCAL_CPU_MODEL = "ollama-fast/qwen3.5:4b"
LOCAL_CPU_FALLBACK = "ollama/huihui_ai/qwen3.5-abliterated:9b"
COLAB_DEFAULT_MODEL = "colab-ollama/qwen3-coder:30b"
COLAB_FALLBACK_MODEL = "colab-ollama/devstral:24b"
COLAB_PROVIDER_PREFIX = "colab-ollama/"
LOCAL_FAST_PROVIDER_PREFIX = "ollama-fast/"
LOCAL_PROVIDER_PREFIX = "ollama/"


def _read_int_env(name: str, default: int, min_val: int = 1, max_val: int = 86400) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return val if min_val <= val <= max_val else default


RUN_TIMEOUT_SECONDS = _read_int_env("OPENCODE_RUN_TIMEOUT_SECONDS", 330, 30, 3600)

SUPPORTED_GPUS = ("T4", "L4", "A100", "G4", "H100")
HIGH_MEM_GPUS = ("T4", "A100")
VALID_AUTH_MODES = ("oauth2", "adc")
DEFAULT_COLAB_SESSION = "ollama-coder"

# Dedicated local port for the Colab SSH tunnel so it never collides with
# TinyOffice's local Ollama instances on 127.0.0.1:11434 and 127.0.0.1:11435.
OLLAMA_HOST = "127.0.0.1"
LOCAL_OLLAMA_PORT = 11434
LOCAL_FAST_OLLAMA_PORT = 11435
COLAB_REMOTE_OLLAMA_PORT = 11434


def _resolve_colab_tunnel_port() -> int:
    port = _read_int_env("COLAB_OLLAMA_PORT", 11436, 1024, 65535)
    if port in (LOCAL_OLLAMA_PORT, LOCAL_FAST_OLLAMA_PORT):
        return 11436
    return port


COLAB_TUNNEL_PORT = _resolve_colab_tunnel_port()
OLLAMA_CONTEXT_LENGTH = "64000"

STATE_FILE = Path.home() / ".gemini" / "colab_ollama_state.json"
TUNNEL_LOG_FILE = Path.home() / ".gemini" / "colab_ollama_tunnel.log"
ROUTER_EVENTS_FILE = Path.home() / ".gemini" / "router_events.jsonl"
MAX_ROUTER_EVENTS = 300

_SESSION_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_SECRET_PREVIEW_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9_]{12,}|ya29\.[A-Za-z0-9._-]{16,}|AIza[0-9A-Za-z_-]{20,}"
    r"|sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)
_EXCLUDED_QUOTA_KEY_TOKENS = (
    "limit",
    "total",
    "reset",
    "count",
    "window",
    "second",
    "minute",
    "hour",
    "token",
    "credit",
    "request",
)

mcp = FastMCP("opencode-local-coder")


def _validate_session_name(session: str) -> str:
    """Validate Colab session name to block CLI option injection and shell metacharacters."""
    if not isinstance(session, str) or not _SESSION_NAME_RE.fullmatch(session):
        raise ValueError(
            f"Invalid session name {session!r}. Must match {_SESSION_NAME_RE.pattern} "
            "(alphanumeric start; letters, digits, '.', '_', '-' only; max 64 chars)."
        )
    return session


def _validate_model_name(model: str) -> str:
    """Validate model identifier to block leading '-' option injection and whitespace/control chars."""
    if not isinstance(model, str) or not _MODEL_NAME_RE.fullmatch(model):
        raise ValueError(
            f"Invalid model name {model!r}. Must match {_MODEL_NAME_RE.pattern} "
            "(alphanumeric start; letters, digits, '.', '_', ':', '/', '-' only; max 128 chars)."
        )
    return model


def _validate_auth_mode(auth_mode: str) -> str:
    if auth_mode not in VALID_AUTH_MODES:
        raise ValueError(f"Invalid auth_mode {auth_mode!r}. Choose one of {VALID_AUTH_MODES}.")
    return auth_mode


def _validate_pull_models(pull_models: list[str] | None) -> list[str]:
    if pull_models is None:
        return ["qwen3-coder:30b"]
    if not isinstance(pull_models, list):
        raise ValueError(f"pull_models must be a list of strings, got {type(pull_models).__name__}.")
    return [_validate_model_name(m) for m in pull_models]


def _escape_ssh_percent(value: str) -> str:
    """Escape '%' as '%%' so OpenSSH does not expand %h/%p/%r/%n inside ProxyCommand."""
    return value.replace("%", "%%")


def _known_hosts_path(session: str) -> Path:
    safe_session = _validate_session_name(session)
    return STATE_FILE.parent / f"colab_known_hosts_{safe_session}"


def _cleanup_known_hosts(session: str) -> None:
    try:
        _known_hosts_path(session).unlink(missing_ok=True)
    except (OSError, ValueError):
        pass


def _resolve_binary(name: str, extra_candidates: list[Path]) -> str:
    """Locate a CLI executable even when spawned with a minimal MCP PATH."""
    found = shutil.which(name)
    if found:
        return found
    for candidate in extra_candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise FileNotFoundError(
        f"Could not locate '{name}' executable on PATH or standard user bin directories."
    )


def _resolve_opencode_binary() -> str:
    return _resolve_binary(
        "opencode",
        [
            Path.home() / ".opencode" / "bin" / "opencode",
            Path.home() / ".local" / "bin" / "opencode",
            Path("/usr/local/bin/opencode"),
        ],
    )


def _resolve_colab_binary() -> str:
    return _resolve_binary(
        "colab",
        [
            Path.home() / ".local" / "bin" / "colab",
            Path("/usr/local/bin/colab"),
        ],
    )


def _resolve_ssh_identity() -> Path:
    ssh_dir = Path.home() / ".ssh"
    for name in ("id_ed25519_colab", "id_ed25519", "id_ecdsa"):
        key_path = ssh_dir / name
        if key_path.is_file():
            return key_path
    raise FileNotFoundError(
        "No SSH key found at ~/.ssh/id_ed25519_colab, ~/.ssh/id_ed25519, or ~/.ssh/id_ecdsa. "
        "Generate one with: ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519_colab"
    )


def _base_env(extra_bin_dirs: list[str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env.setdefault("OLLAMA_CONTEXT_LENGTH", OLLAMA_CONTEXT_LENGTH)
    path_parts = env.get("PATH", "").split(os.pathsep) if env.get("PATH") else []
    for d in [
        str(Path.home() / ".local" / "bin"),
        str(Path.home() / ".opencode" / "bin"),
        *(extra_bin_dirs or []),
    ]:
        if d and d not in path_parts:
            path_parts.insert(0, d)
    env["PATH"] = os.pathsep.join(path_parts)
    return env


def _load_all_states() -> dict[str, dict[str, Any]]:
    """Load session-keyed state dict, transparently upgrading legacy flat single-session JSON."""
    if not STATE_FILE.is_file():
        return {}
    try:
        raw = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    sessions = raw.get("sessions")
    if isinstance(sessions, dict):
        return {k: v for k, v in sessions.items() if isinstance(k, str) and isinstance(v, dict)}
    if "session" in raw and isinstance(raw["session"], str):
        return {raw["session"]: raw}
    return {}


def _write_all_states(sessions: dict[str, dict[str, Any]]) -> None:
    """Atomically write STATE_FILE with 0600 permissions; unlink when empty."""
    if not sessions:
        try:
            STATE_FILE.unlink(missing_ok=True)
        except OSError:
            pass
        return

    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"sessions": sessions}, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".colab_state_", suffix=".tmp", dir=str(STATE_FILE.parent))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(tmp_name, STATE_FILE)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_state(session: str = DEFAULT_COLAB_SESSION) -> dict[str, Any]:
    return dict(_load_all_states().get(session, {}))


def _save_state(state: dict[str, Any], session: str | None = None) -> None:
    sess = session or state.get("session") or DEFAULT_COLAB_SESSION
    sessions = _load_all_states()
    sessions[sess] = state
    _write_all_states(sessions)


def _clear_state(session: str | None = None) -> None:
    if session is None:
        _write_all_states({})
        return
    sessions = _load_all_states()
    sessions.pop(session, None)
    _write_all_states(sessions)


def _is_pid_alive(pid: int | None) -> bool:
    """Return True if pid exists and is not a zombie process."""
    if not pid or pid <= 0:
        return False
    status_path = Path(f"/proc/{pid}/status")
    if status_path.is_file():
        try:
            for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("State:") and "\tZ" in line:
                    return False
        except OSError:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _is_bridge_tunnel_pid(pid: int | None) -> bool:
    """Verify PID is alive and (when /proc is readable) actually belongs to our ssh+colab tunnel."""
    if not _is_pid_alive(pid):
        return False
    assert pid is not None
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    if cmdline_path.is_file():
        try:
            cmdline = cmdline_path.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").lower()
            if cmdline and not ("ssh" in cmdline and "colab" in cmdline):
                return False
        except OSError:
            return False
    return True


def _stop_tunnel_pid(pid: int | None) -> bool:
    """Stop our tunnel process group (ssh + colab proxy child) only after verifying ownership."""
    if not _is_bridge_tunnel_pid(pid):
        return False
    assert pid is not None

    def _signal_target(sig: int) -> None:
        try:
            pgid = os.getpgid(pid)
            if pgid == pid:
                os.killpg(pgid, sig)
            else:
                os.kill(pid, sig)
        except OSError:
            pass

    _signal_target(signal.SIGTERM)
    for _ in range(20):
        if not _is_pid_alive(pid):
            return True
        time.sleep(0.1)
    _signal_target(signal.SIGKILL)
    return True


def _query_ollama_tags(port: int, timeout: float = 2.0) -> tuple[bool, list[str], str | None]:
    url = f"http://{OLLAMA_HOST}:{port}/api/tags"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        models = [m.get("name", "") for m in payload.get("models", []) if m.get("name")]
        return True, models, None
    except Exception as exc:
        return False, [], str(exc)


def _query_colab_ollama_tags(timeout: float = 2.0) -> tuple[bool, list[str], str | None]:
    return _query_ollama_tags(COLAB_TUNNEL_PORT, timeout=timeout)


def _query_local_fast_ollama_tags(timeout: float = 1.5) -> tuple[bool, list[str], str | None]:
    return _query_ollama_tags(LOCAL_FAST_OLLAMA_PORT, timeout=timeout)


def _query_local_ollama_tags(timeout: float = 2.0) -> tuple[bool, list[str], str | None]:
    return _query_ollama_tags(LOCAL_OLLAMA_PORT, timeout=timeout)


def _parse_hardware_from_status(status_text: str) -> str | None:
    """Extract GPU/hardware tier (e.g. 'L4', 'A100', 'T4', 'CPU') from `colab status` output."""
    match = re.search(r"Hardware:\s*[^\n|]*?\b(T4|L4|A100|G4|H100|CPU)\b", status_text, re.I)
    if match:
        return match.group(1).upper()
    fallback = re.search(r"Hardware:\s*([A-Za-z0-9_-]+)", status_text)
    if fallback:
        return fallback.group(1).upper()
    return None


def _run_colab(
    colab_bin: str,
    args: list[str],
    auth_mode: str = "oauth2",
    input_text: str | None = None,
    timeout: int = 120,
) -> tuple[int, str, str]:
    """Run a non-interactive colab CLI command (never hangs waiting on TTY/OAuth)."""
    try:
        _validate_auth_mode(auth_mode)
    except ValueError as exc:
        return 2, "", str(exc)

    cmd = [colab_bin, f"--auth={auth_mode}", *args]
    env = _base_env([str(Path(colab_bin).parent)])
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            stdin=None if input_text is not None else subprocess.DEVNULL,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        stdout = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        stderr = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
        return 124, stdout, f"{stderr}\n[colab] Timed out after {timeout}s.".strip()


def _is_session_not_found_output(text: str) -> bool:
    low = text.lower()
    return "session" in low and ("not found" in low or "does not exist" in low)


def _detect_live_session(
    colab_bin: str,
    session: str,
    auth_mode: str,
) -> tuple[bool, str | None, str, bool]:
    """Query live `colab status -s <session>`.

    Returns (exists, live_gpu, combined_output, had_cli_error).
    `had_cli_error` distinguishes auth/network failures from a genuinely missing session.
    """
    rc, out, err = _run_colab(colab_bin, ["status", "-s", session], auth_mode=auth_mode, timeout=30)
    combined = f"{out}\n{err}".strip()
    if rc == 0:
        return True, _parse_hardware_from_status(combined), combined, False
    if _is_session_not_found_output(combined):
        return False, None, combined, False
    return False, None, combined, True


def _bootstrap_ollama_on_colab(
    colab_bin: str,
    session: str,
    auth_mode: str,
    pull_models: list[str],
) -> tuple[int, str, str]:
    """Install/start Ollama (64K context) on the Colab GPU VM and pull requested models.

    Automatically restarts Ollama with `OLLAMA_MODELS=/content/drive/MyDrive/ollama_models`
    if Google Drive is mounted after an earlier non-Drive start.
    """
    safe_models = _validate_pull_models(pull_models)
    bootstrap_py = f"""
import json, os, shutil, signal, subprocess, sys, time, urllib.request
from pathlib import Path

models_to_pull = {json.dumps(safe_models)}
drive_models = "/content/drive/MyDrive/ollama_models"
models_dir = drive_models if os.path.isdir("/content/drive/MyDrive") else "/content/ollama_models"
os.makedirs(models_dir, exist_ok=True)
models_dir_marker = Path("/tmp/ollama_models_dir")

if not shutil.which("ollama"):
    if not shutil.which("zstd"):
        apt_res = subprocess.run(
            ["bash", "-lc", "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq zstd pciutils"],
            capture_output=True,
            text=True,
            check=False,
        )
        if not shutil.which("zstd"):
            print(
                f"ERROR: failed to install zstd (exit {{apt_res.returncode}})\\n"
                f"STDERR:\\n{{apt_res.stderr[-1500:]}}",
                file=sys.stderr,
            )
            sys.exit(apt_res.returncode or 1)
    install_res = subprocess.run(
        ["bash", "-lc", "curl -fsSL https://ollama.com/install.sh | sh"],
        capture_output=True,
        text=True,
        check=False,
    )
    if install_res.returncode != 0:
        print(
            f"ERROR: ollama install failed (exit {{install_res.returncode}})\\n"
            f"STDOUT:\\n{{install_res.stdout[-2000:]}}\\n"
            f"STDERR:\\n{{install_res.stderr[-2000:]}}",
            file=sys.stderr,
        )
        sys.exit(install_res.returncode)

def api_tags():
    with urllib.request.urlopen("http://127.0.0.1:{COLAB_REMOTE_OLLAMA_PORT}/api/tags", timeout=2) as r:
        return json.loads(r.read().decode("utf-8"))

env = os.environ.copy()
env["OLLAMA_CONTEXT_LENGTH"] = "{OLLAMA_CONTEXT_LENGTH}"
env["OLLAMA_HOST"] = "127.0.0.1:{COLAB_REMOTE_OLLAMA_PORT}"
env["OLLAMA_MODELS"] = models_dir

already_up = False
try:
    api_tags()
    already_up = True
except Exception:
    pass

# Restart Ollama if Drive was mounted after an initial non-Drive startup.
prev_dir = models_dir_marker.read_text(encoding="utf-8").strip() if models_dir_marker.is_file() else ""
if already_up and models_dir == drive_models and prev_dir != drive_models:
    subprocess.run(["pkill", "-f", "ollama serve"], check=False)
    for _ in range(10):
        try:
            api_tags()
            time.sleep(0.5)
        except Exception:
            already_up = False
            break

if not already_up:
    with open("/tmp/ollama.log", "ab") as log_fh:
        subprocess.Popen(
            ["ollama", "serve"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=log_fh,
            start_new_session=True,
        )
    for _ in range(30):
        try:
            api_tags()
            already_up = True
            break
        except Exception:
            time.sleep(1)

if not already_up:
    log_tail = ""
    if Path("/tmp/ollama.log").is_file():
        log_tail = Path("/tmp/ollama.log").read_text(encoding="utf-8", errors="replace")[-1500:]
    print(f"ERROR: Ollama failed to start on Colab VM\\nLOG:\\n{{log_tail}}", file=sys.stderr)
    sys.exit(1)

models_dir_marker.write_text(models_dir, encoding="utf-8")

existing = {{m.get("name") for m in api_tags().get("models", [])}}
pulled = []
for m in models_to_pull:
    if m not in existing and f"{{m}}:latest" not in existing:
        subprocess.run(["ollama", "pull", m], env=env, check=True)
        pulled.append(m)

final_models = [m.get("name") for m in api_tags().get("models", [])]
print(json.dumps({{
    "models_dir": models_dir,
    "drive_cache_active": models_dir == drive_models,
    "pulled": pulled,
    "available_models": final_models,
}}))
"""
    return _run_colab(
        colab_bin=colab_bin,
        args=["exec", "-s", session, "--timeout", "0"],
        auth_mode=auth_mode,
        input_text=bootstrap_py,
        timeout=900,
    )


def _start_ssh_tunnel(
    colab_bin: str,
    session: str,
    auth_mode: str,
    reset_known_hosts: bool = False,
) -> tuple[int | None, str | None]:
    """Start background OpenSSH local forward 127.0.0.1:<COLAB_TUNNEL_PORT> -> Colab VM:11434."""
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return None, "OpenSSH client ('ssh') not found on PATH."

    try:
        safe_session = _validate_session_name(session)
        _validate_auth_mode(auth_mode)
        identity = _resolve_ssh_identity()
    except (FileNotFoundError, ValueError) as exc:
        return None, str(exc)

    known_hosts = _known_hosts_path(safe_session)
    if reset_known_hosts:
        _cleanup_known_hosts(safe_session)
    known_hosts.parent.mkdir(parents=True, exist_ok=True)

    proxy_cmd = " ".join(
        [
            shlex.quote(_escape_ssh_percent(colab_bin)),
            shlex.quote(_escape_ssh_percent(f"--auth={auth_mode}")),
            "ssh",
            "--proxy-mode",
            "-s",
            shlex.quote(_escape_ssh_percent(safe_session)),
            "--force",
            "-i",
            shlex.quote(_escape_ssh_percent(str(identity))),
        ]
    )
    cmd = [
        ssh_bin,
        "-N",
        "-L",
        f"{OLLAMA_HOST}:{COLAB_TUNNEL_PORT}:127.0.0.1:{COLAB_REMOTE_OLLAMA_PORT}",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        f"ProxyCommand={proxy_cmd}",
        "-i",
        str(identity),
        "root@colab",
    ]
    TUNNEL_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(TUNNEL_LOG_FILE, "wb") as log_fh:
        os.chmod(TUNNEL_LOG_FILE, 0o600)
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=log_fh,
            env=_base_env([str(Path(colab_bin).parent)]),
            start_new_session=True,
        )

    for _ in range(30):
        if proc.poll() is not None:
            err_tail = TUNNEL_LOG_FILE.read_text(encoding="utf-8", errors="replace")[-1500:]
            return None, f"SSH tunnel exited early (code {proc.returncode}): {err_tail}"
        ok, _, _ = _query_colab_ollama_tags(timeout=1.5)
        if ok:
            return proc.pid, None
        time.sleep(1)

    _stop_tunnel_pid(proc.pid)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    err_tail = TUNNEL_LOG_FILE.read_text(encoding="utf-8", errors="replace")[-1500:]
    return (
        None,
        f"Timed out waiting for tunneled Colab Ollama at {OLLAMA_HOST}:{COLAB_TUNNEL_PORT}. Log: {err_tail}",
    )


def _rollback_new_vm(
    colab_bin: str,
    session: str,
    gpu: str,
    auth_mode: str,
    error_payload: dict[str, Any],
    auto_cleanup_on_failure: bool,
) -> dict[str, Any]:
    """Stop a newly provisioned billable VM on setup failure to prevent orphaned CU burn."""
    if not auto_cleanup_on_failure:
        _save_state(
            {
                "session": session,
                "gpu": gpu,
                "auth_mode": auth_mode,
                "tunnel_pid": None,
                "port": COLAB_TUNNEL_PORT,
                "endpoint": f"http://{OLLAMA_HOST}:{COLAB_TUNNEL_PORT}/v1",
                "setup_error": error_payload.get("stage"),
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
            session=session,
        )
        error_payload["cleaned_up_vm"] = False
        return error_payload

    stop_rc, stop_out, stop_err = _run_colab(
        colab_bin, ["stop", "-s", session], auth_mode=auth_mode, timeout=60
    )
    _cleanup_known_hosts(session)
    cleaned = stop_rc == 0
    error_payload["cleaned_up_vm"] = cleaned
    if cleaned:
        _clear_state(session)
    else:
        error_payload["cleanup_error"] = (stop_err or stop_out).strip()
        _save_state(
            {
                "session": session,
                "gpu": gpu,
                "auth_mode": auth_mode,
                "tunnel_pid": None,
                "port": COLAB_TUNNEL_PORT,
                "endpoint": f"http://{OLLAMA_HOST}:{COLAB_TUNNEL_PORT}/v1",
                "stop_error": error_payload["cleanup_error"],
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
            session=session,
        )
    return error_payload


def _ensure_colab_ollama_impl(
    gpu: str = "L4",
    session: str = DEFAULT_COLAB_SESSION,
    pull_models: list[str] | None = None,
    high_mem: bool = False,
    auth_mode: str = "oauth2",
    auto_cleanup_on_failure: bool = True,
) -> dict[str, Any]:
    try:
        safe_session = _validate_session_name(session)
        _validate_auth_mode(auth_mode)
        models_to_pull = _validate_pull_models(pull_models)
    except ValueError as exc:
        return {"ok": False, "stage": "validation", "error": str(exc)}

    normalized_gpu = gpu.strip().upper()
    if normalized_gpu not in SUPPORTED_GPUS:
        return {
            "ok": False,
            "stage": "validation",
            "error": f"Unsupported GPU '{gpu}'. Must be one of {SUPPORTED_GPUS} "
            "(validated strictly because colab CLI falls back to A100 on unknown values).",
        }

    try:
        colab_bin = _resolve_colab_binary()
    except FileNotFoundError as exc:
        return {"ok": False, "stage": "prereq", "error": str(exc)}

    state = _load_state(safe_session)
    endpoint = f"http://{OLLAMA_HOST}:{COLAB_TUNNEL_PORT}/v1"

    # Fast path: reuse existing session + live tunnel if GPU matches and requested models are ready.
    if (
        state.get("session") == safe_session
        and state.get("gpu") == normalized_gpu
        and _is_bridge_tunnel_pid(state.get("tunnel_pid"))
    ):
        reachable, available, _ = _query_colab_ollama_tags(timeout=2.0)
        if reachable:
            missing = [
                m
                for m in models_to_pull
                if m not in available and f"{m}:latest" not in available
            ]
            if not missing:
                return {
                    "ok": True,
                    "reused": True,
                    "switched_from": None,
                    "session": safe_session,
                    "gpu": normalized_gpu,
                    "port": COLAB_TUNNEL_PORT,
                    "endpoint": endpoint,
                    "tunnel_pid": state.get("tunnel_pid"),
                    "available_models": available,
                }

    # Stop tunnel for this session before inspecting/switching VM state.
    if state.get("tunnel_pid"):
        _stop_tunnel_pid(state.get("tunnel_pid"))

    live_exists, live_gpu, status_out, status_err = _detect_live_session(
        colab_bin, safe_session, auth_mode=auth_mode
    )
    if status_err:
        return {
            "ok": False,
            "stage": "colab_status",
            "session": safe_session,
            "gpu": normalized_gpu,
            "stderr": status_out,
            "hint": "Verify CLI auth with 'colab whoami' (or pass auth_mode='adc' after gcloud ADC login).",
        }

    effective_old_gpu = live_gpu or (state.get("gpu") if state.get("session") == safe_session else None)
    switched_from = None
    need_new_vm = True

    if live_exists:
        if effective_old_gpu == normalized_gpu:
            need_new_vm = False
        else:
            switched_from = effective_old_gpu or "UNKNOWN"
            stop_rc, stop_out, stop_err = _run_colab(
                colab_bin, ["stop", "-s", safe_session], auth_mode=auth_mode, timeout=60
            )
            if stop_rc != 0:
                return {
                    "ok": False,
                    "stage": "colab_stop_before_switch",
                    "exit_code": stop_rc,
                    "session": safe_session,
                    "gpu": normalized_gpu,
                    "switched_from": switched_from,
                    "stdout": stop_out,
                    "stderr": stop_err,
                    "hint": "Refusing to allocate a new GPU because stopping the previous GPU failed (prevents double-billing).",
                }
            _cleanup_known_hosts(safe_session)
            _clear_state(safe_session)
            # Brief pause so Colab releases the freed GPU assignment before re-allocating.
            time.sleep(3)

    if need_new_vm:
        new_args = ["new", "-s", safe_session, "--gpu", normalized_gpu]
        if high_mem and normalized_gpu in HIGH_MEM_GPUS:
            new_args.append("--high-mem")
        rc, out, err = _run_colab(colab_bin, new_args, auth_mode=auth_mode, timeout=180)
        if rc != 0:
            payload: dict[str, Any] = {
                "ok": False,
                "stage": "colab_new",
                "exit_code": rc,
                "session": safe_session,
                "gpu": normalized_gpu,
                "switched_from": switched_from,
                "stdout": out,
                "stderr": err,
                "hint": "Check active assignments with 'colab sessions' or retry if Colab capacity is momentarily busy.",
            }
            if rc == 124:
                # Best-effort stop so a late-arriving allocation never becomes a zombie billable VM.
                _run_colab(colab_bin, ["stop", "-s", safe_session], auth_mode=auth_mode, timeout=30)
                payload["timeout_cleanup_attempted"] = True
            return payload

    rc, boot_out, boot_err = _bootstrap_ollama_on_colab(
        colab_bin=colab_bin,
        session=safe_session,
        auth_mode=auth_mode,
        pull_models=models_to_pull,
    )
    if rc != 0:
        err_payload = {
            "ok": False,
            "stage": "bootstrap_ollama",
            "exit_code": rc,
            "session": safe_session,
            "gpu": normalized_gpu,
            "stdout": boot_out,
            "stderr": boot_err,
        }
        if need_new_vm:
            return _rollback_new_vm(
                colab_bin, safe_session, normalized_gpu, auth_mode, err_payload, auto_cleanup_on_failure
            )
        return err_payload

    tunnel_pid, tunnel_err = _start_ssh_tunnel(
        colab_bin=colab_bin,
        session=safe_session,
        auth_mode=auth_mode,
        reset_known_hosts=need_new_vm,
    )
    if not tunnel_pid:
        err_payload = {
            "ok": False,
            "stage": "ssh_tunnel",
            "session": safe_session,
            "gpu": normalized_gpu,
            "port": COLAB_TUNNEL_PORT,
            "error": tunnel_err,
        }
        if need_new_vm:
            return _rollback_new_vm(
                colab_bin, safe_session, normalized_gpu, auth_mode, err_payload, auto_cleanup_on_failure
            )
        return err_payload

    _, available, _ = _query_colab_ollama_tags(timeout=3.0)
    new_state = {
        "session": safe_session,
        "gpu": normalized_gpu,
        "auth_mode": auth_mode,
        "tunnel_pid": tunnel_pid,
        "port": COLAB_TUNNEL_PORT,
        "endpoint": endpoint,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _save_state(new_state, session=safe_session)

    return {
        "ok": True,
        "reused": False,
        "switched_from": switched_from,
        "session": safe_session,
        "gpu": normalized_gpu,
        "port": COLAB_TUNNEL_PORT,
        "endpoint": endpoint,
        "tunnel_pid": tunnel_pid,
        "bootstrap_output": boot_out.strip(),
        "available_models": available,
        "reminder": f"Remember to call stop_colab_ollama('{safe_session}') when done to halt Compute Unit billing.",
    }


def _route_model_for_colab(model: str) -> str:
    """When delegating with gpu=..., route local provider prefixes cleanly to 'colab-ollama/<m>' (port 11436)."""
    if model.startswith(COLAB_PROVIDER_PREFIX):
        return model
    if model.startswith(LOCAL_FAST_PROVIDER_PREFIX):
        return COLAB_PROVIDER_PREFIX + model.removeprefix(LOCAL_FAST_PROVIDER_PREFIX)
    if model.startswith(LOCAL_PROVIDER_PREFIX):
        return COLAB_PROVIDER_PREFIX + model.removeprefix(LOCAL_PROVIDER_PREFIX)
    return f"{COLAB_PROVIDER_PREFIX}{model}"


def _run_opencode(
    opencode_bin: str,
    model: str,
    prompt: str,
    workspace_path: Path,
) -> tuple[int, str, str, bool]:
    """Execute a single opencode run invocation. Returns (exit_code, stdout, stderr, timed_out)."""
    env = _base_env([str(Path(opencode_bin).parent)])
    cmd = [opencode_bin, "run", "-m", model, prompt]
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(workspace_path),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=RUN_TIMEOUT_SECONDS)
            return proc.returncode, stdout, stderr, False
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                pass
            stdout, stderr = proc.communicate()
            timeout_msg = f"\n[opencode_mcp_bridge] Timed out after {RUN_TIMEOUT_SECONDS}s."
            return 124, stdout or "", f"{stderr or ''}{timeout_msg}".strip(), True
    except OSError as exc:
        return 127, "", str(exc), False


@mcp.tool()
def ensure_colab_ollama(
    gpu: str = "L4",
    session: str = DEFAULT_COLAB_SESSION,
    pull_models: list[str] | None = None,
    high_mem: bool = False,
    auth_mode: str = "oauth2",
    auto_cleanup_on_failure: bool = True,
) -> str:
    """Provision or switch the Colab GPU Ollama backend ('L4' <-> 'A100') and tunnel 127.0.0.1:11436.

    Inspects live Colab session state so switching tiers (e.g. L4 -> A100) always stops the
    mismatched GPU first and never double-bills or collides with local Ollama on ports 11434/11435.
    Automatically stops a newly provisioned VM if bootstrap or SSH tunneling fails unless
    `auto_cleanup_on_failure=False`.
    """
    result = _ensure_colab_ollama_impl(
        gpu=gpu,
        session=session,
        pull_models=pull_models,
        high_mem=high_mem,
        auth_mode=auth_mode,
        auto_cleanup_on_failure=auto_cleanup_on_failure,
    )
    return json.dumps(result, indent=2)


@mcp.tool()
def colab_ollama_status(
    session: str = DEFAULT_COLAB_SESSION,
    auth_mode: str = "oauth2",
) -> str:
    """Inspect Colab tunnel (127.0.0.1:11436), local Ollama (127.0.0.1:11434/11435), Colab session, and CU usage."""
    try:
        safe_session = _validate_session_name(session)
        _validate_auth_mode(auth_mode)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)}, indent=2)

    state = _load_state(safe_session)
    colab_reachable, colab_models, colab_err = _query_colab_ollama_tags(timeout=2.0)
    local_fast_reachable, local_fast_models, _ = _query_local_fast_ollama_tags(timeout=1.5)
    local_reachable, local_models, _ = _query_local_ollama_tags(timeout=1.5)
    tunnel_alive = _is_bridge_tunnel_pid(state.get("tunnel_pid"))

    colab_info: dict[str, Any] = {}
    try:
        colab_bin = _resolve_colab_binary()
        rc_s, out_s, err_s = _run_colab(colab_bin, ["status", "-s", safe_session], auth_mode=auth_mode, timeout=20)
        rc_u, out_u, err_u = _run_colab(colab_bin, ["usage"], auth_mode=auth_mode, timeout=20)
        status_str = (out_s or err_s).strip()
        colab_info = {
            "status_exit_code": rc_s,
            "live_gpu": _parse_hardware_from_status(status_str) if rc_s == 0 else None,
            "status": status_str,
            "usage_exit_code": rc_u,
            "usage": (out_u or err_u).strip(),
        }
    except FileNotFoundError as exc:
        colab_info = {"error": str(exc)}

    return json.dumps(
        {
            "tracked_state": state,
            "all_tracked_sessions": list(_load_all_states().keys()),
            "tunnel_alive": tunnel_alive,
            "colab_ollama_port": COLAB_TUNNEL_PORT,
            "colab_ollama_reachable": colab_reachable,
            "colab_ollama_models": colab_models,
            "colab_ollama_error": colab_err,
            "local_fast_port": LOCAL_FAST_OLLAMA_PORT,
            "local_fast_reachable": local_fast_reachable,
            "local_fast_models": local_fast_models,
            "local_ollama_port": LOCAL_OLLAMA_PORT,
            "local_ollama_reachable": local_reachable,
            "local_ollama_models": local_models,
            "colab": colab_info,
        },
        indent=2,
    )


@mcp.tool()
def stop_colab_ollama(
    session: str = DEFAULT_COLAB_SESSION,
    auth_mode: str = "oauth2",
) -> str:
    """Stop the local SSH tunnel (port 11436) and terminate the Colab GPU session to halt CU billing.

    Retains local tracking state if `colab stop` fails or times out so the user stays alerted
    that the remote VM may still be billing Compute Units.
    """
    try:
        safe_session = _validate_session_name(session)
        _validate_auth_mode(auth_mode)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)}, indent=2)

    state = _load_state(safe_session)
    prev_gpu = state.get("gpu")
    tunnel_stopped = _stop_tunnel_pid(state.get("tunnel_pid"))
    try:
        colab_bin = _resolve_colab_binary()
    except FileNotFoundError as exc:
        if state:
            state["tunnel_pid"] = None
            state["stop_error"] = str(exc)
            _save_state(state, session=safe_session)
        return json.dumps(
            {
                "ok": False,
                "session": safe_session,
                "tunnel_stopped": tunnel_stopped,
                "error": str(exc),
            },
            indent=2,
        )

    rc, out, err = _run_colab(colab_bin, ["stop", "-s", safe_session], auth_mode=auth_mode, timeout=60)
    combined = f"{out}\n{err}".strip()
    if rc == 0 or _is_session_not_found_output(combined):
        _cleanup_known_hosts(safe_session)
        _clear_state(safe_session)
        ok = rc == 0
    else:
        ok = False
        if state:
            state["tunnel_pid"] = None
            state["stop_error"] = combined
            _save_state(state, session=safe_session)

    _append_router_event(
        target="colab",
        subtarget=f"colab_{(prev_gpu or 'gpu').lower()}",
        model=f"Colab {prev_gpu or 'GPU'} VM stopped" if ok else f"Colab {prev_gpu or 'GPU'} stop failed",
        gpu=prev_gpu,
        port=COLAB_TUNNEL_PORT,
        status="stopped" if ok else "error",
        task_preview=f"Stop Colab session '{safe_session}'",
        reason="Halted Compute Unit billing" if ok else (combined[:140] or "colab stop failed"),
    )

    return json.dumps(
        {
            "ok": ok,
            "session": safe_session,
            "tunnel_stopped": tunnel_stopped,
            "exit_code": rc,
            "stdout": out.strip(),
            "stderr": err.strip(),
        },
        indent=2,
    )


def _build_opencode_prompt(task: str, workspace_path: Path) -> str:
    has_agents = (workspace_path / "AGENTS.md").is_file()
    has_handoff = (workspace_path / "HANDOFF.md").is_file()
    if has_agents and has_handoff:
        prefix = "Read AGENTS.md and HANDOFF.md first. Complete this task and update HANDOFF.md when done:\n\n"
    elif has_agents:
        prefix = "Read AGENTS.md first. Complete this task:\n\n"
    elif has_handoff:
        prefix = "Read HANDOFF.md first. Complete this task and update HANDOFF.md when done:\n\n"
    else:
        prefix = "Complete this task cleanly and run relevant verification checks:\n\n"
    return f"{prefix}{task}"


_SUPPRESS_DELEGATE_TELEMETRY = False


@mcp.tool()
def delegate_to_opencode(
    task: str,
    workspace_dir: str,
    model: str = DEFAULT_MODEL,
    gpu: str | None = None,
    auth_mode: str = "oauth2",
    session: str = DEFAULT_COLAB_SESSION,
    auto_cleanup_on_failure: bool = True,
) -> str:
    """Delegate a scoped coding task to OpenCode (Ollama) in workspace_dir.

    Pass `gpu` ('L4' or 'A100') to automatically ensure/switch the Colab GPU Ollama backend
    on 127.0.0.1:11436 (routing to the 'colab-ollama' provider). Validates `opencode`
    availability *before* provisioning a billable Colab VM. Falls back once to `devstral:24b`
    (auto-pulling on Colab if needed) or local 9B if the primary call exits non-zero or times out.
    """
    t0 = time.monotonic()
    try:
        safe_session = _validate_session_name(session)
        _validate_auth_mode(auth_mode)
        _validate_model_name(model)
    except ValueError as exc:
        return json.dumps(
            {
                "exit_code": 2,
                "model_succeeded": None,
                "attempted_models": [],
                "stdout": "",
                "stderr": str(exc),
            },
            indent=2,
        )

    workspace_path = Path(workspace_dir).expanduser().resolve()
    if not workspace_path.exists() or not workspace_path.is_dir():
        return json.dumps(
            {
                "exit_code": 2,
                "model_succeeded": None,
                "attempted_models": [],
                "stdout": "",
                "stderr": f"Workspace directory does not exist or is not a directory: {workspace_path}",
            },
            indent=2,
        )

    # Check opencode exists BEFORE spending any Compute Units allocating a Colab VM.
    try:
        opencode_bin = _resolve_opencode_binary()
    except FileNotFoundError as exc:
        return json.dumps(
            {
                "exit_code": 127,
                "model_succeeded": None,
                "attempted_models": [],
                "stdout": "",
                "stderr": str(exc),
            },
            indent=2,
        )

    def _emit_delegate_event(
        used_model: str,
        status: str,
        used_gpu: str | None,
        reason_text: str,
    ) -> None:
        if _SUPPRESS_DELEGATE_TELEMETRY:
            return
        target, subtarget, port = _classify_model_destination(used_model, used_gpu)
        _append_router_event(
            target=target,
            subtarget=subtarget,
            model=used_model,
            gpu=used_gpu,
            port=port,
            status=status,
            duration_ms=int((time.monotonic() - t0) * 1000),
            task_preview=task,
            reason=reason_text,
        )

    effective_model = model
    fallback_model = FALLBACK_MODEL
    colab_setup: dict[str, Any] | None = None
    routing_note: str | None = None
    if gpu:
        effective_model = (
            COLAB_DEFAULT_MODEL
            if model == DEFAULT_MODEL
            else _route_model_for_colab(model)
        )
        fallback_model = COLAB_FALLBACK_MODEL
        pull_target = effective_model.removeprefix(COLAB_PROVIDER_PREFIX)
        colab_setup = _ensure_colab_ollama_impl(
            gpu=gpu,
            session=safe_session,
            pull_models=[pull_target],
            auth_mode=auth_mode,
            auto_cleanup_on_failure=auto_cleanup_on_failure,
        )
        if not colab_setup.get("ok"):
            _emit_delegate_event(
                effective_model,
                "error",
                gpu,
                f"Colab {gpu} setup failed at {colab_setup.get('stage')}",
            )
            return json.dumps(
                {
                    "exit_code": 1,
                    "model_succeeded": None,
                    "attempted_models": [],
                    "colab_setup": colab_setup,
                    "stdout": "",
                    "stderr": "Failed to prepare Colab GPU Ollama backend before running OpenCode.",
                },
                indent=2,
            )
    elif model == DEFAULT_MODEL:
        colab_up, _, _ = _query_colab_ollama_tags(timeout=1.5)
        if not colab_up:
            effective_model = LOCAL_CPU_MODEL
            fallback_model = LOCAL_CPU_FALLBACK
            routing_note = (
                f"Colab GPU tunnel (:{COLAB_TUNNEL_PORT}) is offline; routed to CPU-friendly "
                f"{LOCAL_CPU_MODEL}. Pass gpu='L4' or run 'colab-gpu l4' for 30B GPU speed."
            )
    elif not model.startswith(COLAB_PROVIDER_PREFIX):
        fallback_model = LOCAL_CPU_FALLBACK

    active_gpu = gpu or (_load_state(safe_session).get("gpu") if effective_model.startswith(COLAB_PROVIDER_PREFIX) else None)
    prompt = _build_opencode_prompt(task, workspace_path)

    attempted_models = [effective_model]
    exit_code, stdout, stderr, timed_out = _run_opencode(
        opencode_bin=opencode_bin,
        model=effective_model,
        prompt=prompt,
        workspace_path=workspace_path,
    )

    if exit_code == 0:
        _emit_delegate_event(
            effective_model,
            "ok",
            active_gpu,
            routing_note or "Direct delegate_to_opencode execution",
        )
        return json.dumps(
            {
                "exit_code": exit_code,
                "model_succeeded": effective_model,
                "attempted_models": attempted_models,
                "fallback_used": False,
                "routing_note": routing_note,
                "colab_setup": colab_setup,
                "stdout": stdout,
                "stderr": stderr,
            },
            indent=2,
        )

    primary_failure = {
        "model": effective_model,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stderr": stderr,
    }

    if effective_model != fallback_model:
        fallback_pull_error: str | None = None
        if fallback_model.startswith(COLAB_PROVIDER_PREFIX):
            fb_target = fallback_model.removeprefix(COLAB_PROVIDER_PREFIX)
            _, avail, _ = _query_colab_ollama_tags(timeout=2.0)
            if fb_target not in avail and f"{fb_target}:latest" not in avail:
                try:
                    colab_bin = _resolve_colab_binary()
                    p_rc, p_out, p_err = _run_colab_fallback_pull(
                        colab_bin, safe_session, auth_mode, fb_target
                    )
                    if p_rc != 0:
                        fallback_pull_error = (p_err or p_out).strip()
                except Exception as exc:
                    fallback_pull_error = str(exc)

        if fallback_pull_error is not None:
            _emit_delegate_event(
                effective_model,
                "error",
                active_gpu,
                f"Primary failed (exit={exit_code}); fallback pull error: {fallback_pull_error[:100]}",
            )
            return json.dumps(
                {
                    "exit_code": exit_code,
                    "model_succeeded": None,
                    "attempted_models": attempted_models,
                    "fallback_used": False,
                    "fallback_pull_error": fallback_pull_error,
                    "routing_note": routing_note,
                    "primary_failure": primary_failure,
                    "colab_setup": colab_setup,
                    "timed_out": timed_out,
                    "stdout": stdout,
                    "stderr": stderr,
                },
                indent=2,
            )

        attempted_models.append(fallback_model)
        fb_code, fb_stdout, fb_stderr, fb_timed_out = _run_opencode(
            opencode_bin=opencode_bin,
            model=fallback_model,
            prompt=prompt,
            workspace_path=workspace_path,
        )
        _emit_delegate_event(
            fallback_model if fb_code == 0 else effective_model,
            "fallback" if fb_code == 0 else "error",
            active_gpu if fallback_model.startswith(COLAB_PROVIDER_PREFIX) else None,
            f"Fell back from {effective_model} -> {fallback_model} (exit={fb_code})",
        )
        return json.dumps(
            {
                "exit_code": fb_code,
                "model_succeeded": fallback_model if fb_code == 0 else None,
                "attempted_models": attempted_models,
                "fallback_used": True,
                "routing_note": routing_note,
                "primary_failure": primary_failure,
                "colab_setup": colab_setup,
                "timed_out": fb_timed_out,
                "stdout": fb_stdout,
                "stderr": fb_stderr,
            },
            indent=2,
        )

    _emit_delegate_event(
        effective_model,
        "error",
        active_gpu,
        f"OpenCode exited {exit_code}" + (" (timeout)" if timed_out else ""),
    )
    return json.dumps(
        {
            "exit_code": exit_code,
            "model_succeeded": None,
            "attempted_models": attempted_models,
            "fallback_used": False,
            "routing_note": routing_note,
            "colab_setup": colab_setup,
            "timed_out": timed_out,
            "stdout": stdout,
            "stderr": stderr,
        },
        indent=2,
    )


def _run_colab_fallback_pull(
    colab_bin: str,
    session: str,
    auth_mode: str,
    model_name: str,
) -> tuple[int, str, str]:
    """Pull fallback model onto the running Colab Ollama VM before retrying."""
    return _bootstrap_ollama_on_colab(
        colab_bin=colab_bin,
        session=session,
        auth_mode=auth_mode,
        pull_models=[model_name],
    )


def _extract_min_percentage(data: Any) -> float | None:
    """Safely extract the lowest remaining-quota percentage from `agy usage --json` output.

    Excludes booleans and non-percentage counters (limits/resets/seconds/credits/tokens/requests),
    and inverts `used`/`consumed` percentages and ratios into remaining percentages.
    """
    found: list[float] = []

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                lk = k.lower()
                if isinstance(v, bool):
                    continue
                if isinstance(v, (int, float)):
                    has_pct = any(tok in lk for tok in ("pct", "percent", "percentage"))
                    has_ratio = any(tok in lk for tok in ("ratio", "fraction"))
                    has_used = any(tok in lk for tok in ("used", "consumed"))
                    has_remain = any(tok in lk for tok in ("remain", "available", "left"))
                    is_excluded = any(tok in lk for tok in _EXCLUDED_QUOTA_KEY_TOKENS)

                    if is_excluded and not (has_pct or has_ratio):
                        continue
                    if not (has_pct or has_ratio or has_used or has_remain):
                        continue

                    val = float(v)
                    if has_ratio and not has_pct and 0.0 <= val <= 1.0:
                        val *= 100.0
                    elif (has_remain or has_used) and not has_pct and 0.0 <= val <= 1.0:
                        val *= 100.0
                    if not (0.0 <= val <= 100.0):
                        continue
                    if has_used and not has_remain:
                        val = 100.0 - val
                    found.append(val)
                else:
                    _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)
        elif isinstance(obj, str):
            for m in re.finditer(
                r"(\d+(?:\.\d+)?)\s*%(?:\s*(used|consumed|remaining|left|available))?",
                obj,
                re.I,
            ):
                val = float(m.group(1))
                if not (0.0 <= val <= 100.0):
                    continue
                suffix = (m.group(2) or "").lower()
                if suffix in ("used", "consumed"):
                    val = 100.0 - val
                found.append(val)

    _walk(data)
    return min(found) if found else None


def _query_agy_usage(timeout: int = 15) -> dict[str, Any]:
    """Query Antigravity CLI quota via `agy usage --json` if available on PATH."""
    try:
        agy_bin = _resolve_binary(
            "agy",
            [
                Path.home() / ".local" / "bin" / "agy",
                Path("/usr/local/bin/agy"),
            ],
        )
    except FileNotFoundError:
        return {
            "available": False,
            "min_remaining_pct": None,
            "note": "Antigravity CLI ('agy') not found on PATH; install agy CLI for live quota polling.",
        }

    try:
        proc = subprocess.run(
            [agy_bin, "usage", "--json"],
            stdin=subprocess.DEVNULL,
            env=_base_env([str(Path(agy_bin).parent)]),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"available": True, "min_remaining_pct": None, "error": "agy usage timed out"}

    raw_out = (proc.stdout or proc.stderr or "").strip()
    if proc.returncode != 0:
        return {
            "available": True,
            "exit_code": proc.returncode,
            "min_remaining_pct": None,
            "error": raw_out[-1500:],
        }

    parsed: Any = raw_out
    if proc.stdout:
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError:
            parsed = raw_out

    return {
        "available": True,
        "exit_code": proc.returncode,
        "min_remaining_pct": _extract_min_percentage(parsed),
        "raw": parsed if isinstance(parsed, (dict, list)) else raw_out[-1500:],
    }


def _parse_colab_cu_balance(usage_text: str) -> float | None:
    match = re.search(
        r"Current balance:\s*([0-9][0-9,]*(?:\.[0-9]+)?)\s*compute units",
        usage_text,
        re.I,
    )
    if not match:
        return None
    return float(match.group(1).replace(",", ""))


def _collect_usage_and_budget(
    session: str = DEFAULT_COLAB_SESSION,
    auth_mode: str = "oauth2",
) -> dict[str, Any]:
    """Aggregate live Antigravity quota, Colab Compute Units, active GPU, and local Ollama health."""
    state = _load_state(session)
    agy_info = _query_agy_usage()
    colab_up, colab_models, _ = _query_colab_ollama_tags(timeout=1.5)
    local_fast_up, local_fast_models, _ = _query_local_fast_ollama_tags(timeout=1.5)
    local_cpu_up, local_cpu_models, _ = _query_local_ollama_tags(timeout=1.5)

    live_gpu: str | None = None
    cu_balance: float | None = None
    colab_usage_raw = ""
    colab_available = False
    colab_authenticated = False
    try:
        colab_bin = _resolve_colab_binary()
        colab_available = True
        rc_s, out_s, err_s = _run_colab(colab_bin, ["status", "-s", session], auth_mode=auth_mode, timeout=15)
        if rc_s == 0:
            live_gpu = _parse_hardware_from_status(f"{out_s}\n{err_s}")
        rc_u, out_u, err_u = _run_colab(colab_bin, ["usage"], auth_mode=auth_mode, timeout=15)
        colab_usage_raw = (out_u or err_u).strip()
        low_usage = colab_usage_raw.lower()
        colab_authenticated = (
            rc_u == 0
            and "no valid default credentials" not in low_usage
            and "not authenticated" not in low_usage
        )
        if colab_authenticated:
            cu_balance = _parse_colab_cu_balance(colab_usage_raw)
    except FileNotFoundError:
        colab_usage_raw = "colab CLI not installed"

    min_pct = agy_info.get("min_remaining_pct")
    if min_pct is not None and min_pct < 15.0:
        posture = "OFFLOAD_ONLY"
    elif min_pct is not None and min_pct < 40.0:
        posture = "CONSERVE"
    else:
        posture = "NORMAL"

    return {
        "posture": posture,
        "antigravity": agy_info,
        "colab": {
            "cli_available": colab_available,
            "authenticated": colab_authenticated,
            "cu_balance": cu_balance,
            "cu_low": (cu_balance is not None and cu_balance < 100.0),
            "live_gpu": live_gpu,
            "tunnel_alive": _is_bridge_tunnel_pid(state.get("tunnel_pid")),
            "colab_ollama_port": COLAB_TUNNEL_PORT,
            "colab_ollama_reachable": colab_up,
            "colab_ollama_models": colab_models,
            "usage_summary": colab_usage_raw,
        },
        "local_fast": {
            "port": LOCAL_FAST_OLLAMA_PORT,
            "reachable": local_fast_up,
            "models": local_fast_models,
        },
        "local_cpu": {
            "port": LOCAL_OLLAMA_PORT,
            "reachable": local_cpu_up,
            "models": local_cpu_models,
        },
    }


def _classify_task_and_choose_route(
    task: str,
    budget: dict[str, Any],
    complexity: str = "auto",
) -> dict[str, Any]:
    """Deterministically choose the best execution tier based on task complexity and live budget."""
    text = task.lower()
    posture = budget.get("posture", "NORMAL")
    colab = budget.get("colab", {})
    local_fast = budget.get("local_fast", {})
    local_cpu = budget.get("local_cpu", {})
    cu_balance = colab.get("cu_balance")
    colab_authed = bool(colab.get("authenticated", cu_balance is not None))
    colab_routable = bool(colab.get("cli_available") and colab_authed)
    cu_ok = colab_authed and (cu_balance is None or cu_balance >= 50.0)
    a100_cu_ok = colab_authed and (cu_balance is None or cu_balance >= 100.0)

    def _local_fallback_choice(reason_prefix: str, comp_label: str) -> dict[str, Any] | None:
        if local_fast.get("reachable"):
            return {
                "action": "delegate",
                "tier": "local_fast",
                "complexity": comp_label,
                "model": LOCAL_CPU_MODEL,
                "gpu": None,
                "reason": f"{reason_prefix} local TinyOffice qwen3.5:4b ($0 Antigravity quota, 0 Colab CU).",
            }
        if local_cpu.get("reachable"):
            return {
                "action": "delegate",
                "tier": "local_cpu",
                "complexity": comp_label,
                "model": LOCAL_CPU_FALLBACK,
                "gpu": None,
                "reason": f"{reason_prefix} local TinyOffice CPU Ollama on :{LOCAL_OLLAMA_PORT} ($0 Antigravity quota, 0 Colab CU).",
            }
        return None

    # Determine complexity tier
    comp = complexity.strip().lower()
    if comp not in ("auto", "light", "medium", "heavy", "architect"):
        comp = "auto"

    if comp == "auto":
        architect_signals = (
            "architect", "system design", "security audit", "vulnerability",
            "race condition", "deadlock", "root cause", "production incident",
            "migration plan", "design spec", "threat model", "cross-service",
        )
        heavy_signals = (
            "64k", "entire codebase", "whole repo", "all files", "fine-tune",
            "train model", "benchmark", "large refactor", "multi-module",
            "rewrite", "pytorch", "transformers", "cuda", "full audit",
        )
        light_signals = (
            "docstring", "comment", "format", "lint", "typo", "rename",
            "parse log", "log pars", "small script", "one-liner", "readme",
            "markdown", "summarize", "json", "csv", "quick fix", "boilerplate",
            "helper function", "single test",
        )
        if any(k in text for k in architect_signals):
            comp = "architect"
        elif len(task) > 2500 or any(k in text for k in heavy_signals):
            comp = "heavy"
        elif len(task) < 450 and any(k in text for k in light_signals):
            comp = "light"
        else:
            comp = "medium"

    if comp == "architect":
        if posture != "OFFLOAD_ONLY":
            return {
                "action": "handle_in_antigravity",
                "tier": "antigravity",
                "complexity": comp,
                "model": "antigravity-orchestrator",
                "gpu": None,
                "reason": f"High-stakes architectural/debugging task and Antigravity posture is {posture}.",
            }
        if colab_routable and cu_ok:
            gpu = "A100" if a100_cu_ok else "L4"
            return {
                "action": "delegate",
                "tier": f"colab_{gpu.lower()}",
                "complexity": comp,
                "model": COLAB_DEFAULT_MODEL,
                "gpu": gpu,
                "reason": f"Antigravity quota is critically low ({posture}); offloading complex task to Colab {gpu}.",
            }
        local_choice = _local_fallback_choice(
            f"Antigravity quota is {posture} and Colab is unavailable; routed to",
            comp,
        )
        if local_choice:
            return local_choice
        return {
            "action": "handle_in_antigravity",
            "tier": "antigravity",
            "complexity": comp,
            "model": "antigravity-orchestrator",
            "gpu": None,
            "reason": f"Posture is {posture}, but Colab is unauthenticated/unavailable and local Ollama is offline.",
        }

    if comp == "light":
        local_choice = _local_fallback_choice("Lightweight task routed to", comp)
        if local_choice:
            return local_choice
        if colab.get("colab_ollama_reachable"):
            return {
                "action": "delegate",
                "tier": "colab_active",
                "complexity": comp,
                "model": COLAB_DEFAULT_MODEL,
                "gpu": None,
                "reason": "Reusing already-running Colab GPU session for lightweight task.",
            }

    if comp == "heavy":
        if colab_routable and a100_cu_ok:
            return {
                "action": "delegate",
                "tier": "colab_a100",
                "complexity": comp,
                "model": COLAB_DEFAULT_MODEL,
                "gpu": "A100",
                "reason": "Heavy/64K task routed to Colab A100 (40 GB VRAM, stops L4 first if active).",
            }
        if colab_routable and cu_ok:
            return {
                "action": "delegate",
                "tier": "colab_l4",
                "complexity": comp,
                "model": COLAB_DEFAULT_MODEL,
                "gpu": "L4",
                "reason": "Heavy task routed to Colab L4 (conserving remaining Colab CU balance).",
            }

    # Medium coding task (or fallback when Colab unavailable for heavy/light)
    if colab.get("colab_ollama_reachable"):
        active_gpu = colab.get("live_gpu") or "L4"
        return {
            "action": "delegate",
            "tier": f"colab_{active_gpu.lower()}",
            "complexity": comp,
            "model": COLAB_DEFAULT_MODEL,
            "gpu": None,
            "reason": f"Reusing active Colab {active_gpu} session on :{COLAB_TUNNEL_PORT} ($0 Antigravity quota).",
        }
    if posture == "CONSERVE" and local_fast.get("reachable") and comp == "medium" and colab.get("cu_low"):
        return {
            "action": "delegate",
            "tier": "local_fast",
            "complexity": comp,
            "model": LOCAL_CPU_MODEL,
            "gpu": None,
            "reason": "CONSERVE posture with low Colab CU; routing medium task to local qwen3.5:4b.",
        }
    if colab_routable and cu_ok:
        return {
            "action": "delegate",
            "tier": "colab_l4",
            "complexity": comp,
            "model": COLAB_DEFAULT_MODEL,
            "gpu": "L4",
            "reason": f"Standard coding task ({posture} posture) routed to Colab L4 qwen3-coder:30b ($0 Antigravity quota).",
        }
    local_choice = _local_fallback_choice("Colab unauthenticated/low CU; routed to", comp)
    if local_choice:
        return local_choice

    return {
        "action": "handle_in_antigravity",
        "tier": "antigravity",
        "complexity": comp,
        "model": "antigravity-orchestrator",
        "gpu": None,
        "reason": "No local Ollama or authenticated Colab backend available; handle directly in Antigravity.",
    }


def _sanitize_task_preview(text: str, max_len: int = 110) -> str:
    clean = " ".join((text or "").split())
    clean = _SECRET_PREVIEW_RE.sub("[REDACTED]", clean)
    if len(clean) > max_len:
        return clean[: max_len - 1].rstrip() + "…"
    return clean


def _classify_model_destination(model: str, gpu: str | None = None) -> tuple[str, str, int | None]:
    m = (model or "").strip()
    if m.startswith(COLAB_PROVIDER_PREFIX) or gpu:
        tier_suffix = (gpu or "gpu").lower()
        return ("colab", f"colab_{tier_suffix}", COLAB_TUNNEL_PORT)
    if m.startswith(LOCAL_FAST_PROVIDER_PREFIX):
        return ("local", "local_fast", LOCAL_FAST_OLLAMA_PORT)
    if m.startswith(LOCAL_PROVIDER_PREFIX):
        return ("local", "local_cpu", LOCAL_OLLAMA_PORT)
    return ("antigravity", "orchestrator", None)


def _append_router_event(
    *,
    target: str,
    subtarget: str,
    model: str,
    status: str = "ok",
    gpu: str | None = None,
    port: int | None = None,
    complexity: str | None = None,
    posture: str | None = None,
    duration_ms: int | None = None,
    task_preview: str = "",
    reason: str = "",
    cu_balance: float | None = None,
    source: str = "bridge",
) -> None:
    """Append one JSONL routing telemetry record (0600 atomic write, capped at MAX_ROUTER_EVENTS)."""
    try:
        event = {
            "id": f"evt_{uuid.uuid4().hex[:10]}",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source": source,
            "target": target,
            "subtarget": subtarget,
            "model": model,
            "gpu": gpu,
            "port": port,
            "complexity": complexity,
            "posture": posture,
            "status": status,
            "duration_ms": duration_ms,
            "task_preview": _sanitize_task_preview(task_preview),
            "reason": _sanitize_task_preview(reason, max_len=160),
            "cu_balance": cu_balance,
        }
        ROUTER_EVENTS_FILE.parent.mkdir(parents=True, exist_ok=True)
        existing: list[str] = []
        if ROUTER_EVENTS_FILE.is_file():
            existing = [
                ln for ln in ROUTER_EVENTS_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()
            ]
        existing.append(json.dumps(event, separators=(",", ":")))
        if len(existing) > MAX_ROUTER_EVENTS:
            existing = existing[-MAX_ROUTER_EVENTS:]
        fd, tmp = tempfile.mkstemp(prefix=".router_events.", dir=str(ROUTER_EVENTS_FILE.parent))
        try:
            os.chmod(tmp, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("\n".join(existing) + "\n")
            os.replace(tmp, ROUTER_EVENTS_FILE)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    except Exception:
        # Telemetry must never fail a real coding request.
        pass


def _clear_router_events() -> None:
    try:
        if ROUTER_EVENTS_FILE.exists():
            ROUTER_EVENTS_FILE.unlink()
    except OSError:
        pass


def _read_router_event_list() -> list[dict[str, Any]]:
    if not ROUTER_EVENTS_FILE.is_file():
        return []
    events: list[dict[str, Any]] = []
    try:
        for line in ROUTER_EVENTS_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    events.append(item)
            except json.JSONDecodeError:
                continue
    except OSError:
        return []
    return events


@mcp.tool()
def get_usage_and_budget(
    session: str = DEFAULT_COLAB_SESSION,
    auth_mode: str = "oauth2",
) -> str:
    """Monitor live Antigravity quota (via `agy usage`), Colab Compute Units, active GPU, and local Ollama health.

    Returns a budget posture (`NORMAL`, `CONSERVE`, or `OFFLOAD_ONLY`) so Antigravity can
    autonomously decide when to keep work in Antigravity vs. offload to local Qwen or Colab L4/A100.
    """
    try:
        safe_session = _validate_session_name(session)
        _validate_auth_mode(auth_mode)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)}, indent=2)
    return json.dumps(_collect_usage_and_budget(session=safe_session, auth_mode=auth_mode), indent=2)


@mcp.tool()
def smart_route_and_execute(
    task: str,
    workspace_dir: str,
    complexity: str = "auto",
    dry_run: bool = False,
    auto_stop_colab: bool = False,
    session: str = DEFAULT_COLAB_SESSION,
    auth_mode: str = "oauth2",
) -> str:
    """Autonomously inspect live usage/budget, choose the optimal model/GPU tier, and execute the task.

    - complexity: 'auto' (default), 'light', 'medium', 'heavy', or 'architect'
    - dry_run: if True, returns the routing recommendation without executing
    - auto_stop_colab: if True and a Colab GPU was provisioned for this task, tears it down immediately after
      (even if execution raises an error). Automatically falls back from A100 to L4 once on allocation refusal/timeout.
    """
    global _SUPPRESS_DELEGATE_TELEMETRY
    t0 = time.monotonic()
    try:
        safe_session = _validate_session_name(session)
        _validate_auth_mode(auth_mode)
    except ValueError as exc:
        return json.dumps({"executed": False, "ok": False, "error": str(exc)}, indent=2)

    budget = _collect_usage_and_budget(session=safe_session, auth_mode=auth_mode)
    decision = _classify_task_and_choose_route(task=task, budget=budget, complexity=complexity)

    if dry_run or decision["action"] == "handle_in_antigravity":
        tgt, sub, port = _classify_model_destination(decision["model"], decision.get("gpu"))
        _append_router_event(
            target=tgt,
            subtarget=sub,
            model=decision["model"],
            gpu=decision.get("gpu"),
            port=port,
            complexity=decision.get("complexity"),
            posture=budget["posture"],
            status="dry_run" if dry_run else "ok",
            duration_ms=int((time.monotonic() - t0) * 1000),
            task_preview=task,
            reason=decision["reason"],
            cu_balance=budget["colab"].get("cu_balance"),
        )
        return json.dumps(
            {
                "decision": decision,
                "budget_posture": budget["posture"],
                "colab_cu_balance": budget["colab"].get("cu_balance"),
                "executed": False,
                "summary": f"{decision['action']} -> {decision['tier']} ({decision['model']}): {decision['reason']}",
            },
            indent=2,
        )

    provisioned_gpu = decision["gpu"]
    a100_fallback_to_l4 = False
    a100_failure: dict[str, Any] | None = None
    exec_result: dict[str, Any] = {}
    teardown_result: dict[str, Any] | None = None

    prev_suppress = _SUPPRESS_DELEGATE_TELEMETRY
    _SUPPRESS_DELEGATE_TELEMETRY = True
    try:
        exec_json = delegate_to_opencode(
            task=task,
            workspace_dir=workspace_dir,
            model=decision["model"],
            gpu=provisioned_gpu,
            auth_mode=auth_mode,
            session=safe_session,
        )
        exec_result = json.loads(exec_json)

        cu_balance = budget["colab"].get("cu_balance")
        cu_ok = cu_balance is None or cu_balance >= 50.0
        setup_info = exec_result.get("colab_setup") or {}
        if (
            provisioned_gpu == "A100"
            and not setup_info.get("ok")
            and setup_info.get("stage") == "colab_new"
            and cu_ok
        ):
            a100_fallback_to_l4 = True
            a100_failure = setup_info
            provisioned_gpu = "L4"
            exec_json = delegate_to_opencode(
                task=task,
                workspace_dir=workspace_dir,
                model=decision["model"],
                gpu="L4",
                auth_mode=auth_mode,
                session=safe_session,
            )
            exec_result = json.loads(exec_json)
    finally:
        _SUPPRESS_DELEGATE_TELEMETRY = prev_suppress
        if auto_stop_colab and provisioned_gpu:
            teardown_result = json.loads(stop_colab_ollama(session=safe_session, auth_mode=auth_mode))

    effective_tier = "colab_l4" if a100_fallback_to_l4 else decision["tier"]
    succeeded = exec_result.get("model_succeeded")
    final_model = succeeded or decision["model"]
    final_tgt, final_sub, final_port = _classify_model_destination(final_model, provisioned_gpu)
    if exec_result.get("exit_code") == 0:
        ev_status = "fallback" if (a100_fallback_to_l4 or exec_result.get("fallback_used")) else "ok"
    else:
        ev_status = "error"
    _append_router_event(
        target=final_tgt,
        subtarget=final_sub,
        model=final_model,
        gpu=provisioned_gpu,
        port=final_port,
        complexity=decision.get("complexity"),
        posture=budget["posture"],
        status=ev_status,
        duration_ms=int((time.monotonic() - t0) * 1000),
        task_preview=task,
        reason=(
            f"A100 -> L4 fallback: {decision['reason']}"
            if a100_fallback_to_l4
            else decision["reason"]
        ),
        cu_balance=budget["colab"].get("cu_balance"),
    )

    summary = (
        f"Routed to {effective_tier} ({final_model}) "
        f"[posture={budget['posture']}, exit={exec_result.get('exit_code')}]: {decision['reason']}"
    )
    return json.dumps(
        {
            "decision": decision,
            "budget_posture": budget["posture"],
            "colab_cu_balance": budget["colab"].get("cu_balance"),
            "executed": True,
            "a100_fallback_to_l4": a100_fallback_to_l4,
            "a100_failure": a100_failure,
            "execution": exec_result,
            "auto_stop_result": teardown_result,
            "summary": summary,
        },
        indent=2,
    )


if __name__ == "__main__":
    mcp.run()
```
<!-- END FILE: scripts/opencode_mcp_bridge.py -->

### 6.3 `colab-gpu` CLI Controller (`scripts/colab_gpu_cli.py`)

- **Repository Path:** `scripts/colab_gpu_cli.py`
- **Installed / Runtime Location:** `~/.gemini/colab_gpu_cli.py` (invoked by `~/.local/bin/colab-gpu`)
- **Size:** `208` lines (`8,240` bytes)

<!-- BEGIN FILE: scripts/colab_gpu_cli.py -->
```python
#!/usr/bin/env python3
"""Interactive & CLI controller for dynamic Colab GPU (L4 <-> A100) Ollama sessions."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

BRIDGE_CANDIDATES = [
    Path.home() / ".gemini" / "opencode_mcp_bridge.py",
    Path(__file__).resolve().parent / "opencode_mcp_bridge.py",
]


def _load_bridge():
    for candidate in BRIDGE_CANDIDATES:
        if candidate.is_file():
            spec = importlib.util.spec_from_file_location("opencode_mcp_bridge", str(candidate))
            assert spec and spec.loader
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    print(
        "ERROR: Could not find opencode_mcp_bridge.py in ~/.gemini/ or scripts/.\n"
        "Run: bash scripts/setup_tinyoffice.sh",
        file=sys.stderr,
    )
    sys.exit(1)


def _print_banner(session: str = "ollama-coder") -> None:
    mod = _load_bridge()
    state = mod._load_state(session)
    colab_up, colab_models, _ = mod._query_colab_ollama_tags(timeout=1.5)
    local_up, local_models, _ = mod._query_local_ollama_tags(timeout=1.0)
    tunnel_ok = mod._is_bridge_tunnel_pid(state.get("tunnel_pid"))
    if state.get("stop_error"):
        gpu = f"{state.get('gpu', 'UNKNOWN')} (STOP FAILED — MAY STILL BE BILLING!)"
    elif state.get("gpu") and not tunnel_ok:
        gpu = f"{state.get('gpu')} (tunnel down — check `colab-gpu status`)"
    else:
        gpu = state.get("gpu", "None (Idle)")
    tunnel = "UP" if tunnel_ok else "DOWN"
    colab_state = (
        f"ONLINE ({', '.join(colab_models) if colab_models else 'ready, no models pulled'})"
        if colab_up
        else "OFFLINE"
    )
    local_state = (
        f"ONLINE ({len(local_models)} local model(s))" if local_up else "OFFLINE"
    )

    print(
        "\n"
        "=====================================================================\n"
        "  Colab GPU Terminal — Antigravity + OpenCode + Ollama 64K (L4/A100)\n"
        "=====================================================================\n"
        f"  Active Colab GPU : {gpu}\n"
        f"  Colab Tunnel     : {tunnel} (127.0.0.1:{mod.COLAB_TUNNEL_PORT})\n"
        f"  Colab Ollama API : {colab_state}\n"
        f"  Local Ollama API : {local_state} (127.0.0.1:{mod.LOCAL_OLLAMA_PORT})\n"
        "---------------------------------------------------------------------\n"
        "  Quick Commands:\n"
        "    colab-gpu auth     -> Sign in to Google Colab (one-time OAuth)\n"
        "    colab-gpu l4       -> Start/reuse L4 (24 GB, ~1.54-1.94 CU/hr)\n"
        "    colab-gpu a100     -> Switch to A100 (40 GB, stops L4 first!)\n"
        "    colab-gpu t4       -> Start T4 (16 GB, ~1.07-1.19 CU/hr)\n"
        "    colab-gpu status   -> Show GPU, Colab & local models, CU balance\n"
        "    colab-gpu budget   -> Show Antigravity quota + Colab CU + auto-router posture\n"
        "    colab-gpu drive    -> Mount Google Drive to cache Ollama models\n"
        "    colab-gpu ssh      -> Open live shell inside Colab GPU VM\n"
        "    colab-gpu stop     -> Stop tunnel & Colab VM (halt CU billing!)\n"
        "    opencode           -> Launch OpenCode (colab-ollama / ollama)\n"
        "=====================================================================\n"
    )


def _require_tty(command_name: str) -> None:
    if not sys.stdin.isatty():
        print(
            f"ERROR: 'colab-gpu {command_name}' requires an interactive terminal (TTY). "
            "Do not invoke interactive auth/ssh/drivemount commands from automated agents.",
            file=sys.stderr,
        )
        sys.exit(2)


def _run_interactive_colab(mod, args: list[str], auth_mode: str) -> int:
    colab_bin = mod._resolve_colab_binary()
    env = mod._base_env([str(Path(colab_bin).parent)])
    cmd = [colab_bin, f"--auth={auth_mode}", *args]
    return subprocess.call(cmd, env=env)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="colab-gpu",
        description="Manage dynamic Google Colab GPU (L4 <-> A100) Ollama 64K sessions.",
    )
    parser.add_argument(
        "--auth",
        choices=("oauth2", "adc"),
        default=os.environ.get("COLAB_GPU_AUTH", "oauth2"),
        help="Colab CLI authentication mode (default: oauth2, or $COLAB_GPU_AUTH).",
    )
    parser.add_argument(
        "--session",
        "-s",
        default="ollama-coder",
        help="Colab session name (default: ollama-coder).",
    )

    sub = parser.add_subparsers(dest="command")

    sub.add_parser("banner", help="Display status banner and quick-reference commands.")
    sub.add_parser("auth", help="Run interactive 'colab whoami' to sign in to Google Colab.")
    sub.add_parser("status", help="Show tunnel, Ollama models, Colab session, and CU usage.")
    sub.add_parser("budget", help="Show live Antigravity quota, Colab CU, local Ollama & routing posture.")
    sub.add_parser("stop", help="Stop tunnel and terminate Colab VM immediately.")
    sub.add_parser("ssh", help="Open an interactive shell inside the running Colab GPU VM.")
    sub.add_parser("drive", help="Interactively mount Google Drive at /content/drive for model caching.")

    for tier in ("l4", "a100", "t4"):
        p = sub.add_parser(tier, help=f"Ensure or switch Colab Ollama backend to {tier.upper()} GPU.")
        if tier in ("a100", "t4"):
            p.add_argument(
                "--high-mem",
                action="store_true",
                help="Request high-RAM shape (+19%% CU burn; only use when memory strictly requires it).",
            )
        p.add_argument(
            "--models",
            nargs="*",
            default=None,
            help="Models to pull on Colab (default: qwen3-coder:30b; pass --models with no args to skip pull).",
        )

    args = parser.parse_args(argv)
    mod = _load_bridge()

    try:
        safe_session = mod._validate_session_name(args.session)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not args.command or args.command == "banner":
        _print_banner(session=safe_session)
        return 0

    if args.command == "auth":
        _require_tty("auth")
        return _run_interactive_colab(mod, ["whoami"], auth_mode=args.auth)

    if args.command == "ssh":
        _require_tty("ssh")
        return _run_interactive_colab(mod, ["ssh", "-s", safe_session], auth_mode=args.auth)

    if args.command == "drive":
        _require_tty("drive")
        rc = _run_interactive_colab(mod, ["drivemount", "-s", safe_session], auth_mode=args.auth)
        if rc == 0:
            print(
                "\nGoogle Drive mounted for this Colab VM session!\n"
                "Re-run `colab-gpu l4` (or `a100`) on this same VM to automatically restart Ollama\n"
                "using /content/drive/MyDrive/ollama_models. Note: Drive mounts are per-VM and must\n"
                "be re-mounted after creating a brand-new session."
            )
        return rc

    if args.command == "status":
        print(mod.colab_ollama_status(session=safe_session, auth_mode=args.auth))
        return 0

    if args.command == "budget":
        print(mod.get_usage_and_budget(session=safe_session, auth_mode=args.auth))
        return 0

    if args.command == "stop":
        out = mod.stop_colab_ollama(session=safe_session, auth_mode=args.auth)
        print(out)
        return 0 if json.loads(out).get("ok") else 1

    if args.command in ("l4", "a100", "t4"):
        gpu = args.command.upper()
        high_mem = bool(getattr(args, "high_mem", False))
        print(f"[colab-gpu] Ensuring Colab {gpu} Ollama 64K session '{safe_session}' (stopping mismatched GPU if any)...")
        out = mod.ensure_colab_ollama(
            gpu=gpu,
            session=safe_session,
            pull_models=args.models,
            high_mem=high_mem,
            auth_mode=args.auth,
        )
        print(out)
        return 0 if json.loads(out).get("ok") else 1

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
```
<!-- END FILE: scripts/colab_gpu_cli.py -->

### 6.4 Global Always-On Antigravity Routing Rule (`scripts/auto-model-router.md`)

- **Repository Path:** `scripts/auto-model-router.md`
- **Installed / Runtime Location:** `~/.gemini/config/rules/auto-model-router.md`
- **Size:** `34` lines (`5,214` bytes)

<!-- BEGIN FILE: scripts/auto-model-router.md -->
```markdown
---
trigger: always_on
description: "Autonomously monitor Antigravity/Colab usage and route each task to the optimal model tier (Antigravity, local Qwen, Colab L4, or Colab A100) without asking the user to pick models."
---

# Autonomous Usage-Aware Model Routing Rule

You are paired with the `opencode-local-coder` MCP server (`get_usage_and_budget`, `smart_route_and_execute`, `delegate_to_opencode`, `ensure_colab_ollama`, `colab_ollama_status`, `stop_colab_ollama`), which monitors Antigravity quota (when `agy` CLI is installed), Google Colab Compute Units, and local Ollama models, and logs every route to `~/.gemini/router_events.jsonl` for the always-on lower-right desktop widget (`model-router-hud`). The user does **not** want to manually choose models — **make routing decisions autonomously** and state your choice in one brief line.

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
5. **Offline Mode (Antigravity quota + AI credits exhausted):**
   - When the App shows "individual quota reached — upgrade / top up", Antigravity itself can no longer respond or route (App BYOK accepts Gemini API keys only, so the App chat cannot switch to Ollama/Colab).
   - The user continues via the desktop **Offline Mode** toggle (double-click the lower-right widget, right-click → *Offline Mode (Local/Colab)*, the *Antigravity Offline Mode* desktop icon, or `agy-offline on [--colab l4|a100] [--sdk]`). It auto-picks Colab `qwen3-coder:30b` (:11436) → `ollama-fast/qwen3.5:4b` (:11435) → local CPU (:11434), opens the **OpenCode Desktop GUI** (Antigravity-like sessions sidebar, chat composer, model picker, diffs; falls back to the OpenCode web UI in the browser, then the terminal via `--ui web|tui`) with that model set as the OpenCode default and a pre-seeded session `Offline Mode · <project>` that reads `AGENTS.md`/`HANDOFF.md`, and the widget shows `OFFLINE <model>`. `agy-offline off` restores the previous OpenCode default model.
   - When Antigravity resumes after Offline Mode was used, read `HANDOFF.md` and `git log` first to pick up work done offline, review it, then `agy-offline off`.
```
<!-- END FILE: scripts/auto-model-router.md -->

### 6.5 Workspace Hybrid Coding Contract (`AGENTS.md`)

- **Repository Path:** `AGENTS.md`
- **Installed / Runtime Location:** Repository root (`AGENTS.md`)
- **Size:** `46` lines (`5,754` bytes)

<!-- BEGIN FILE: AGENTS.md -->
```markdown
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
```
<!-- END FILE: AGENTS.md -->

### 6.6 Tandem Session Handoff Checkpoint (`HANDOFF.md`)

- **Repository Path:** `HANDOFF.md`
- **Installed / Runtime Location:** Repository root (`HANDOFF.md`)
- **Size:** `36` lines (`4,873` bytes)

<!-- BEGIN FILE: HANDOFF.md -->
```markdown
# Tandem Session Handoff (`HANDOFF.md`)

- **Last Updated By:** Antigravity (Offline Mode → OpenCode Desktop GUI)
- **Active Branch:** `feat/hybrid-antigravity-colab-workflow`
- **Colab GPU Backend:** Idle (`L4` default / `A100` on-demand on `:11436`; run `stop_colab_ollama` when done)
- **Last Passing Check:** `~/.gemini/mcp-venv/bin/python -m pytest tests/test_hybrid_colab_workflow.py -q` (`38 passed`), `bash -n scripts/setup_tinyoffice.sh`, `python3 -m py_compile scripts/*.py`, `agy-offline on --ui gui --dry-run` against a fake `:11435` Ollama, rebuild reference `10/10` files verbatim

---

## Current Context & Modified Files

- Hybrid Antigravity + OpenCode + Google Colab GPU (`L4` ↔ `A100`) + Autonomous Usage-Aware Router workflow hardened against Triad Round 1 adversarial findings:
  - `scripts/opencode_mcp_bridge.py` — 6 FastMCP tools (`get_usage_and_budget`, `smart_route_and_execute`, `delegate_to_opencode`, `ensure_colab_ollama`, `colab_ollama_status`, `stop_colab_ollama`), strict session/model/auth validation, orphan VM rollback on bootstrap/tunnel/timeout failure, pre-VM `opencode` check, per-session atomic `0600` state retention on stop failure, FD leak fixes, OpenSSH `%` escaping + `IdentitiesOnly`/`BatchMode`/`accept-new` ephemeral `known_hosts`, `agy usage` parser hardening, auth-aware fail-closed Colab routing, `A100` → `L4` capacity fallback, `devstral:24b` auto-pull on fallback, Drive-mount restart semantics, and aligned `330s`/`300s` timeouts.
  - `scripts/colab_gpu_cli.py` — `colab-gpu` CLI with session validation, non-interactive TTY guards on `auth`/`ssh`/`drive`, accurate Drive caching instructions, stop-failure banner alerts, and `t4`/`a100`-only `--high-mem`.
  - `scripts/setup_tinyoffice.sh` — Idempotent Linux (Ubuntu/Zorin OS) installer with injection-safe `colab-gpu-terminal` launcher, `/tmp` `WORKDIR` guard, `.bak.orig` preservation, strict JSON merge (never wipes on `JSONDecodeError`), `0600` config permissions, no silent `keyrings.alt` plaintext keyring downgrade, `~/.gemini/colab_gpu_cli.py` copy, accurate `systemctl restart`, and safe `gsettings` `@as []` parsing.
  - `scripts/auto-model-router.md` — Global `always_on` rule covering all 6 MCP tools, `NORMAL` fallback when `agy` CLI is absent, `auto_stop_colab` semantics, and NotebookLM cost/safety guardrails.
  - `AGENTS.md` — Reconciled contract matching code defaults, ports (`:11434`, `:11435`, `:11436`), and all 6 MCP tools.
  - `tests/test_hybrid_colab_workflow.py` — Committed `pytest` suite (`38` tests, including live stdio MCP JSON-RPC handshake and Offline Mode).
  - `scripts/offline_mode.py` (`agy-offline`) — **Offline Mode** toggle for when Antigravity quota + AI credits are exhausted: auto-picks Colab `:11436` → `ollama-fast` `:11435` → local CPU `:11434`, opens the **OpenCode Desktop GUI** by default (`--ui auto|gui|web|tui`; GUI → web UI via `opencode pair` + `xdg-open` → terminal fallback), sets the route model as OpenCode's default in `~/.config/opencode/opencode.json` (restored by `agy-offline off` only if unchanged), pre-seeds session `Offline Mode · <project>` via a detached `opencode run` (log `~/.gemini/offline_kickoff.log`); terminal mode keeps `--standalone` + `OPENCODE_CONFIG_CONTENT`; logs a `status: offline` router event; optional `--sdk` Antigravity SDK `LocalOpenAIAgentConfig` REPL.
  - `scripts/router_hud_overlay.py` — lower-right widget shows `OFFLINE <model>` in red; double-click or right-click → *Offline Mode (Local/Colab)* toggles it (menu: *Open Offline Workspace (OpenCode)*).
  - `scripts/setup_tinyoffice.sh` also installs **OpenCode Desktop** (official AppImage, extracted to `~/.local/opt/opencode-desktop`, launcher `~/.local/bin/opencode-desktop`, App Menu entry *OpenCode*; no sudo/FUSE; never the `.deb`, which replaces `/usr/bin/opencode` with the GUI). The GUI needs a Vulkan driver (`mesa-vulkan-drivers`); verified rendering offscreen with software Vulkan on the devbox, not yet on TinyOffice.

---

## OpenCode Queue

_No tasks currently pending._ To queue a new task for OpenCode, add `### Task #N [STATUS: PENDING]` with Goal, Target Files, Specification & Constraints, and Verification Command.

---

## Next Steps for Antigravity Review

- Complete Triad Round 2 adversarial re-score and export `[TRIAD-STATE] Hybrid Antigravity-OpenCode-Colab Router` to Google Drive `AI-Notebooks/`.
- Commit and push `feat/hybrid-antigravity-colab-workflow`, update `TinyOffice-Colab-Hybrid-Setup` on Google Drive, and sync `TinyOffice` via `setup_tinyoffice.sh`.
- After any Offline Mode session: read `HANDOFF.md` + `git log` to review work done by OpenCode offline, then `agy-offline off`.
- Future watchlist: pin exact commit SHAs for `google-colab-cli` / `colab-mcp` / `fastmcp`, and add optional macOS installer script if macOS workstations are added.
```
<!-- END FILE: HANDOFF.md -->

### 6.7 Automated Verification Suite (`tests/test_hybrid_colab_workflow.py`)

- **Repository Path:** `tests/test_hybrid_colab_workflow.py`
- **Installed / Runtime Location:** Repository test suite (`pytest -v tests/test_hybrid_colab_workflow.py` — 38 tests)
- **Size:** `915` lines (`40,793` bytes)

<!-- BEGIN FILE: tests/test_hybrid_colab_workflow.py -->
```python
"""Tests for the hybrid Antigravity + OpenCode + Colab GPU (L4/A100) workflow & auto-router."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_PATH = REPO_ROOT / "scripts" / "opencode_mcp_bridge.py"
CLI_PATH = REPO_ROOT / "scripts" / "colab_gpu_cli.py"
SETUP_SH_PATH = REPO_ROOT / "scripts" / "setup_tinyoffice.sh"
ROUTER_RULE_PATH = REPO_ROOT / "scripts" / "auto-model-router.md"
HOOK_PATH = REPO_ROOT / "scripts" / "router_telemetry_hook.py"
HUD_PATH = REPO_ROOT / "scripts" / "router_hud_overlay.py"
OFFLINE_PATH = REPO_ROOT / "scripts" / "offline_mode.py"


def _install_fastmcp_stub_if_missing() -> None:
    """Provide a minimal FastMCP stub only when pytest runs outside the MCP venv."""
    try:
        import fastmcp  # noqa: F401
        return
    except ModuleNotFoundError:
        pass

    stub = types.ModuleType("fastmcp")

    class _FakeFastMCP:
        def __init__(self, name: str) -> None:
            self.name = name
            self.tools: list[str] = []
            self.resources: list[str] = []

        def tool(self, *args, **kwargs):
            def _decorator(fn):
                self.tools.append(fn.__name__)
                return fn

            return _decorator

        def resource(self, uri: str, *args, **kwargs):
            def _decorator(fn):
                self.resources.append(uri)
                return fn

            return _decorator

        def run(self) -> None:
            return None

    stub.FastMCP = _FakeFastMCP  # type: ignore[attr-defined]
    sys.modules["fastmcp"] = stub


def _load_bridge():
    _install_fastmcp_stub_if_missing()
    spec = importlib.util.spec_from_file_location("opencode_mcp_bridge_test", str(BRIDGE_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_cli():
    spec = importlib.util.spec_from_file_location("colab_gpu_cli_test", str(CLI_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_hook():
    spec = importlib.util.spec_from_file_location("router_telemetry_hook_test", str(HOOK_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def bridge(tmp_path: Path):
    mod = _load_bridge()
    mod.STATE_FILE = tmp_path / "colab_ollama_state.json"
    mod.TUNNEL_LOG_FILE = tmp_path / "colab_ollama_tunnel.log"
    mod.ROUTER_EVENTS_FILE = tmp_path / "router_events.jsonl"
    return mod


# ---------------------------------------------------------------------------
# 1. Input validation, SSH percent escaping & hardware/CU parsing
# ---------------------------------------------------------------------------


def test_validate_session_and_model_names(bridge) -> None:
    for good_s in ("ollama-coder", "a", "my_sess.01-test"):
        assert bridge._validate_session_name(good_s) == good_s
    for bad_s in ("", "-rf", "--force", "bad session", "a;id", "$(whoami)", "a" * 65, "foo/bar"):
        with pytest.raises(ValueError):
            bridge._validate_session_name(bad_s)

    for good_m in ("qwen3-coder:30b", "colab-ollama/qwen3-coder:30b", "ollama/huihui_ai/qwen3.5-abliterated:9b"):
        assert bridge._validate_model_name(good_m) == good_m
    for bad_m in ("", "-m", "--evil", "bad model", "a\nb", "a;ls", "x" * 129):
        with pytest.raises(ValueError):
            bridge._validate_model_name(bad_m)

    assert bridge._validate_pull_models(["qwen3-coder:30b"]) == ["qwen3-coder:30b"]
    with pytest.raises(ValueError):
        bridge._validate_pull_models("qwen3-coder:30b")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        bridge._validate_pull_models(["--bad"])


def test_escape_ssh_percent_and_model_routing_and_hardware_parser(bridge) -> None:
    assert bridge._escape_ssh_percent("/tmp/100%dir/%h") == "/tmp/100%%dir/%%h"
    assert bridge._route_model_for_colab("ollama/qwen3-coder:30b") == "colab-ollama/qwen3-coder:30b"
    assert bridge._route_model_for_colab("ollama-fast/qwen3.5:4b") == "colab-ollama/qwen3.5:4b"
    assert bridge._route_model_for_colab("colab-ollama/devstral:24b") == "colab-ollama/devstral:24b"

    assert bridge._parse_hardware_from_status("[s] id | Hardware: L4 | Shape: Standard") == "L4"
    assert bridge._parse_hardware_from_status("[s] id | Hardware: NVIDIA A100 | Shape: High-RAM") == "A100"
    assert bridge._parse_hardware_from_status("[s] id | Hardware: CPU | Status: IDLE") == "CPU"
    assert bridge._parse_colab_cu_balance("Current balance: 1,506.37 compute units") == 1506.37


def test_mcp_tools_reject_invalid_session_cleanly(bridge) -> None:
    r1 = json.loads(bridge.ensure_colab_ollama(gpu="L4", session="--evil"))
    assert r1["ok"] is False and r1["stage"] == "validation"
    r2 = json.loads(bridge.colab_ollama_status(session="bad session"))
    assert r2["ok"] is False
    r3 = json.loads(bridge.stop_colab_ollama(session="-x"))
    assert r3["ok"] is False
    r4 = json.loads(bridge.get_usage_and_budget(session="a;id"))
    assert r4["ok"] is False
    r5 = json.loads(bridge.smart_route_and_execute("hi", "/tmp", session="-s"))
    assert r5["executed"] is False and r5["ok"] is False
    r6 = json.loads(bridge.delegate_to_opencode("hi", "/tmp", model="--bad"))
    assert r6["exit_code"] == 2


# ---------------------------------------------------------------------------
# 2. agy usage quota parser hardening
# ---------------------------------------------------------------------------


def test_extract_min_percentage_hardening(bridge) -> None:
    # Booleans must be ignored even though isinstance(True, int) is True in Python.
    assert bridge._extract_min_percentage({"quota_available": False, "ok": True}) is None
    # Non-percentage counters must be ignored.
    assert bridge._extract_min_percentage(
        {"remaining_credits": 10, "remaining_seconds": 30, "remaining_requests": 1, "limit": 50}
    ) is None
    # Remaining percent values.
    assert bridge._extract_min_percentage(
        {"groups": [{"remainingPercent": 72}, {"remainingPercent": 18.5}]}
    ) == 18.5
    # usedPercent must invert to remaining (100 - 12 = 88).
    assert bridge._extract_min_percentage({"usedPercent": 12}) == 88.0
    # 0..1 ratio keys scale to 0..100 (and invert if used).
    assert bridge._extract_min_percentage({"remaining_ratio": 0.25}) == 25.0
    assert bridge._extract_min_percentage({"used_ratio": 0.85}) == pytest.approx(15.0)
    # String parsing inverts "% used" and preserves "% remaining".
    assert bridge._extract_min_percentage("Gemini Pro: 64% remaining\nClaude: 85% used") == 15.0
    assert bridge._extract_min_percentage("Error: 100% failed") == 100.0


def test_query_agy_usage_ignores_nonzero_exit_output(bridge) -> None:
    fake_proc = subprocess.CompletedProcess(
        args=["agy", "usage", "--json"],
        returncode=1,
        stdout="",
        stderr="Auth failed (0% valid)",
    )
    with (
        mock.patch.object(bridge, "_resolve_binary", return_value="/usr/bin/agy"),
        mock.patch.object(bridge.subprocess, "run", return_value=fake_proc),
    ):
        res = bridge._query_agy_usage()
    assert res["available"] is True
    assert res["min_remaining_pct"] is None
    assert "Auth failed" in res["error"]


# ---------------------------------------------------------------------------
# 3. Orphan VM rollback, stop safety, state atomicity & GPU switch logic
# ---------------------------------------------------------------------------


def test_orphan_vm_cleanup_on_bootstrap_tunnel_and_new_timeout(bridge) -> None:
    # A) Bootstrap failure -> stops newly created VM and clears state
    calls: list[list[str]] = []

    def fake_colab_ok(colab_bin, args, auth_mode="oauth2", input_text=None, timeout=120):
        calls.append(args)
        if args[:2] == ["status", "-s"]:
            return 1, "", "Session 's1' not found."
        return 0, "ok", ""

    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", side_effect=fake_colab_ok),
        mock.patch.object(bridge, "_bootstrap_ollama_on_colab", return_value=(1, "", "boom")),
    ):
        r = bridge._ensure_colab_ollama_impl(gpu="L4", session="s1", pull_models=[])
    assert r["ok"] is False and r["stage"] == "bootstrap_ollama" and r["cleaned_up_vm"] is True
    assert calls[-1] == ["stop", "-s", "s1"]
    assert not bridge.STATE_FILE.exists()

    # B) Tunnel failure with auto_cleanup_on_failure=False -> retains VM & state
    calls.clear()
    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", side_effect=fake_colab_ok),
        mock.patch.object(bridge, "_bootstrap_ollama_on_colab", return_value=(0, "{}", "")),
        mock.patch.object(bridge, "_start_ssh_tunnel", return_value=(None, "tunnel failed")),
    ):
        r2 = bridge._ensure_colab_ollama_impl(
            gpu="L4", session="s1", pull_models=[], auto_cleanup_on_failure=False
        )
    assert r2["ok"] is False and r2["stage"] == "ssh_tunnel" and r2["cleaned_up_vm"] is False
    assert ["stop", "-s", "s1"] not in calls
    assert bridge._load_state("s1")["setup_error"] == "ssh_tunnel"

    # C) colab new timeout (rc=124) -> issues best-effort stop
    calls.clear()

    def fake_colab_timeout(colab_bin, args, auth_mode="oauth2", input_text=None, timeout=120):
        calls.append(args)
        if args[:2] == ["status", "-s"]:
            return 1, "", "Session 's2' not found."
        if args[:2] == ["new", "-s"]:
            return 124, "", "Timed out"
        return 0, "stopped", ""

    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", side_effect=fake_colab_timeout),
    ):
        r3 = bridge._ensure_colab_ollama_impl(gpu="A100", session="s2", pull_models=[])
    assert r3["ok"] is False and r3["exit_code"] == 124 and r3["timeout_cleanup_attempted"] is True
    assert calls[-1] == ["stop", "-s", "s2"]


def test_stop_colab_retains_state_on_failure(bridge) -> None:
    bridge._save_state({"session": "s1", "gpu": "A100", "tunnel_pid": None}, session="s1")
    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", return_value=(1, "", "network error")),
    ):
        res = json.loads(bridge.stop_colab_ollama(session="s1"))
    assert res["ok"] is False
    retained = bridge._load_state("s1")
    assert retained["gpu"] == "A100" and "network error" in retained["stop_error"]

    # Confirming session is gone clears state cleanly.
    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", return_value=(0, "Session terminated.", "")),
    ):
        res2 = json.loads(bridge.stop_colab_ollama(session="s1"))
    assert res2["ok"] is True
    assert bridge._load_state("s1") == {}


def test_per_session_state_isolation_and_legacy_upgrade(bridge) -> None:
    bridge.STATE_FILE.write_text(json.dumps({"session": "legacy", "gpu": "L4"}), encoding="utf-8")
    assert bridge._load_state("legacy")["gpu"] == "L4"

    bridge._save_state({"session": "job-a", "gpu": "L4"}, session="job-a")
    bridge._save_state({"session": "job-b", "gpu": "A100"}, session="job-b")
    assert bridge._load_state("job-a")["gpu"] == "L4"
    assert bridge._load_state("job-b")["gpu"] == "A100"
    bridge._clear_state("job-a")
    assert bridge._load_state("job-a") == {}
    assert bridge._load_state("job-b")["gpu"] == "A100"


def test_live_l4_to_a100_switch_and_stop_failure_abort(bridge) -> None:
    calls: list[list[str]] = []
    live = {"gpu": "L4"}

    def fake_colab(colab_bin, args, auth_mode="oauth2", input_text=None, timeout=120):
        calls.append(args)
        if args[:2] == ["status", "-s"]:
            return (0, f"Hardware: NVIDIA {live['gpu']} | Status: IDLE", "") if live["gpu"] else (1, "", "Session not found")
        if args[:2] == ["stop", "-s"]:
            live["gpu"] = None
            return 0, "Session terminated.", ""
        if args[:2] == ["new", "-s"]:
            live["gpu"] = args[args.index("--gpu") + 1]
            return 0, "Created", ""
        return 0, "ok", ""

    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", side_effect=fake_colab),
        mock.patch.object(bridge, "_bootstrap_ollama_on_colab", return_value=(0, "{}", "")),
        mock.patch.object(bridge, "_start_ssh_tunnel", return_value=(99999, None)),
        mock.patch.object(bridge, "_is_bridge_tunnel_pid", return_value=True),
        mock.patch.object(bridge, "_query_colab_ollama_tags", return_value=(True, ["qwen3-coder:30b"], None)),
        mock.patch.object(bridge.time, "sleep", return_value=None),
    ):
        # Empty STATE_FILE + live L4 -> switching to A100 stops L4 BEFORE new A100
        r = bridge._ensure_colab_ollama_impl(gpu="A100", session="ollama-coder", pull_models=[])
        assert r["ok"] is True and r["gpu"] == "A100" and r["switched_from"] == "L4"
        assert calls == [
            ["status", "-s", "ollama-coder"],
            ["stop", "-s", "ollama-coder"],
            ["new", "-s", "ollama-coder", "--gpu", "A100"],
        ]

        # Fast-path reuse of A100 makes zero colab CLI calls
        calls.clear()
        r_reuse = bridge._ensure_colab_ollama_impl(gpu="A100", session="ollama-coder", pull_models=[])
        assert r_reuse["reused"] is True and calls == []

        # Stop failure during switch MUST abort before calling `colab new` (no double-billing)
        bridge._clear_state("ollama-coder")
        calls.clear()

        def fake_stop_fail(colab_bin, args, auth_mode="oauth2", input_text=None, timeout=120):
            calls.append(args)
            if args[:2] == ["status", "-s"]:
                return 0, "Hardware: A100 | Status: IDLE", ""
            return 1, "", "stop failed"

        with mock.patch.object(bridge, "_run_colab", side_effect=fake_stop_fail):
            r_abort = bridge._ensure_colab_ollama_impl(gpu="L4", session="ollama-coder", pull_models=[], high_mem=True)
        assert r_abort["ok"] is False and r_abort["stage"] == "colab_stop_before_switch"
        assert not any(c[:2] == ["new", "-s"] for c in calls)

        # L4 ignores --high-mem
        calls.clear()
        live["gpu"] = None
        r_l4 = bridge._ensure_colab_ollama_impl(gpu="L4", session="ollama-coder", pull_models=[], high_mem=True)
        assert r_l4["ok"] is True
        assert ["new", "-s", "ollama-coder", "--gpu", "L4"] in calls
        assert not any("--high-mem" in c for c in calls)


def test_delegate_checks_opencode_before_colab_and_pulls_fallback(bridge, tmp_path: Path) -> None:
    # Missing opencode binary MUST fail before allocating any billable Colab VM.
    with (
        mock.patch.object(bridge, "_resolve_opencode_binary", side_effect=FileNotFoundError("no opencode")),
        mock.patch.object(bridge, "_ensure_colab_ollama_impl") as m_ensure,
    ):
        res = json.loads(bridge.delegate_to_opencode("do task", str(tmp_path), gpu="A100"))
    assert res["exit_code"] == 127
    assert m_ensure.call_count == 0

    # Fallback devstral:24b is auto-pulled on Colab when missing before retry.
    seen_models: list[str] = []

    def fake_run_oc(opencode_bin, model, prompt, workspace_path):
        seen_models.append(model)
        return (1, "", "primary fail", False) if len(seen_models) == 1 else (0, "fallback ok", "", False)

    with (
        mock.patch.object(bridge, "_resolve_opencode_binary", return_value="/usr/bin/opencode"),
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_ensure_colab_ollama_impl", return_value={"ok": True, "gpu": "L4"}) as m_ensure,
        mock.patch.object(bridge, "_query_colab_ollama_tags", return_value=(True, ["qwen3-coder:30b"], None)),
        mock.patch.object(bridge, "_run_colab_fallback_pull", return_value=(0, "pulled", "")) as m_pull,
        mock.patch.object(bridge, "_run_opencode", side_effect=fake_run_oc),
    ):
        res2 = json.loads(bridge.delegate_to_opencode("refactor", str(tmp_path), gpu="L4", session="custom-s1"))
    assert res2["exit_code"] == 0 and res2["fallback_used"] is True
    assert res2["model_succeeded"] == "colab-ollama/devstral:24b"
    assert m_ensure.call_args.kwargs["session"] == "custom-s1"
    m_pull.assert_called_once_with("/usr/bin/colab", "custom-s1", "oauth2", "devstral:24b")


# ---------------------------------------------------------------------------
# 4. Full routing matrix, auth fail-closed, session propagation & A100->L4 fallback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("posture", "complexity", "colab_authed", "cu_balance", "local_fast", "local_cpu", "expected_tier", "expected_gpu"),
    [
        ("NORMAL", "architect", True, 1500.0, True, True, "antigravity", None),
        ("CONSERVE", "architect", True, 1500.0, True, True, "antigravity", None),
        ("OFFLOAD_ONLY", "architect", True, 1500.0, True, True, "colab_a100", "A100"),
        ("OFFLOAD_ONLY", "architect", False, None, True, False, "local_fast", None),
        ("NORMAL", "light", True, 1500.0, True, True, "local_fast", None),
        ("NORMAL", "light", True, 1500.0, False, True, "local_cpu", None),
        ("NORMAL", "medium", True, 1500.0, True, True, "colab_l4", "L4"),
        ("NORMAL", "medium", False, None, True, True, "local_fast", None),
        ("NORMAL", "medium", False, None, False, True, "local_cpu", None),
        ("CONSERVE", "medium", True, 80.0, True, True, "local_fast", None),
        ("NORMAL", "heavy", True, 1500.0, True, True, "colab_a100", "A100"),
        ("NORMAL", "heavy", True, 75.0, True, True, "colab_l4", "L4"),
        ("NORMAL", "heavy", False, None, False, False, "antigravity", None),
    ],
)
def test_routing_matrix(
    bridge,
    posture: str,
    complexity: str,
    colab_authed: bool,
    cu_balance: float | None,
    local_fast: bool,
    local_cpu: bool,
    expected_tier: str,
    expected_gpu: str | None,
) -> None:
    budget = {
        "posture": posture,
        "colab": {
            "cli_available": True,
            "authenticated": colab_authed,
            "cu_balance": cu_balance,
            "cu_low": (cu_balance is not None and cu_balance < 100.0),
            "live_gpu": None,
            "colab_ollama_reachable": False,
        },
        "local_fast": {"port": 11435, "reachable": local_fast, "models": []},
        "local_cpu": {"port": 11434, "reachable": local_cpu, "models": []},
    }
    decision = bridge._classify_task_and_choose_route("sample task", budget, complexity=complexity)
    assert decision["tier"] == expected_tier
    assert decision["gpu"] == expected_gpu


def test_smart_route_a100_capacity_fallback_and_session_propagation(bridge, tmp_path: Path) -> None:
    budget = {
        "posture": "NORMAL",
        "colab": {
            "cli_available": True,
            "authenticated": True,
            "cu_balance": 1500.0,
            "cu_low": False,
            "live_gpu": None,
            "colab_ollama_reachable": False,
        },
        "local_fast": {"port": 11435, "reachable": True, "models": ["qwen3.5:4b"]},
        "local_cpu": {"port": 11434, "reachable": True, "models": []},
    }
    delegate_calls: list[dict] = []

    def fake_delegate(**kwargs):
        delegate_calls.append(kwargs)
        if kwargs["gpu"] == "A100":
            return json.dumps({
                "exit_code": 1,
                "model_succeeded": None,
                "colab_setup": {"ok": False, "stage": "colab_new", "stderr": "capacity busy"},
            })
        return json.dumps({
            "exit_code": 0,
            "model_succeeded": "colab-ollama/qwen3-coder:30b",
            "colab_setup": {"ok": True, "gpu": "L4"},
        })

    with (
        mock.patch.object(bridge, "_collect_usage_and_budget", return_value=budget),
        mock.patch.object(bridge, "delegate_to_opencode", side_effect=fake_delegate),
        mock.patch.object(bridge, "stop_colab_ollama", return_value=json.dumps({"ok": True})) as m_stop,
    ):
        res = json.loads(
            bridge.smart_route_and_execute(
                "Run a large refactor across the entire codebase at 64k context",
                str(tmp_path),
                auto_stop_colab=True,
                session="sprint-42",
            )
        )

    assert res["executed"] is True
    assert res["a100_fallback_to_l4"] is True
    assert res["execution"]["model_succeeded"] == "colab-ollama/qwen3-coder:30b"
    assert [c["gpu"] for c in delegate_calls] == ["A100", "L4"]
    assert all(c["session"] == "sprint-42" for c in delegate_calls)
    m_stop.assert_called_once_with(session="sprint-42", auth_mode="oauth2")


# ---------------------------------------------------------------------------
# 5. CLI, installer script, router rule & live stdio MCP JSON-RPC checks
# ---------------------------------------------------------------------------


def test_colab_gpu_cli_rejects_bad_session_and_non_tty_interactive(monkeypatch) -> None:
    cli = _load_cli()
    assert cli.main(["--session", "bad;session", "banner"]) == 2
    with pytest.raises(SystemExit) as bad_flag:
        cli.main(["--session", "--evil", "banner"])
    assert bad_flag.value.code == 2

    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit) as exc:
        cli.main(["auth"])
    assert exc.value.code == 2


def test_setup_script_and_router_rule_invariants() -> None:
    bash_check = subprocess.run(["bash", "-n", str(SETUP_SH_PATH)], capture_output=True, text=True)
    assert bash_check.returncode == 0, bash_check.stderr

    sh_text = SETUP_SH_PATH.read_text(encoding="utf-8")
    assert 'SHELL_CMD="cd \'$WORKDIR\'' not in sh_text
    assert 'cd -- "$1" && "$2" banner' in sh_text
    assert "/tmp/*" in sh_text and "/var/tmp/*" in sh_text
    assert "keyrings.alt" not in sh_text.split("Tip:")[0]
    assert "JSONDecodeError" in sh_text and "Refusing to overwrite" in sh_text

    rule_text = ROUTER_RULE_PATH.read_text(encoding="utf-8")
    assert rule_text.startswith("---\ntrigger: always_on\n")
    assert "auto_stop_colab=True" in rule_text
    assert "colab repl" in rule_text

    bridge_text = BRIDGE_PATH.read_text(encoding="utf-8")
    compile(bridge_text, str(BRIDGE_PATH), "exec")
    # Ensure bootstrap Python script compiles cleanly too.
    mod = _load_bridge()
    captured = {}

    def _capture(colab_bin, args, auth_mode="oauth2", input_text=None, timeout=120):
        captured["py"] = input_text
        return 0, "{}", ""

    with mock.patch.object(mod, "_run_colab", side_effect=_capture):
        mod._bootstrap_ollama_on_colab("colab", "ollama-coder", "oauth2", ["qwen3-coder:30b"])
    compile(captured["py"], "<colab_bootstrap>", "exec")
    assert "stdin=subprocess.DEVNULL" in captured["py"]
    assert "ollama_models_dir" in captured["py"]


def test_live_stdio_mcp_jsonrpc_handshake() -> None:
    mcp_python = Path.home() / ".gemini" / "mcp-venv" / "bin" / "python"
    if not mcp_python.is_file():
        pytest.skip("~/.gemini/mcp-venv/bin/python not present")
    check_fastmcp = subprocess.run(
        [str(mcp_python), "-c", "import fastmcp"],
        capture_output=True,
        text=True,
    )
    if check_fastmcp.returncode != 0:
        pytest.skip("fastmcp not installed in ~/.gemini/mcp-venv")

    proc = subprocess.Popen(
        [str(mcp_python), str(BRIDGE_PATH)],
        env=os.environ.copy(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdin and proc.stdout
        proc.stdin.write(
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            }) + "\n"
        )
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
        proc.stdin.flush()

        tools = []
        while True:
            line = proc.stdout.readline()
            assert line, "MCP server closed stdout before tools/list response"
            msg = json.loads(line)
            if msg.get("id") == 2:
                tools = [t["name"] for t in msg["result"]["tools"]]
                break
        assert set(tools) == {
            "ensure_colab_ollama",
            "colab_ollama_status",
            "stop_colab_ollama",
            "delegate_to_opencode",
            "get_usage_and_budget",
            "smart_route_and_execute",
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


# ---------------------------------------------------------------------------
# 8. Always-On Lower-Right Corner Widget & Antigravity Telemetry Hook
# ---------------------------------------------------------------------------


def test_router_telemetry_hook_dedup_switch_and_redaction(tmp_path: Path) -> None:
    hook = _load_hook()
    hook.EVENTS_FILE = tmp_path / "router_events.jsonl"
    hook.HOOK_STATE_FILE = tmp_path / "router_hook_state.json"

    # Turn 0 logs once and redacts secret tokens in user input
    logged = hook.process_hook_payload({
        "hookEventName": "PreInvocation",
        "conversationId": "conv-1",
        "modelName": "gemini-4-neon-high",
        "invocationNum": 0,
        "lastUserInput": "Check token ghp_1234567890abcdef123456 and review architecture",
    })
    assert logged is True

    # Follow-up invocation with same model is deduplicated
    assert hook.process_hook_payload({
        "hookEventName": "PreInvocation",
        "conversationId": "conv-1",
        "modelName": "gemini-4-neon-high",
        "invocationNum": 1,
        "lastUserInput": "Check token ghp_1234567890abcdef123456 and review architecture",
    }) is False

    # Mid-turn Orchestrator switch (Neon -> Helium) IS logged
    assert hook.process_hook_payload({
        "hookEventName": "PreInvocation",
        "conversationId": "conv-1",
        "modelName": "gemini-4-helium-high",
        "invocationNum": 2,
        "lastUserInput": "Check token ghp_1234567890abcdef123456 and review architecture",
    }) is True

    # Stop resets per-conversation state cleanly
    assert hook.process_hook_payload({
        "hookEventName": "Stop",
        "conversationId": "conv-1",
        "terminationReason": "NO_TOOL_CALL",
    }) is False

    lines = [json.loads(ln) for ln in hook.EVENTS_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2
    assert lines[0]["target"] == "antigravity"
    assert "ghp_1234567890abcdef123456" not in lines[0]["task_preview"]
    assert "[REDACTED]" in lines[0]["task_preview"]
    assert "model switch" in lines[1]["reason"]

    # CLI execution on malformed stdin fails open (stdout == "{}" and exit == 0)
    res = subprocess.run(
        [sys.executable, str(HOOK_PATH)],
        input="{not valid json",
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0
    assert res.stdout.strip() == "{}"


def test_smart_route_logs_single_event_no_duplicate(bridge, tmp_path: Path) -> None:
    budget = {
        "posture": "NORMAL",
        "antigravity": {"min_remaining_pct": 90.0},
        "colab": {
            "cli_available": True,
            "authenticated": True,
            "cu_balance": 1200.0,
            "cu_low": False,
            "live_gpu": None,
            "colab_ollama_reachable": False,
        },
        "local_fast": {"port": 11435, "reachable": True, "models": ["qwen3.5:4b"]},
        "local_cpu": {"port": 11434, "reachable": True, "models": []},
    }
    with (
        mock.patch.object(bridge, "_collect_usage_and_budget", return_value=budget),
        mock.patch.object(bridge, "_resolve_opencode_binary", return_value="/usr/bin/opencode"),
        mock.patch.object(bridge, "_run_opencode", return_value=(0, "ok", "", False)),
    ):
        out = json.loads(
            bridge.smart_route_and_execute(
                task="Add docstrings to helper",
                workspace_dir=str(tmp_path),
                complexity="light",
            )
        )
        assert out["executed"] is True

    events = bridge._read_router_event_list()
    assert len(events) == 1
    assert events[0]["target"] == "local"
    assert events[0]["model"] == "ollama-fast/qwen3.5:4b"
    assert events[0]["status"] == "ok"


def test_router_hud_overlay_read_latest_route_and_cli_once(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("router_hud_overlay_test", str(HUD_PATH))
    assert spec and spec.loader
    hud = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hud)

    ev_file = tmp_path / "router_events.jsonl"
    st_file = tmp_path / "colab_ollama_state.json"

    # Empty state returns idle
    idle = hud.read_latest_route(ev_file, st_file, tmp_path / "offline_mode.json")
    assert idle["target"] == "idle"
    assert idle["where"] == "IDLE"

    # Skips 'stopped' markers and formats provider/model cleanly
    ev_file.write_text(
        json.dumps({"target": "colab", "gpu": "L4", "model": "colab-ollama/qwen3-coder:30b", "status": "ok"}) + "\n"
        + json.dumps({"target": "colab", "gpu": "L4", "model": "Colab L4 VM stopped", "status": "stopped"}) + "\n",
        encoding="utf-8",
    )
    info = hud.read_latest_route(ev_file, st_file, tmp_path / "offline_mode.json")
    assert info["target"] == "colab"
    assert info["where"] == "L4"
    assert info["text"] == "colab-ollama qwen3-coder:30b"

    # Local fast formats with port
    ev_file.write_text(
        json.dumps({"target": "local", "port": 11435, "model": "ollama-fast/qwen3.5:4b", "status": "ok"}) + "\n",
        encoding="utf-8",
    )
    local_info = hud.read_latest_route(ev_file, st_file, tmp_path / "offline_mode.json")
    assert local_info["target"] == "local"
    assert local_info["where"] == ":11435"
    assert local_info["text"] == "ollama-fast qwen3.5:4b"

    # CLI --once exits cleanly with JSON output
    res = subprocess.run([sys.executable, str(HUD_PATH), "--once"], capture_output=True, text=True, check=False)
    assert res.returncode == 0
    parsed = json.loads(res.stdout)
    assert "where" in parsed and "text" in parsed


def _load_offline():
    spec = importlib.util.spec_from_file_location("offline_mode_test", str(OFFLINE_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_offline_pick_route_prefers_colab_then_fast_then_cpu() -> None:
    off = _load_offline()
    served = {
        11436: {"qwen3-coder:30b"},
        11435: {"qwen3.5:4b"},
        11434: {"huihui_ai/qwen3.5-abliterated:9b"},
    }
    route = off.pick_route(lambda port: served.get(port))
    assert route["target"] == "colab"
    assert route["model"] == "colab-ollama/qwen3-coder:30b"
    assert route["base_url"] == "http://127.0.0.1:11436/v1"

    served.pop(11436)
    route = off.pick_route(lambda port: served.get(port))
    assert route["model"] == "ollama-fast/qwen3.5:4b" and route["port"] == 11435

    served.pop(11435)
    route = off.pick_route(lambda port: served.get(port))
    assert route["model"] == "ollama/huihui_ai/qwen3.5-abliterated:9b" and route["target"] == "local"

    # Colab up but model not pulled yet -> devstral fallback; nothing reachable -> None
    assert off.pick_route(lambda p: {"devstral:24b"} if p == 11436 else None)["model"] == "colab-ollama/devstral:24b"
    assert off.pick_route(lambda p: None) is None


def test_offline_agent_and_terminal_commands(tmp_path: Path) -> None:
    off = _load_offline()
    route = {"model": "colab-ollama/qwen3-coder:30b", "model_name": "qwen3-coder:30b",
             "base_url": "http://127.0.0.1:11436/v1"}
    argv = off.build_agent_argv(route, tmp_path, opencode_bin="/x/opencode")
    assert argv[0] == "env"
    assert json.loads(argv[1].split("=", 1)[1]) == {"model": "colab-ollama/qwen3-coder:30b"}
    assert argv[2:4] == ["/x/opencode", "--standalone"]
    assert "--prompt" in argv and argv[-1] == str(tmp_path)
    assert "AGENTS.md" in argv[argv.index("--prompt") + 1]

    resumed = off.build_agent_argv(route, tmp_path, resume=True, opencode_bin="/x/opencode")
    assert "--continue" in resumed and "--prompt" not in resumed

    sdk = off.build_agent_argv(route, tmp_path, use_sdk=True)
    assert "sdk-repl" in sdk and "qwen3-coder:30b" in sdk and "http://127.0.0.1:11436/v1" in sdk

    term = off.build_terminal_argv(argv, tmp_path, which=lambda n: "/usr/bin/" + n if n == "gnome-terminal" else None)
    assert term[0] == "gnome-terminal" and "--" in term and term[-len(argv):] == argv
    inline = off.build_terminal_argv(argv, tmp_path, which=lambda n: None)
    assert inline[0] == "bash" and inline[-len(argv):] == argv


def test_offline_toggle_state_events_and_widget(tmp_path: Path, monkeypatch) -> None:
    off = _load_offline()
    state_f = tmp_path / "offline_mode.json"
    events_f = tmp_path / "router_events.jsonl"
    monkeypatch.setattr(off, "OFFLINE_STATE_FILE", state_f)
    monkeypatch.setattr(off, "ROUTER_EVENTS_FILE", events_f)
    monkeypatch.setattr(off, "_notify", lambda *a, **k: None)
    monkeypatch.setattr(off, "probe_ollama", lambda port, timeout=1.5: {"qwen3.5:4b"} if port == 11435 else None)
    # default args captured at def time -> rebind helpers to temp paths
    monkeypatch.setattr(off, "load_state", lambda path=state_f: json.loads(path.read_text()) if path.is_file() else {})
    real_save, real_append = off.save_state, off.append_router_event
    monkeypatch.setattr(off, "save_state", lambda st, path=state_f: real_save(st, path))
    monkeypatch.setattr(off, "append_router_event", lambda ev, path=events_f: real_append(ev, path))
    monkeypatch.setattr(off, "pick_route", lambda: {
        "target": "local", "provider": "ollama-fast", "port": 11435, "model": "ollama-fast/qwen3.5:4b",
        "model_name": "qwen3.5:4b", "base_url": "http://127.0.0.1:11435/v1"})

    assert off.main(["toggle", str(tmp_path), "--dry-run"]) == 0
    st = json.loads(state_f.read_text())
    assert st["enabled"] is True and st["model"] == "ollama-fast/qwen3.5:4b" and st["workdir"] == str(tmp_path)
    assert oct(state_f.stat().st_mode & 0o777) == "0o600"
    ev = json.loads(events_f.read_text().strip().splitlines()[-1])
    assert ev["status"] == "offline" and ev["target"] == "local" and ev["model"] == "ollama-fast/qwen3.5:4b"

    spec = importlib.util.spec_from_file_location("router_hud_overlay_offline_test", str(HUD_PATH))
    hud = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hud)
    info = hud.read_latest_route(events_f, tmp_path / "none.json", state_f)
    assert info["where"] == "OFFLINE" and info["text"] == "ollama-fast qwen3.5:4b" and info["color"] == "#e5484d"
    assert hud.offline_command("toggle")[-1] == "toggle"

    assert off.main(["toggle"]) == 0  # second toggle -> off
    assert json.loads(state_f.read_text())["enabled"] is False
    info = hud.read_latest_route(events_f, tmp_path / "none.json", state_f)
    assert info["target"] == "local" and info["where"] == ":11435"


def test_setup_installs_offline_mode_toggle() -> None:
    text = SETUP_SH_PATH.read_text(encoding="utf-8")
    assert 'OFFLINE_BIN="$HOME_DIR/.local/bin/agy-offline"' in text
    assert "Exec=$OFFLINE_BIN toggle" in text
    assert "offline_mode.py" in text
    rule = ROUTER_RULE_PATH.read_text(encoding="utf-8")
    assert "Offline Mode" in rule and "agy-offline" in rule


def test_offline_resolve_ui_prefers_desktop_then_web_then_tui(tmp_path: Path) -> None:
    off = _load_offline()
    desktop = tmp_path / "opencode-desktop"
    only_xdg = lambda n: "/usr/bin/xdg-open" if n == "xdg-open" else None  # noqa: E731
    assert off.resolve_ui("auto", which=only_xdg, desktop_bin=desktop) == "web"
    assert off.resolve_ui("auto", which=lambda n: None, desktop_bin=desktop) == "tui"
    desktop.write_text("#!/bin/sh\n")
    assert off.resolve_ui("auto", which=lambda n: None, desktop_bin=desktop) == "gui"
    assert off.resolve_ui("tui", which=lambda n: None, desktop_bin=desktop) == "tui"
    assert off.resolve_ui("web", which=lambda n: None, desktop_bin=desktop) == "web"


def test_offline_default_model_set_and_restore(tmp_path: Path) -> None:
    off = _load_offline()
    cfg = tmp_path / "opencode.json"
    cfg.write_text(json.dumps({"model": "colab-ollama/qwen3-coder:30b", "provider": {"x": {"a": 1}}}))
    changed, prev = off.set_default_model("ollama-fast/qwen3.5:4b", cfg)
    assert changed and prev == "colab-ollama/qwen3-coder:30b"
    data = json.loads(cfg.read_text())
    assert data["model"] == "ollama-fast/qwen3.5:4b" and data["provider"] == {"x": {"a": 1}}
    assert oct(cfg.stat().st_mode & 0o777) == "0o600"

    state = {"model": "ollama-fast/qwen3.5:4b", "prev_model": prev}
    assert off.restore_default_model(state, cfg) is True
    assert json.loads(cfg.read_text())["model"] == "colab-ollama/qwen3-coder:30b"

    # user picked another default meanwhile -> leave it alone
    off.set_default_model("ollama-fast/qwen3.5:4b", cfg)
    cfg.write_text(json.dumps({"model": "user/choice"}))
    assert off.restore_default_model(state, cfg) is False
    assert json.loads(cfg.read_text())["model"] == "user/choice"

    # invalid / missing config is never rewritten
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert off.set_default_model("m/x", bad) == (False, None) and bad.read_text() == "{not json"
    assert off.set_default_model("m/x", tmp_path / "missing.json") == (False, None)


def test_offline_gui_dry_run_plans_desktop_and_kickoff(tmp_path: Path, monkeypatch) -> None:
    off = _load_offline()
    state_f, events_f, cfg = tmp_path / "s.json", tmp_path / "e.jsonl", tmp_path / "opencode.json"
    cfg.write_text(json.dumps({"model": "colab-ollama/qwen3-coder:30b"}))
    real_save, real_append = off.save_state, off.append_router_event
    monkeypatch.setattr(off, "load_state", lambda path=state_f: json.loads(path.read_text()) if path.is_file() else {})
    monkeypatch.setattr(off, "save_state", lambda st, path=state_f: real_save(st, path))
    monkeypatch.setattr(off, "append_router_event", lambda ev, path=events_f: real_append(ev, path))
    monkeypatch.setattr(off, "OPENCODE_CONFIG_FILE", cfg)
    monkeypatch.setattr(off, "find_opencode", lambda: "/x/opencode")
    monkeypatch.setattr(off, "pick_route", lambda: {
        "target": "colab", "provider": "colab-ollama", "port": 11436, "gpu": "L4",
        "model": "colab-ollama/qwen3-coder:30b", "model_name": "qwen3-coder:30b",
        "base_url": "http://127.0.0.1:11436/v1"})

    import contextlib, io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert off.main(["on", str(tmp_path), "--ui", "gui", "--dry-run"]) == 0
    plan = json.loads(buf.getvalue())
    assert plan["ui"] == "gui"
    assert plan["kickoff"][:4] == ["/x/opencode", "run", "-m", "colab-ollama/qwen3-coder:30b"]
    assert plan["kickoff"][4:6] == ["--title", f"Offline Mode · {tmp_path.name}"]
    assert "AGENTS.md" in plan["kickoff"][-1]
    assert json.loads(state_f.read_text())["ui"] == "gui"
    # dry-run never edits the user's OpenCode config
    assert json.loads(cfg.read_text())["model"] == "colab-ollama/qwen3-coder:30b"


def test_setup_installs_opencode_desktop_gui() -> None:
    text = SETUP_SH_PATH.read_text(encoding="utf-8")
    assert "releases/latest/download/$OC_DESKTOP_ASSET" in text
    assert "--appimage-extract" in text
    assert 'OPENCODE_DESKTOP_BIN="$HOME_DIR/.local/bin/opencode-desktop"' in text
    assert "mesa-vulkan-drivers" in text
```
<!-- END FILE: tests/test_hybrid_colab_workflow.py -->

### 6.8 Antigravity Lifecycle Telemetry Hook (`scripts/router_telemetry_hook.py`)

- **Repository Path:** `scripts/router_telemetry_hook.py`
- **Installed / Runtime Location:** `~/.gemini/router_telemetry_hook.py` (registered in `~/.gemini/config/hooks.json` for `PreInvocation` & `Stop`)
- **Size:** `200` lines (`6,521` bytes)

<!-- BEGIN FILE: scripts/router_telemetry_hook.py -->
```python
#!/usr/bin/env python3
"""Lightweight, fail-open Antigravity lifecycle hook for Model Router telemetry.

Registered in ~/.gemini/config/hooks.json under PreInvocation and Stop so the
Antigravity Model Router side panel can display direct Antigravity / Orchestrator
(Neon, Helium, Carbon, Hydrogen) requests alongside Colab GPU and Local Ollama calls.

Always prints `{}` on stdout and exits 0 so it never blocks or slows Antigravity.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

EVENTS_FILE = Path.home() / ".gemini" / "router_events.jsonl"
HOOK_STATE_FILE = Path.home() / ".gemini" / "router_hook_state.json"
MAX_EVENTS = 300

_SECRET_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9_]{12,}|ya29\.[A-Za-z0-9._-]{16,}|AIza[0-9A-Za-z_-]{20,}"
    r"|sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_preview(text: str, max_len: int = 110) -> str:
    clean = " ".join((text or "").split())
    clean = _SECRET_RE.sub("[REDACTED]", clean)
    if len(clean) > max_len:
        return clean[: max_len - 1].rstrip() + "…"
    return clean


def _friendly_model_label(raw_model: str) -> str:
    m = (raw_model or "").strip()
    if not m or m.lower() == "auto":
        return "Antigravity Orchestrator (Auto)"
    lower = m.lower()
    if "orchestrator" in lower:
        return f"Antigravity {m}"
    if any(k in lower for k in ("neon", "helium", "carbon", "hydrogen", "gemini", "claude")):
        return m
    return f"Antigravity ({m})"


def _load_hook_state() -> dict[str, Any]:
    if not HOOK_STATE_FILE.is_file():
        return {}
    try:
        data = json.loads(HOOK_STATE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_hook_state(state: dict[str, Any]) -> None:
    HOOK_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    # Keep state tiny (last 40 conversations)
    if len(state) > 40:
        keys = list(state.keys())[-40:]
        state = {k: state[k] for k in keys}
    fd, tmp = tempfile.mkstemp(prefix=".router_hook_state.", dir=str(HOOK_STATE_FILE.parent))
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, HOOK_STATE_FILE)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _append_event(event: dict[str, Any]) -> None:
    EVENTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    existing: list[str] = []
    if EVENTS_FILE.is_file():
        try:
            existing = [
                ln for ln in EVENTS_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()
            ]
        except Exception:
            existing = []
    existing.append(json.dumps(event, separators=(",", ":")))
    if len(existing) > MAX_EVENTS:
        existing = existing[-MAX_EVENTS:]
    fd, tmp = tempfile.mkstemp(prefix=".router_events.", dir=str(EVENTS_FILE.parent))
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(existing) + "\n")
        os.replace(tmp, EVENTS_FILE)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def process_hook_payload(payload: dict[str, Any]) -> bool:
    """Process one Antigravity hook stdin payload. Returns True if an event was logged."""
    event_name = str(payload.get("hookEventName") or "").strip()
    conv_id = str(payload.get("conversationId") or "default")[:64]
    raw_model = str(payload.get("modelName") or "auto")
    model_label = _friendly_model_label(raw_model)

    if event_name == "PreInvocation":
        inv_num = payload.get("invocationNum", 0)
        try:
            inv_num_int = int(inv_num)
        except (TypeError, ValueError):
            inv_num_int = 0

        state = _load_hook_state()
        prev = state.get(conv_id) if isinstance(state.get(conv_id), dict) else {}
        prev_model = prev.get("model")

        # Log at the start of each user turn (invocationNum == 0) OR whenever
        # Orchestrator switches models mid-turn (e.g. Neon Planner -> Helium Executor).
        should_log = (inv_num_int == 0) or (prev_model is not None and prev_model != raw_model)
        state[conv_id] = {
            "model": raw_model,
            "inv": inv_num_int,
            "updated_at": _now_iso(),
        }
        _save_hook_state(state)

        if not should_log:
            return False

        reason = (
            f"Orchestrator model switch ({prev_model} -> {raw_model})"
            if inv_num_int > 0 and prev_model and prev_model != raw_model
            else "Direct Antigravity Orchestrator turn"
        )
        _append_event(
            {
                "id": f"evt_{uuid.uuid4().hex[:10]}",
                "ts": _now_iso(),
                "source": "hook",
                "target": "antigravity",
                "subtarget": "orchestrator",
                "model": model_label,
                "raw_model": raw_model,
                "gpu": None,
                "port": None,
                "complexity": "orchestrator",
                "posture": None,
                "status": "ok",
                "duration_ms": None,
                "task_preview": _sanitize_preview(str(payload.get("lastUserInput") or "")),
                "reason": reason,
                "conversation_id": conv_id,
                "invocation_num": inv_num_int,
                "cu_balance": None,
            }
        )
        return True

    if event_name == "Stop":
        # Clear per-turn last-model tracker cleanly on turn end
        state = _load_hook_state()
        if conv_id in state:
            state.pop(conv_id, None)
            _save_hook_state(state)
        return False

    return False


def main() -> int:
    try:
        raw = sys.stdin.read()
        if raw.strip():
            payload = json.loads(raw)
            if isinstance(payload, dict):
                process_hook_payload(payload)
    except Exception:
        pass
    # Strictly fail-open: always return valid empty protojson object
    sys.stdout.write("{}\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```
<!-- END FILE: scripts/router_telemetry_hook.py -->

### 6.9 Always-On Lower-Right Desktop Widget (`scripts/router_hud_overlay.py`)

- **Repository Path:** `scripts/router_hud_overlay.py`
- **Installed / Runtime Location:** `~/.gemini/router_hud_overlay.py` (`~/.local/bin/model-router-hud` + `~/.config/autostart/model-router-hud.desktop`)
- **Size:** `460` lines (`16,361` bytes)

<!-- BEGIN FILE: scripts/router_hud_overlay.py -->
```python
#!/usr/bin/env python3
"""Always-on lower-right corner widget (just above taskbar date/time) for Model Router.

Displays only where the latest request was routed and which model is active
(e.g. `colab-ollama qwen3-coder:30b`, `ollama-fast qwen3.5:4b`, `Gemini 4 Neon`).

Designed for Ubuntu / Zorin OS (native GTK3, borderless, zero focus-steal,
taskbar-hidden, SIGHUP-safe) with automatic Tkinter fallback. System notification
popups display cleanly over top of it. Polls ~/.gemini/router_events.jsonl by
mtime (~0% idle CPU, 0 LLM tokens).

Offline Mode toggle (right-click menu or double-click): when Antigravity quota and
AI credits are exhausted, opens a Local/Colab OpenCode agent on the current project
via offline_mode.py (OpenCode Desktop GUI by default) and shows `OFFLINE <model>` in red.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

EVENTS_FILE = Path.home() / ".gemini" / "router_events.jsonl"
STATE_FILE = Path.home() / ".gemini" / "colab_ollama_state.json"
PID_FILE = Path.home() / ".gemini" / "router_hud.pid"
COLAB_GPU_BIN = Path.home() / ".local" / "bin" / "colab-gpu"
OFFLINE_STATE_FILE = Path.home() / ".gemini" / "offline_mode.json"
OFFLINE_BIN = Path.home() / ".local" / "bin" / "agy-offline"
OFFLINE_SCRIPT = Path(__file__).resolve().with_name("offline_mode.py")

TARGET_COLORS = {
    "antigravity": "#6c8cff",
    "colab": "#f5a524",
    "local": "#22c58b",
    "idle": "#6c768c",
    "offline": "#e5484d",
}


def read_offline_state(offline_file: Path = OFFLINE_STATE_FILE) -> dict[str, Any]:
    """Return the Offline Mode state written by offline_mode.py ({} if absent/invalid)."""
    try:
        raw = json.loads(offline_file.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def offline_command(action: str) -> list[str]:
    """argv for offline_mode.py on|off|toggle|launch (installed bin preferred)."""
    if action not in ("on", "off", "toggle", "launch"):
        raise ValueError(action)
    if OFFLINE_BIN.is_file():
        return [str(OFFLINE_BIN), action]
    return [sys.executable, str(OFFLINE_SCRIPT), action]


def run_offline(action: str) -> None:
    try:
        subprocess.Popen(
            offline_command(action),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        pass


def read_latest_route(
    events_file: Path = EVENTS_FILE,
    state_file: Path = STATE_FILE,
    offline_file: Path = OFFLINE_STATE_FILE,
) -> dict[str, Any]:
    """Return a minimal dict describing the latest active route for the corner widget."""
    latest: dict[str, Any] | None = None
    if events_file.is_file():
        try:
            for line in reversed(events_file.read_text(encoding="utf-8").splitlines()):
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(ev, dict) and ev.get("status") != "stopped":
                    latest = ev
                    break
        except OSError:
            latest = None

    colab_gpu: str | None = None
    if state_file.is_file():
        try:
            raw = json.loads(state_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                sessions = raw.get("sessions") if isinstance(raw.get("sessions"), dict) else {"ollama-coder": raw}
                for sess in sessions.values():
                    if isinstance(sess, dict) and sess.get("gpu"):
                        colab_gpu = str(sess["gpu"]).upper()
                        break
        except Exception:
            pass

    offline = read_offline_state(offline_file)
    if offline.get("enabled"):
        return {
            "target": "offline",
            "where": "OFFLINE",
            "text": str(offline.get("model") or "local/colab").strip().replace("/", " "),
            "color": TARGET_COLORS["offline"],
            "colab_gpu": colab_gpu,
            "offline": True,
        }

    if not latest:
        return {
            "target": "idle",
            "where": "IDLE",
            "text": "waiting…",
            "color": TARGET_COLORS["idle"],
            "colab_gpu": colab_gpu,
        }

    target = str(latest.get("target") or "antigravity").lower()
    if target not in TARGET_COLORS or target == "offline":
        target = "antigravity"

    model = str(latest.get("model") or "unknown").strip().replace("/", " ")
    if target == "colab":
        gpu = latest.get("gpu") or colab_gpu
        where = f"L4" if str(gpu).upper() == "L4" else (str(gpu).upper() if gpu else "COLAB")
    elif target == "local":
        port = latest.get("port")
        where = f":{port}" if port else "LOCAL"
    else:
        where = "AGY"

    return {
        "target": target,
        "where": where,
        "text": model,
        "color": TARGET_COLORS[target],
        "colab_gpu": colab_gpu,
        "ts": latest.get("ts"),
    }


def _stop_existing() -> bool:
    if not PID_FILE.is_file():
        return False
    try:
        pid = int(PID_FILE.read_text(encoding="utf-8").strip())
        if pid != os.getpid():
            os.kill(pid, signal.SIGTERM)
        PID_FILE.unlink(missing_ok=True)
        return True
    except Exception:
        PID_FILE.unlink(missing_ok=True)
        return False


def _write_pid() -> None:
    PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    PID_FILE.write_text(f"{os.getpid()}\n", encoding="utf-8")


def _run_gtk(margin_x: int, margin_y: int, keep_above: bool) -> int:
    import gi  # type: ignore[import-not-found]

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, GLib, Gtk  # type: ignore[import-not-found]

    css = b"""
    window {
      background-color: rgba(18, 21, 30, 0.88);
      border-radius: 999px;
      border: 1px solid rgba(130, 145, 175, 0.34);
    }
    .hud-box {
      padding: 3px 8px;
    }
    .hud-model {
      color: #edf1fa;
      font-family: monospace;
      font-size: 10.5px;
      font-weight: 700;
    }
    .hud-where {
      font-family: sans-serif;
      font-size: 9px;
      font-weight: 800;
      letter-spacing: 0.4px;
    }
    """
    provider = Gtk.CssProvider()
    provider.load_from_data(css)
    Gtk.StyleContext.add_provider_for_screen(
        Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
    )

    win = Gtk.Window(type=Gtk.WindowType.TOPLEVEL)
    win.set_title("Model Router HUD")
    win.set_decorated(False)
    win.set_resizable(False)
    win.set_skip_taskbar_hint(True)
    win.set_skip_pager_hint(True)
    win.set_accept_focus(False)
    win.set_focus_on_map(False)
    # UTILITY window stays above normal app windows while allowing GNOME Shell
    # notification popups to render cleanly over top of it.
    win.set_type_hint(Gdk.WindowTypeHint.UTILITY)
    win.set_keep_above(keep_above)
    win.stick()

    screen = win.get_screen()
    visual = screen.get_rgba_visual()
    if visual is not None:
        win.set_visual(visual)
        win.set_app_paintable(True)

    ebox = Gtk.EventBox()
    box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
    box.get_style_context().add_class("hud-box")

    dot_lbl = Gtk.Label()
    model_lbl = Gtk.Label(label="waiting…")
    model_lbl.get_style_context().add_class("hud-model")
    model_lbl.set_max_width_chars(30)
    model_lbl.set_ellipsize(3)  # PANGO_ELLIPSIZE_END

    where_lbl = Gtk.Label(label="IDLE")
    where_lbl.get_style_context().add_class("hud-where")

    box.pack_start(dot_lbl, False, False, 0)
    box.pack_start(model_lbl, True, True, 0)
    box.pack_end(where_lbl, False, False, 0)
    ebox.add(box)
    win.add(ebox)

    state_ctx: dict[str, Any] = {"sig": None, "above": keep_above, "pinned": True}

    def position_above_clock() -> None:
        if not state_ctx["pinned"]:
            return
        display = Gdk.Display.get_default()
        mon = display.get_primary_monitor() or display.get_monitor(0)
        # get_workarea() automatically excludes the bottom taskbar/date-time bar,
        # so margin_y=6 places the pill right above the lower-right date/time clock.
        geo = mon.get_workarea() if mon else Gdk.Rectangle()
        w, h = win.get_size()
        x = max(geo.x, geo.x + geo.width - w - margin_x)
        y = max(geo.y, geo.y + geo.height - h - margin_y)
        win.move(x, y)

    def refresh(force: bool = False) -> bool:
        try:
            mt = EVENTS_FILE.stat().st_mtime_ns if EVENTS_FILE.is_file() else 0
            st_mt = STATE_FILE.stat().st_mtime_ns if STATE_FILE.is_file() else 0
            off_mt = OFFLINE_STATE_FILE.stat().st_mtime_ns if OFFLINE_STATE_FILE.is_file() else 0
            sig = (mt, st_mt, off_mt)
        except OSError:
            sig = (0, 0, 0)
        if not force and sig == state_ctx["sig"]:
            return True
        state_ctx["sig"] = sig
        info = read_latest_route()
        color = info["color"]
        dot_lbl.set_markup(f'<span foreground="{color}">●</span>')
        model_lbl.set_text(info["text"])
        where_lbl.set_markup(f'<span foreground="{color}">{GLib.markup_escape_text(info["where"])}</span>')
        GLib.idle_add(position_above_clock)
        return True

    def on_enter(_w, _e):
        # Fade gently on hover so any in-app popup behind it stays readable
        win.set_opacity(0.30)
        return False

    def on_leave(_w, _e):
        win.set_opacity(1.0)
        return False

    def on_click(_w, event):
        if event.button == 1 and event.type == Gdk.EventType._2BUTTON_PRESS:
            # Double-click = Offline Mode toggle (Local/Colab when Antigravity quota is out)
            run_offline("toggle")
            state_ctx["pinned"] = True
            GLib.idle_add(position_above_clock)
            return True
        if event.button == 1:
            state_ctx["pinned"] = False
            win.begin_move_drag(event.button, int(event.x_root), int(event.y_root), event.time)
            return True
        if event.button == 3:
            menu = Gtk.Menu()

            offline_on = bool(read_offline_state().get("enabled"))
            mi_off = Gtk.CheckMenuItem(label="Offline Mode (Local/Colab)")
            mi_off.set_active(offline_on)
            mi_off.connect("toggled", lambda item: run_offline("on" if item.get_active() else "off"))
            menu.append(mi_off)
            if offline_on:
                mi_open = Gtk.MenuItem(label="Open Offline Workspace (OpenCode)")
                mi_open.connect("activate", lambda _m: run_offline("launch"))
                menu.append(mi_open)
            menu.append(Gtk.SeparatorMenuItem())

            mi_hide = Gtk.MenuItem(label="Hide for 15s")
            def _hide_temp(_m):
                win.hide()
                GLib.timeout_add_seconds(15, lambda: (win.show_all(), position_above_clock(), False)[2])
            mi_hide.connect("activate", _hide_temp)
            menu.append(mi_hide)

            mi_snap = Gtk.MenuItem(label="Snap Above Date/Time")
            def _snap(_m):
                state_ctx["pinned"] = True
                position_above_clock()
            mi_snap.connect("activate", _snap)
            menu.append(mi_snap)

            mi_top = Gtk.CheckMenuItem(label="Always On Top")
            mi_top.set_active(state_ctx["above"])
            def _toggle_top(item):
                state_ctx["above"] = item.get_active()
                win.set_keep_above(state_ctx["above"])
            mi_top.connect("toggled", _toggle_top)
            menu.append(mi_top)

            if COLAB_GPU_BIN.is_file():
                mi_stop = Gtk.MenuItem(label="Stop Colab VM")
                mi_stop.connect(
                    "activate",
                    lambda _m: subprocess.Popen(
                        [str(COLAB_GPU_BIN), "stop"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    ),
                )
                menu.append(mi_stop)

            menu.append(Gtk.SeparatorMenuItem())
            mi_quit = Gtk.MenuItem(label="Quit Widget")
            mi_quit.connect("activate", lambda _m: Gtk.main_quit())
            menu.append(mi_quit)

            menu.show_all()
            menu.popup_at_pointer(event)
            return True
        return False

    ebox.add_events(
        Gdk.EventMask.ENTER_NOTIFY_MASK
        | Gdk.EventMask.LEAVE_NOTIFY_MASK
        | Gdk.EventMask.BUTTON_PRESS_MASK
    )
    ebox.connect("enter-notify-event", on_enter)
    ebox.connect("leave-notify-event", on_leave)
    ebox.connect("button-press-event", on_click)
    win.connect("destroy", Gtk.main_quit)
    screen.connect("size-changed", lambda *_a: GLib.idle_add(position_above_clock))

    _write_pid()
    win.show_all()
    refresh(force=True)
    GLib.timeout_add(1000, refresh)
    try:
        Gtk.main()
    finally:
        PID_FILE.unlink(missing_ok=True)
    return 0


def _run_tk(margin_x: int, margin_y: int, keep_above: bool) -> int:
    import tkinter as tk

    root = tk.Tk()
    root.overrideredirect(True)
    root.attributes("-topmost", keep_above)
    root.configure(bg="#12151e")

    frame = tk.Frame(root, bg="#12151e", highlightbackground="#394156", highlightthickness=1, padx=7, pady=2)
    frame.pack()

    dot = tk.Label(frame, text="●", bg="#12151e", fg="#6c768c", font=("Sans", 9, "bold"))
    dot.pack(side="left", padx=(0, 4))
    model_lbl = tk.Label(frame, text="waiting…", bg="#12151e", fg="#edf1fa", font=("Monospace", 8, "bold"))
    model_lbl.pack(side="left")
    where_lbl = tk.Label(frame, text="IDLE", bg="#12151e", fg="#6c768c", font=("Sans", 8, "bold"))
    where_lbl.pack(side="left", padx=(5, 0))

    # Reserve ~48px for bottom taskbar/date-time when Tk lacks workarea query
    tk_bottom_offset = margin_y + 48

    def place():
        root.update_idletasks()
        w = root.winfo_reqwidth()
        h = root.winfo_reqheight()
        sw = root.winfo_screenwidth()
        sh = root.winfo_screenheight()
        root.geometry(f"+{max(0, sw - w - margin_x)}+{max(0, sh - h - tk_bottom_offset)}")

    def poll():
        info = read_latest_route()
        dot.configure(fg=info["color"])
        model_lbl.configure(text=info["text"][:30])
        where_lbl.configure(text=info["where"], fg=info["color"])
        place()
        root.after(1000, poll)

    root.bind("<Button-3>", lambda _e: root.destroy())
    root.bind("<Double-Button-1>", lambda _e: run_offline("toggle"))
    _write_pid()
    poll()
    try:
        root.mainloop()
    finally:
        PID_FILE.unlink(missing_ok=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Always-on lower-right Model Router widget (above date/time).")
    parser.add_argument("--once", action="store_true", help="Print latest route JSON and exit.")
    parser.add_argument("--stop", action="store_true", help="Stop any running widget and exit.")
    parser.add_argument("--margin-x", type=int, default=8, help="Pixels from right edge (default: 8).")
    parser.add_argument("--margin-y", type=int, default=6, help="Pixels above taskbar/date-time (default: 6).")
    parser.add_argument("--no-above", action="store_true", help="Do not float above normal windows.")
    args = parser.parse_args(argv)

    if args.once:
        print(json.dumps(read_latest_route(), indent=2))
        return 0
    if args.stop:
        stopped = _stop_existing()
        print("Stopped Model Router widget." if stopped else "Model Router widget was not running.")
        return 0

    # Survive terminal exit when launched in background
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)

    _stop_existing()
    keep_above = not args.no_above
    try:
        return _run_gtk(args.margin_x, args.margin_y, keep_above)
    except Exception:
        return _run_tk(args.margin_x, args.margin_y, keep_above)


if __name__ == "__main__":
    raise SystemExit(main())
```
<!-- END FILE: scripts/router_hud_overlay.py -->

### 6.10 Offline Mode Toggle — Continue on Local/Colab When Antigravity Quota Is Exhausted (`scripts/offline_mode.py`)

- **Repository Path:** `scripts/offline_mode.py`
- **Installed / Runtime Location:** `~/.gemini/offline_mode.py` (`~/.local/bin/agy-offline` + `~/.local/share/applications/agy-offline.desktop`)
- **Size:** `600` lines (`24,318` bytes)

<!-- BEGIN FILE: scripts/offline_mode.py -->
```python
#!/usr/bin/env python3
"""Antigravity Offline Mode — keep working on Antigravity projects with Local / Colab models.

When the Antigravity App reports "individual quota reached … upgrade / top up"
(cloud quota and AI credits exhausted), the App chat itself cannot be pointed at
local Ollama or Colab models (App BYOK accepts Gemini API keys only). This tool
is the sanctioned fallback: it flips an "Offline Mode" toggle that

  1. auto-picks the best reachable backend
       Colab GPU  colab-ollama/qwen3-coder:30b  (:11436, L4 / A100)
       Local fast ollama-fast/qwen3.5:4b        (:11435)
       Local CPU  ollama/huihui_ai/qwen3.5-abliterated:9b (:11434)
  2. opens OpenCode on your current Antigravity project in a familiar GUI:
       gui  OpenCode Desktop (sessions sidebar, chat, diffs, file tree, browser) [default]
       web  OpenCode web UI in your browser (if Desktop is not installed)
       tui  terminal (or the Antigravity Python SDK REPL with `--sdk`)
     The auto-picked model becomes OpenCode's default while Offline Mode is on
     (restored on `off`), and a session "Offline Mode · <project>" is pre-seeded
     that reads AGENTS.md / HANDOFF.md so the project context carries over, and
  3. shows "OFFLINE <model>" on the lower-right Model Router widget.

It never touches Antigravity auth, quota, or credentials, and reads no secrets.

Usage:
  agy-offline toggle            # on <-> off (what the widget / desktop icon call)
  agy-offline on [WORKDIR]      # enable + open OpenCode Desktop on the project
  agy-offline on --ui web       # browser UI instead (--ui tui = terminal)
  agy-offline on --colab l4     # start Colab L4 first (colab-gpu l4), then launch
  agy-offline on --sdk          # Antigravity SDK REPL instead of OpenCode
  agy-offline launch            # re-open the GUI/agent (stays enabled)
  agy-offline off               # disable (widget returns to normal routing)
  agy-offline status            # JSON status (enabled, model, reachable backends)
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

HOME = Path.home()
GEMINI_DIR = HOME / ".gemini"
OFFLINE_STATE_FILE = GEMINI_DIR / "offline_mode.json"
ROUTER_EVENTS_FILE = GEMINI_DIR / "router_events.jsonl"
COLAB_STATE_FILE = GEMINI_DIR / "colab_ollama_state.json"
COLAB_GPU_BIN = HOME / ".local" / "bin" / "colab-gpu"
MAX_EVENTS = 300  # same cap as router_telemetry_hook.py
OPENCODE_CONFIG_FILE = HOME / ".config" / "opencode" / "opencode.json"
DESKTOP_BIN = HOME / ".local" / "bin" / "opencode-desktop"  # OpenCode Desktop GUI launcher
KICKOFF_LOG = GEMINI_DIR / "offline_kickoff.log"
DESKTOP_LOG = GEMINI_DIR / "opencode_desktop.log"
DESKTOP_STARTUP_GRACE_S = 5
UI_CHOICES = ("auto", "gui", "web", "tui")

OFFLINE_COLOR = "#e5484d"
TERMINAL_TITLE = "Antigravity Offline (Local/Colab)"

# Ordered best -> fallback. Each backend lists preferred models in order.
BACKENDS: list[dict[str, Any]] = [
    {
        "target": "colab",
        "provider": "colab-ollama",
        "port": 11436,
        "models": ["qwen3-coder:30b", "devstral:24b"],
    },
    {
        "target": "local",
        "provider": "ollama-fast",
        "port": 11435,
        "models": ["qwen3.5:4b"],
    },
    {
        "target": "local",
        "provider": "ollama",
        "port": 11434,
        "models": [
            "huihui_ai/qwen3.5-abliterated:9b",
            "huihui_ai/qwen3-abliterated:30b",
            "qwen3-coder:30b",
            "devstral:24b",
        ],
    },
]
VALID_COLAB_TIERS = ("l4", "a100")

DEFAULT_PROMPT = (
    "Antigravity cloud quota is exhausted, so you are now the Offline Mode builder for this "
    "Antigravity project. Read AGENTS.md and HANDOFF.md (if present) and follow their rules. "
    "Summarize the current project state and any PENDING queue items in at most 6 bullets, "
    "then wait for my instructions. Never read or print .env files, secrets, or API keys. "
    "When you finish a task, record status and verification results in HANDOFF.md."
)

Probe = Callable[[int], "set[str] | None"]


# --------------------------------------------------------------------------- probing
def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def probe_ollama(port: int, timeout: float = 1.5) -> set[str] | None:
    """Return the set of model names served on 127.0.0.1:<port>, or None if unreachable."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/tags", timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8") or "{}")
    except Exception:
        return None
    names: set[str] = set()
    for m in data.get("models", []) if isinstance(data, dict) else []:
        if isinstance(m, dict):
            for key in ("name", "model"):
                val = m.get(key)
                if isinstance(val, str) and val:
                    names.add(val)
                    if val.endswith(":latest"):
                        names.add(val[: -len(":latest")])
    return names


def _colab_gpu() -> str | None:
    try:
        raw = json.loads(COLAB_STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None
    sessions = raw.get("sessions") if isinstance(raw.get("sessions"), dict) else {"ollama-coder": raw}
    for sess in sessions.values():
        if isinstance(sess, dict) and sess.get("gpu"):
            return str(sess["gpu"]).upper()
    return None


def pick_route(probe: Probe = probe_ollama) -> dict[str, Any] | None:
    """Pick the best reachable backend + model (Colab GPU > local fast > local CPU)."""
    for backend in BACKENDS:
        served = probe(int(backend["port"]))
        if served is None:
            continue
        for model in backend["models"]:
            if model in served:
                route = {
                    "target": backend["target"],
                    "provider": backend["provider"],
                    "port": backend["port"],
                    "model": f"{backend['provider']}/{model}",
                    "model_name": model,
                    "base_url": f"http://127.0.0.1:{backend['port']}/v1",
                }
                if backend["target"] == "colab":
                    route["gpu"] = _colab_gpu() or "L4"
                return route
    return None


# --------------------------------------------------------------------------- state
def load_state(path: Path = OFFLINE_STATE_FILE) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        Path(tmp).unlink(missing_ok=True)
        raise


def save_state(state: dict[str, Any], path: Path = OFFLINE_STATE_FILE) -> None:
    _atomic_write(path, json.dumps(state, indent=2) + "\n")


def append_router_event(event: dict[str, Any], path: Path = ROUTER_EVENTS_FILE) -> None:
    """Append one event to the router events log read by the lower-right widget."""
    lines: list[str] = []
    if path.is_file():
        try:
            lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        except OSError:
            lines = []
    lines.append(json.dumps(event, separators=(",", ":")))
    _atomic_write(path, "\n".join(lines[-MAX_EVENTS:]) + "\n")


def resolve_workdir(arg: str | None, state: dict[str, Any]) -> Path:
    candidates = [arg, state.get("workdir"), os.environ.get("AGY_OFFLINE_WORKDIR")]
    candidates += [str(HOME / "grainbelter-x402-extract-mcp"), str(HOME)]
    for cand in candidates:
        if cand:
            p = Path(cand).expanduser()
            if p.is_dir():
                return p.resolve()
    return HOME


# --------------------------------------------------------------------------- commands
def find_opencode() -> str | None:
    """OpenCode CLI (prefer ~/.opencode/bin: the Desktop .deb also ships a GUI-only /usr/bin/opencode)."""
    preferred = HOME / ".opencode" / "bin" / "opencode"
    if preferred.is_file() and os.access(preferred, os.X_OK):
        return str(preferred)
    return shutil.which("opencode")


def build_agent_argv(
    route: dict[str, Any],
    workdir: Path,
    prompt: str = DEFAULT_PROMPT,
    use_sdk: bool = False,
    resume: bool = False,
    opencode_bin: str | None = None,
) -> list[str]:
    """Return the argv for the interactive offline agent (run inside a terminal)."""
    if use_sdk:
        return [
            sys.executable,
            str(Path(__file__).resolve()),
            "sdk-repl",
            "--model",
            str(route["model_name"]),
            "--base-url",
            str(route["base_url"]),
            "--workdir",
            str(workdir),
        ]
    oc = opencode_bin or find_opencode()
    if not oc:
        raise FileNotFoundError("opencode not found (expected on PATH or ~/.opencode/bin/opencode)")
    # OPENCODE_CONFIG_CONTENT is merged over the global/project opencode.json, so the
    # TUI starts on the auto-picked provider/model without touching any config file.
    # --standalone is required: the shared background service ignores client env vars.
    argv = ["env", "OPENCODE_CONFIG_CONTENT=" + json.dumps({"model": route["model"]}), oc, "--standalone"]
    if resume:
        argv.append("--continue")
    else:
        argv += ["--prompt", prompt]
    argv.append(str(workdir))
    return argv


def build_terminal_argv(
    agent_argv: list[str],
    workdir: Path,
    which: Callable[[str], str | None] = shutil.which,
) -> list[str]:
    """Wrap agent argv in the first available terminal emulator (shell stays open after exit)."""
    banner = (
        'printf "\\033[1;31m● OFFLINE MODE\\033[0m  Antigravity quota exhausted -> %s\\n\\n" "$AGY_OFFLINE_MODEL"; '
    )
    inner = [
        "bash",
        "-lc",
        'cd -- "$1" && shift && ' + banner + '"$@"; '
        'echo; echo "[agy-offline] agent exited — shell left open (run: agy-offline launch)"; exec bash -l',
        "_",
        str(workdir),
        *agent_argv,
    ]
    if which("gnome-terminal"):
        return ["gnome-terminal", f"--title={TERMINAL_TITLE}", f"--working-directory={workdir}", "--", *inner]
    if which("xfce4-terminal"):
        return ["xfce4-terminal", f"--title={TERMINAL_TITLE}", f"--working-directory={workdir}", "-x", *inner]
    if which("konsole"):
        return ["konsole", "--workdir", str(workdir), "-e", *inner]
    if which("x-terminal-emulator"):
        return ["x-terminal-emulator", "-e", *inner]
    if which("xterm"):
        return ["xterm", "-T", TERMINAL_TITLE, "-e", *inner]
    return inner


def _notify(summary: str, body: str = "") -> None:
    if shutil.which("notify-send"):
        try:
            subprocess.Popen(
                ["notify-send", "-a", "Antigravity Offline", summary, body],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            pass


def start_colab(tier: str) -> None:
    tier = tier.lower()
    if tier not in VALID_COLAB_TIERS:
        raise ValueError(f"Invalid Colab tier {tier!r}; use one of {VALID_COLAB_TIERS}")
    if not COLAB_GPU_BIN.is_file():
        raise FileNotFoundError(f"{COLAB_GPU_BIN} not found — run scripts/setup_tinyoffice.sh first")
    subprocess.run([str(COLAB_GPU_BIN), tier], check=False)


def resolve_ui(requested: str = "auto", which: Callable[[str], str | None] = shutil.which,
               desktop_bin: Path | None = None) -> str:
    """auto -> OpenCode Desktop GUI if installed, else web UI (browser), else terminal TUI."""
    if requested in ("gui", "web", "tui"):
        return requested
    desktop = desktop_bin or DESKTOP_BIN
    if desktop.is_file() or which("opencode-desktop"):
        return "gui"
    if which("xdg-open"):
        return "web"
    return "tui"


def set_default_model(model: str, config_file: Path | None = None) -> tuple[bool, str | None]:
    """Set "model" in the user's opencode.json (shared by Desktop / web / TUI).

    Returns (changed, previous_model). Never rewrites a missing or invalid config.
    """
    cfg_path = config_file or OPENCODE_CONFIG_FILE
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        return False, None
    if not isinstance(cfg, dict):
        return False, None
    prev = cfg.get("model") if isinstance(cfg.get("model"), str) else None
    if prev == model:
        return False, prev
    cfg["model"] = model
    _atomic_write(cfg_path, json.dumps(cfg, indent=2) + "\n")
    return True, prev


def restore_default_model(state: dict[str, Any], config_file: Path | None = None) -> bool:
    """Undo set_default_model() if the user has not picked another default meanwhile."""
    if "prev_model" not in state:
        return False
    cfg_path = config_file or OPENCODE_CONFIG_FILE
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(cfg, dict) or cfg.get("model") != state.get("model"):
        return False
    prev = state.get("prev_model")
    if prev:
        cfg["model"] = prev
    else:
        cfg.pop("model", None)
    _atomic_write(cfg_path, json.dumps(cfg, indent=2) + "\n")
    return True


def build_kickoff_argv(oc: str, route: dict[str, Any], workdir: Path, prompt: str = DEFAULT_PROMPT) -> list[str]:
    """`opencode run` on the shared background service -> session appears in the Desktop/web sidebar."""
    return [oc, "run", "-m", str(route["model"]), "--title", f"Offline Mode · {workdir.name}", prompt]


def _reload_opencode(oc: str) -> None:
    try:
        subprocess.run([oc, "reload"], cwd=str(HOME), timeout=30,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except Exception:
        pass


def pair_url(oc: str) -> str | None:
    """One-time sign-in link for the local OpenCode web UI (never logged or printed)."""
    try:
        res = subprocess.run([oc, "pair"], capture_output=True, text=True, timeout=60, check=False)
    except Exception:
        return None
    match = re.search(r"https?://(?:127\.0\.0\.1|localhost)[^\s\"'<>]+", res.stdout + "\n" + res.stderr)
    return match.group(0) if match else None


def cmd_launch(args: argparse.Namespace) -> int:
    state = load_state()
    if getattr(args, "colab", None):
        start_colab(args.colab)
    route = pick_route()
    if route is None:
        msg = (
            "No local/Colab model reachable. Start one with `colab-gpu l4` (Colab GPU) "
            "or `ollama serve` (local), then retry."
        )
        print(f"[agy-offline] {msg}", file=sys.stderr)
        _notify("Offline Mode: no model reachable", msg)
        return 2
    workdir = resolve_workdir(getattr(args, "workdir", None), state)
    use_sdk = bool(getattr(args, "sdk", False))
    resume = bool(getattr(args, "resume", False))
    prompt = getattr(args, "prompt", None) or DEFAULT_PROMPT
    ui = "tui" if use_sdk else resolve_ui(getattr(args, "ui", None) or "auto")
    dry_run = bool(getattr(args, "dry_run", False))
    was_enabled = bool(state.get("enabled"))
    state.update(
        {
            "enabled": True,
            "target": route["target"],
            "model": route["model"],
            "port": route["port"],
            "gpu": route.get("gpu"),
            "harness": "antigravity-sdk" if use_sdk else "opencode",
            "ui": ui,
            "workdir": str(workdir),
            "ts": time.time(),
        }
    )
    event = {
        "ts": _now_iso(),
        "target": route["target"],
        "model": route["model"],
        "port": route["port"],
        "gpu": route.get("gpu"),
        "status": "offline",
        "source": "agy-offline",
    }
    env = dict(os.environ, AGY_OFFLINE_MODEL=route["model"])
    env["PATH"] = f"{HOME}/.opencode/bin:{HOME}/.local/bin:" + env.get("PATH", "")

    if ui == "tui":
        agent_argv = build_agent_argv(route, workdir, prompt=prompt, use_sdk=use_sdk, resume=resume)
        term_argv = build_terminal_argv(agent_argv, workdir)
        save_state(state)
        append_router_event(event)
        if dry_run:
            print(json.dumps({"route": route, "ui": ui, "workdir": str(workdir), "argv": term_argv}, indent=2))
            return 0
        if term_argv and term_argv[0] == "bash":  # no GUI terminal: run inline
            return subprocess.call(term_argv, env=env, cwd=str(workdir))
        subprocess.Popen(term_argv, env=env, cwd=str(workdir), start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _notify("Offline Mode ON", f"{route['model']} in {workdir}")
        print(f"[agy-offline] ON -> {route['model']} ({route['target']}) in {workdir} [terminal]")
        return 0

    # GUI (OpenCode Desktop) or web UI: both use OpenCode's shared background service,
    # which reads the default model from ~/.config/opencode/opencode.json.
    oc = find_opencode()
    if not oc and not dry_run:
        raise FileNotFoundError("opencode CLI not found (expected ~/.opencode/bin/opencode)")
    oc = oc or "opencode"
    kickoff = None if resume or getattr(args, "no_kickoff", False) else build_kickoff_argv(oc, route, workdir, prompt)
    if dry_run:
        save_state(state)
        append_router_event(event)
        print(json.dumps({"route": route, "ui": ui, "workdir": str(workdir), "kickoff": kickoff,
                          "desktop": str(DESKTOP_BIN)}, indent=2))
        return 0

    changed, prev = set_default_model(route["model"])
    if changed and not (was_enabled and "prev_model" in state):
        state["prev_model"] = prev  # original default, restored by `agy-offline off`
    save_state(state)
    append_router_event(event)
    _reload_opencode(oc)
    if kickoff:
        KICKOFF_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(KICKOFF_LOG, "ab") as log:
            subprocess.Popen(kickoff, env=env, cwd=str(workdir), start_new_session=True,
                             stdin=subprocess.DEVNULL, stdout=log, stderr=log)

    desktop = str(DESKTOP_BIN) if DESKTOP_BIN.is_file() else (shutil.which("opencode-desktop") or "")
    if ui == "gui" and not desktop:
        print("[agy-offline] OpenCode Desktop not installed (re-run setup_tinyoffice.sh); using web UI.",
              file=sys.stderr)
        ui = "web"
    if ui == "gui":
        DESKTOP_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(DESKTOP_LOG, "ab") as dlog:
            proc = subprocess.Popen([desktop], env=env, cwd=str(workdir), start_new_session=True,
                                    stdin=subprocess.DEVNULL, stdout=dlog, stderr=dlog)
        try:
            rc = proc.wait(timeout=DESKTOP_STARTUP_GRACE_S)
        except subprocess.TimeoutExpired:
            rc = None  # still running -> GUI is up
        if rc not in (None, 0):
            # e.g. no Vulkan driver ("no GPU adapter"): fall back to the browser UI
            print(f"[agy-offline] OpenCode Desktop exited ({rc}); see {DESKTOP_LOG}. Using web UI.",
                  file=sys.stderr)
            ui = "web"
        else:
            where = "OpenCode Desktop"
    if ui != "gui":
        url = pair_url(oc)
        if not url:
            print("[agy-offline] Could not get a web UI link from `opencode pair`; falling back to terminal.",
                  file=sys.stderr)
            args.ui = "tui"
            return cmd_launch(args)
        subprocess.Popen(["xdg-open", url], start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        where = "OpenCode web UI"
    hint = f"Open session 'Offline Mode · {workdir.name}' in the sidebar" if kickoff else "Pick your project"
    _notify(f"Offline Mode ON — {where}", f"{route['model']}\n{hint}")
    print(f"[agy-offline] ON -> {route['model']} ({route['target']}) in {where}; {hint}.")
    return 0


def cmd_off(_args: argparse.Namespace) -> int:
    state = load_state()
    restored = restore_default_model(state)
    state.pop("prev_model", None)
    state["enabled"] = False
    state["ts"] = time.time()
    save_state(state)
    if restored:
        oc = find_opencode()
        if oc:
            _reload_opencode(oc)
    _notify("Offline Mode OFF", "Widget back to normal Antigravity routing")
    print("[agy-offline] OFF" + (" (OpenCode default model restored)" if restored else ""))
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    state = load_state()
    reach = {str(b["port"]): probe_ollama(int(b["port"])) is not None for b in BACKENDS}
    print(json.dumps({"enabled": bool(state.get("enabled")), "state": state, "reachable": reach}, indent=2))
    return 0


def cmd_sdk_repl(args: argparse.Namespace) -> int:
    """Interactive Antigravity SDK agent backed by a local OpenAI-compatible Ollama endpoint."""
    try:
        from google.antigravity import LocalOpenAIAgentConfig  # type: ignore[import-not-found]
        from google.antigravity.utils.interactive import run_interactive_loop  # type: ignore[import-not-found]
    except ImportError:
        print(
            "[agy-offline] Antigravity SDK not installed. Install with:\n"
            "  ~/.gemini/mcp-venv/bin/python -m pip install google-antigravity\n"
            "or use the default OpenCode harness (agy-offline launch).",
            file=sys.stderr,
        )
        return 3
    config = LocalOpenAIAgentConfig(
        model=args.model,
        base_url=args.base_url,
        workspaces=[args.workdir],
    ).lightweight()
    result = run_interactive_loop(config)
    if hasattr(result, "__await__"):
        import asyncio

        asyncio.run(result)  # type: ignore[arg-type]
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Antigravity Offline Mode (Local/Colab fallback).")
    sub = parser.add_subparsers(dest="cmd")

    def add_launch_opts(p: argparse.ArgumentParser) -> None:
        p.add_argument("workdir", nargs="?", help="Project directory (default: last used / repo / $HOME)")
        p.add_argument("--colab", choices=VALID_COLAB_TIERS, help="Start Colab GPU first (colab-gpu l4|a100)")
        p.add_argument("--sdk", action="store_true", help="Use Antigravity Python SDK REPL instead of OpenCode")
        p.add_argument("--resume", action="store_true", help="Continue the last OpenCode session")
        p.add_argument("--prompt", help="Custom first prompt for the agent")
        p.add_argument("--ui", choices=UI_CHOICES, default="auto",
                       help="gui = OpenCode Desktop (default if installed), web = browser, tui = terminal")
        p.add_argument("--no-kickoff", action="store_true", help="Do not pre-seed the 'Offline Mode' session")
        p.add_argument("--dry-run", action="store_true", help="Print route + command without launching")

    for name in ("on", "toggle", "launch"):
        add_launch_opts(sub.add_parser(name))
    sub.add_parser("off")
    sub.add_parser("status")
    sdk = sub.add_parser("sdk-repl")
    sdk.add_argument("--model", required=True)
    sdk.add_argument("--base-url", required=True)
    sdk.add_argument("--workdir", default=str(HOME))

    args = parser.parse_args(argv)
    cmd = args.cmd or "status"
    if cmd in ("on", "launch"):
        return cmd_launch(args)
    if cmd == "toggle":
        return cmd_off(args) if load_state().get("enabled") else cmd_launch(args)
    if cmd == "off":
        return cmd_off(args)
    if cmd == "sdk-repl":
        return cmd_sdk_repl(args)
    return cmd_status(args)


if __name__ == "__main__":
    raise SystemExit(main())
```
<!-- END FILE: scripts/offline_mode.py -->

### 6.11 Generated Configuration Templates & Custom Skill

> Replace `<USER>` with your Linux username (e.g., `tim` on `TinyOffice`). `scripts/setup_tinyoffice.sh` generates and merges all of these automatically with `0600` permissions on JSON configs and `.bak.orig` backups.

#### `~/.config/opencode/opencode.json` (`0600`)

```json
{
  "$schema": "https://opencode.ai/config.json",
  "model": "colab-ollama/qwen3-coder:30b",
  "provider": {
    "ollama": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Ollama (Local CPU :11434)",
      "options": {
        "baseURL": "http://127.0.0.1:11434/v1",
        "timeout": 300000
      },
      "models": {
        "huihui_ai/qwen3-abliterated:30b": {
          "name": "Qwen3 30B (Local :11434)",
          "limit": {
            "context": 64000,
            "output": 16384
          }
        },
        "huihui_ai/qwen3.5-abliterated:9b": {
          "name": "Qwen3.5 9B (Local :11434)",
          "limit": {
            "context": 64000,
            "output": 16384
          }
        },
        "qwen3-coder:30b": {
          "name": "Qwen3 Coder 30B (Local :11434)",
          "limit": {
            "context": 64000,
            "output": 16384
          }
        },
        "devstral:24b": {
          "name": "Devstral 24B (Local :11434)",
          "limit": {
            "context": 64000,
            "output": 16384
          }
        }
      }
    },
    "colab-ollama": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Ollama (Colab GPU :11436)",
      "options": {
        "baseURL": "http://127.0.0.1:11436/v1",
        "timeout": 300000
      },
      "models": {
        "qwen3-coder:30b": {
          "name": "Qwen3 Coder 30B (Colab GPU 64K)",
          "limit": {
            "context": 64000,
            "output": 16384
          }
        },
        "devstral:24b": {
          "name": "Devstral 24B (Colab GPU 64K)",
          "limit": {
            "context": 64000,
            "output": 16384
          }
        }
      }
    },
    "ollama-fast": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Ollama Fast (Local CPU :11435)",
      "options": {
        "baseURL": "http://127.0.0.1:11435/v1",
        "timeout": 300000
      },
      "models": {
        "qwen3.5:4b": {
          "name": "Qwen3.5 4B (Local CPU Fast :11435)",
          "limit": {
            "context": 64000,
            "output": 8192
          }
        }
      }
    }
  }
}
```

#### `~/.gemini/config/mcp_config.json` (`0600` — merged non-destructively with existing servers)

```json
{
  "mcpServers": {
    "opencode-local-coder": {
      "command": "/home/<USER>/.gemini/mcp-venv/bin/python",
      "args": [
        "/home/<USER>/.gemini/opencode_mcp_bridge.py"
      ]
    },
    "colab-mcp": {
      "command": "/home/<USER>/.local/bin/uvx",
      "args": [
        "git+https://github.com/googlecolab/colab-mcp"
      ],
      "timeout": 30000
    }
  }
}
```

#### `~/.gemini/config/hooks.json` (`0600` — Antigravity PreInvocation/Stop router telemetry hook)

```json
{
  "model-router-telemetry": {
    "enabled": true,
    "PreInvocation": [
      {
        "type": "command",
        "command": "/usr/bin/python3 /home/<USER>/.gemini/router_telemetry_hook.py",
        "timeout": 5
      }
    ],
    "Stop": [
      {
        "type": "command",
        "command": "/usr/bin/python3 /home/<USER>/.gemini/router_telemetry_hook.py",
        "timeout": 5
      }
    ]
  }
}
```

#### `/etc/systemd/system/ollama.service.d/override.conf` (Linux `systemd` hosts)

```ini
[Service]
Environment="OLLAMA_CONTEXT_LENGTH=64000"
```

#### `~/.config/autostart/ollama.desktop` (Non-`systemd` Linux fallback)

```ini
[Desktop Entry]
Type=Application
Name=Ollama Server (64K Context)
Comment=Auto-start local Ollama server with a 64K context window
Exec=env OLLAMA_CONTEXT_LENGTH=64000 ollama serve
Terminal=false
X-GNOME-Autostart-enabled=true
```

#### `~/.local/bin/colab-gpu-terminal` (`0755`)

```bash
#!/usr/bin/env bash
set -euo pipefail
HOME_DIR=/home/<USER>
DEFAULT_WORKDIR=/home/<USER>
COLAB_GPU_BIN=/home/<USER>/.local/bin/colab-gpu
export PATH="$HOME_DIR/.local/bin:$HOME_DIR/.opencode/bin:$PATH"
export OLLAMA_CONTEXT_LENGTH=64000
WORKDIR="${1:-$DEFAULT_WORKDIR}"
[[ -d "$WORKDIR" ]] || WORKDIR="$HOME_DIR"

if command -v gnome-terminal >/dev/null 2>&1; then
  exec gnome-terminal --title="Colab GPU Terminal" --working-directory="$WORKDIR" -- \
    bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
elif command -v xfce4-terminal >/dev/null 2>&1; then
  exec xfce4-terminal --title="Colab GPU Terminal" --working-directory="$WORKDIR" -x \
    bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
elif command -v konsole >/dev/null 2>&1; then
  exec konsole --workdir "$WORKDIR" -e \
    bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
elif command -v x-terminal-emulator >/dev/null 2>&1; then
  exec x-terminal-emulator -e \
    bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
elif command -v xterm >/dev/null 2>&1; then
  exec xterm -T "Colab GPU Terminal" -e \
    bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
else
  exec bash -lc 'cd -- "$1" && "$2" banner; exec bash -l' _ "$WORKDIR" "$COLAB_GPU_BIN"
fi
```

#### `~/.local/share/applications/colab-gpu-terminal.desktop` (`0755`)

```ini
[Desktop Entry]
Version=1.0
Type=Application
Name=Colab GPU Terminal
GenericName=Hybrid Antigravity + Colab GPU Console
Comment=Open a terminal pre-configured for Colab L4/A100 Ollama 64K & OpenCode
Exec=/home/<USER>/.local/bin/colab-gpu-terminal
Icon=utilities-terminal
Terminal=false
Categories=Development;System;TerminalEmulator;
StartupNotify=true
```

#### Antigravity Custom Skill — `colab-operator` (`SKILL.md`)

````markdown
---
name: colab-operator
description: Operate Google Colab environments via the `colab` CLI. Use when asked to create or manage CPU, GPU or TPU sessions, run Python/shell on a remote Colab VM, sync files, automate environment setup (packages, auth, Drive), or export session history.
---
# Skill: Colab Session Operator

Operate Google Colab environments via the `colab` CLI: provision CPU, GPU or TPU sessions, run Python/shell on the VM, sync files, and capture work as notebooks.

## Installation

If the user does not already have the `colab` tool installed, it can be acquired
by running `uv tool install git+https://github.com/googlecolab/google-colab-cli` or `pip install google-colab-cli`.

## When to activate
- Creating or managing CPU, GPU or TPU sessions.
- Running Python or shell on a remote Colab VM.
- Syncing files between local and remote.
- Automating environment setup (packages, auth, Drive).
- Exporting session history as a Jupyter notebook.

## Mental model (read this first)
- **A session == a live Jupyter kernel on a rented VM.** `colab new` allocates a billable VM; `colab stop` releases it. Sessions stay alive as long as the kernel is active, with the Colab backend automatically maintaining liveness.
- **Kernel state PERSISTS across `colab exec` / `colab repl` calls in the same session.** Each invocation reattaches to the *same* kernel (the kernel ID is cached in local state) and only closes the websocket on exit — it does **not** shut the kernel down.
- **Default working directory is `/content`.** Every `exec`/`repl`/`run` `cd`s there first; prefer absolute paths (`/content/...`) for file work.
- **`colab` is fire-and-forget.** Each command authenticates, does one thing, and exits.

## Authentication
- Global flag: `--auth={oauth2,adc}` (default `oauth2`). Pass `--auth=adc` *before* the subcommand to use Application Default Credentials: `colab --auth=adc new -s x`.
- **ADC setup** (`--auth=adc`, recommended for headless/agent use):
  ```bash
  gcloud auth application-default login \
      --scopes=openid,https://www.googleapis.com/auth/cloud-platform,https://www.googleapis.com/auth/userinfo.email,https://www.googleapis.com/auth/colaboratory
  ```
- **Verify auth**: `colab sessions` or `colab whoami`.
- Do NOT confuse `colab auth` (VM-side GCP creds) with CLI authentication.

## Workflow
- **Provision**: `colab new -s <name> [--gpu T4|L4|A100|G4|H100] [--tpu v5e1|v6e1] [--high-mem]`. Always pass `-s <name>`. Avoid unrecognized `--gpu` values (they silently fall back to A100).
- **Execute Python**: `colab exec -s <name> -f <script.py>` or piped stdin.
- **Execute Shell**: `colab ssh -s <name> -- <cmd>` (or `ProxyCommand colab ssh --proxy-mode -s <name>` for port forwarding). Never run `colab repl`, bare `colab ssh`, `colab auth`, or `colab drivemount` interactively from an agent.
- **One-shot jobs**: `colab run [--gpu T4|L4|A100] script.py [args...]` provisions, runs, and tears down automatically.
- **Inspect**: `colab sessions`, `colab status -s <name>`, `colab usage`, `colab log -s <name>`.

## Safety & Cost Control
- **Always `colab stop -s <name>` when done** (or `from google.colab import runtime; runtime.unassign()` inside scripts) — idle VMs burn compute units.
- Default to `L4` (24 GB VRAM) for Ollama coding models (`qwen3-coder:30b` / `devstral:24b`) and escalate to `A100` (40 GB VRAM) only when 64K KV cache or heavy batch speed warrants it; avoid `--high-mem` unless strictly required.
````

---

## 7. Open Hardening Watchlist (Non-Blocking Round 2 Follow-Ups)

The system passed Triad Round 2 at **88/100 GO** with zero `CRITICAL`/`HIGH` defects. The following non-blocking items are logged for a future maintenance pass:

1. **`MEDIUM` — Supply-Chain Pinning:** Pin exact immutable commit SHAs / versions for `google-colab-cli`, `colab-mcp`, and `fastmcp`, and replace unpinned `curl | sh` installers (Ollama, `uv`, OpenCode) with checksum-verified downloads.
2. **`MEDIUM` — Cross-Platform Installer:** `scripts/setup_tinyoffice.sh` is Linux-only (Ubuntu / Zorin OS / WSL2); add a companion macOS `launchd` installer if macOS workstations are added.
3. **`LOW` — Concurrency Lock on `STATE_FILE`:** Add `fcntl.flock` around read-modify-write state updates if multiple Antigravity subagents call `ensure_colab_ollama` simultaneously.
4. **`LOW` — Fine-Grained Complexity Routing:** Allow explicit `model` override inside `smart_route_and_execute` and surface per-tier latency telemetry in `get_usage_and_budget`.
