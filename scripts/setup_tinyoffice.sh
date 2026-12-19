#!/usr/bin/env bash
# =============================================================================
# One-Command Hybrid Antigravity + OpenCode + Ollama 64K + Colab GPU Installer
# Target: Ubuntu / Zorin OS (Linux desktop, e.g. tim@TinyOffice)
# Safe & idempotent: backs up existing configs to *.bak before updating.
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

log()  { printf '\n\033[1;34m[setup]\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32m[OK]\033[0m %s\n' "$*"; }
warn() { printf '  \033[1;33m[WARN]\033[0m %s\n' "$*"; }

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: This installer targets Linux (Ubuntu / Zorin OS)." >&2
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

uv tool install --force git+https://github.com/googlecolab/google-colab-cli
COLAB_BIN="$(command -v colab)"
ok "colab: $COLAB_BIN ($(colab version 2>/dev/null || echo installed))"

# Install keyrings.alt into google-colab-cli's venv as a safe fallback for headless shells
COLAB_VENV_PY="$(head -n 1 "$COLAB_BIN" | sed 's/^#!//')"
if [[ -x "$COLAB_VENV_PY" ]]; then
  uv pip install --python "$COLAB_VENV_PY" keyrings.alt >/dev/null 2>&1 || warn "Optional keyrings.alt install skipped"
fi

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
     sudo systemctl enable --now ollama; then
    ok "Configured /etc/systemd/system/ollama.service.d/override.conf and restarted ollama.service"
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

log "5/8 Writing OpenCode local/tunneled Ollama 64K config ($OPENCODE_CFG)..."
mkdir -p "$(dirname "$OPENCODE_CFG")"
if [[ -f "$OPENCODE_CFG" ]]; then
  cp "$OPENCODE_CFG" "${OPENCODE_CFG}.bak"
  ok "Backed up existing opencode.json -> ${OPENCODE_CFG}.bak"
fi
"$MCP_PYTHON" - "$OPENCODE_CFG" <<'PY'
import json, sys
from pathlib import Path

path = Path(sys.argv[1])
cfg = {}
if path.is_file():
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        cfg = {}

cfg["$schema"] = "https://opencode.ai/config.json"
# Default to Colab GPU qwen3-coder:30b (:11436); use ollama-fast/qwen3.5:4b (:11435) on CPU when Colab is off
cfg["model"] = "colab-ollama/qwen3-coder:30b"
providers = cfg.setdefault("provider", {})
providers["ollama"] = {
    "npm": "@ai-sdk/openai-compatible",
    "name": "Ollama (Local CPU :11434)",
    "options": {"baseURL": "http://127.0.0.1:11434/v1", "timeout": 300000},
    "models": {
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
}
providers["ollama-fast"] = {
    "npm": "@ai-sdk/openai-compatible",
    "name": "Ollama Fast (Local CPU :11435)",
    "options": {"baseURL": "http://127.0.0.1:11435/v1", "timeout": 300000},
    "models": {
        "qwen3.5:4b": {
            "name": "Qwen3.5 4B (Local CPU Fast :11435)",
            "limit": {"context": 64000, "output": 8192},
        },
    },
}
providers["colab-ollama"] = {
    "npm": "@ai-sdk/openai-compatible",
    "name": "Ollama (Colab GPU :11436)",
    "options": {"baseURL": "http://127.0.0.1:11436/v1", "timeout": 300000},
    "models": {
        "qwen3-coder:30b": {
            "name": "Qwen3 Coder 30B (Colab GPU 64K)",
            "limit": {"context": 64000, "output": 16384},
        },
        "devstral:24b": {
            "name": "Devstral 24B (Colab GPU 64K)",
            "limit": {"context": 64000, "output": 16384},
        },
    },
}
path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
PY
"$MCP_PYTHON" -m json.tool "$OPENCODE_CFG" >/dev/null
ok "Validated $OPENCODE_CFG"

log "6/8 Installing MCP bridge, SSH key, and colab-gpu CLI..."
cp "$SCRIPT_DIR/opencode_mcp_bridge.py" "$BRIDGE_DST"
chmod +x "$BRIDGE_DST"
"$MCP_PYTHON" -m py_compile "$BRIDGE_DST"
ok "Installed & verified $BRIDGE_DST"

# Install colab-gpu CLI pointing directly to $MCP_PYTHON so fastmcp always resolves
{
  printf '#!%s\n' "$MCP_PYTHON"
  tail -n +2 "$SCRIPT_DIR/colab_gpu_cli.py"
} > "$COLAB_GPU_BIN"
chmod +x "$COLAB_GPU_BIN"
ok "Installed $COLAB_GPU_BIN"

mkdir -p "$HOME_DIR/.ssh"
chmod 700 "$HOME_DIR/.ssh"
if [[ ! -f "$HOME_DIR/.ssh/id_ed25519" && ! -f "$HOME_DIR/.ssh/id_ecdsa" ]]; then
  ssh-keygen -t ed25519 -N "" -f "$HOME_DIR/.ssh/id_ed25519" -C "tinyoffice-colab-bridge"
  ok "Generated SSH key ~/.ssh/id_ed25519 for colab ssh tunneling"
else
  ok "Existing SSH key detected in ~/.ssh"
fi

log "7/8 Registering opencode-local-coder & colab-mcp in Antigravity ($ANTIGRAVITY_MCP_CFG)..."
mkdir -p "$(dirname "$ANTIGRAVITY_MCP_CFG")"
if [[ -f "$ANTIGRAVITY_MCP_CFG" ]]; then
  cp "$ANTIGRAVITY_MCP_CFG" "${ANTIGRAVITY_MCP_CFG}.bak"
  ok "Backed up existing mcp_config.json -> ${ANTIGRAVITY_MCP_CFG}.bak"
fi
"$MCP_PYTHON" - "$ANTIGRAVITY_MCP_CFG" "$LEGACY_MCP_CFG" "$MCP_PYTHON" "$BRIDGE_DST" "$UVX_BIN" <<'PY'
import json, sys
from pathlib import Path

primary, legacy, mcp_python, bridge_dst, uvx_bin = sys.argv[1:6]
primary_p = Path(primary)
legacy_p = Path(legacy)

cfg = {}
if primary_p.is_file():
    cfg = json.loads(primary_p.read_text(encoding="utf-8"))
elif legacy_p.is_file():
    cfg = json.loads(legacy_p.read_text(encoding="utf-8"))

servers = cfg.setdefault("mcpServers", {})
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
PY
"$MCP_PYTHON" -m json.tool "$ANTIGRAVITY_MCP_CFG" >/dev/null
ok "Validated $ANTIGRAVITY_MCP_CFG"

mkdir -p "$HOME_DIR/.gemini/config/rules"
if [[ -f "$SCRIPT_DIR/auto-model-router.md" ]]; then
  cp "$SCRIPT_DIR/auto-model-router.md" "$HOME_DIR/.gemini/config/rules/auto-model-router.md"
  ok "Installed global always-on router rule: $HOME_DIR/.gemini/config/rules/auto-model-router.md"
fi

log "8/8 Installing pinnable 'Colab GPU Terminal' taskbar launcher..."
cat > "$TERMINAL_LAUNCHER" <<EOF
#!/usr/bin/env bash
export PATH="$HOME_DIR/.local/bin:$HOME_DIR/.opencode/bin:\$PATH"
export OLLAMA_CONTEXT_LENGTH=64000
WORKDIR="\${1:-$REPO_ROOT}"
[[ -d "\$WORKDIR" ]] || WORKDIR="$HOME_DIR"
SHELL_CMD="cd '\$WORKDIR' && '$COLAB_GPU_BIN' banner; exec bash -l"

if command -v gnome-terminal >/dev/null 2>&1; then
  exec gnome-terminal --title="Colab GPU Terminal" --working-directory="\$WORKDIR" -- bash -lc "'$COLAB_GPU_BIN' banner; exec bash -l"
elif command -v xfce4-terminal >/dev/null 2>&1; then
  exec xfce4-terminal --title="Colab GPU Terminal" --working-directory="\$WORKDIR" -x bash -lc "'$COLAB_GPU_BIN' banner; exec bash -l"
elif command -v konsole >/dev/null 2>&1; then
  exec konsole --workdir "\$WORKDIR" -e bash -lc "'$COLAB_GPU_BIN' banner; exec bash -l"
elif command -v x-terminal-emulator >/dev/null 2>&1; then
  exec x-terminal-emulator -e bash -lc "\$SHELL_CMD"
elif command -v xterm >/dev/null 2>&1; then
  exec xterm -T "Colab GPU Terminal" -e bash -lc "\$SHELL_CMD"
else
  exec bash -lc "\$SHELL_CMD"
fi
EOF
chmod +x "$TERMINAL_LAUNCHER"

mkdir -p "$(dirname "$DESKTOP_APP")"
cat > "$DESKTOP_APP" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Colab GPU Terminal
GenericName=Hybrid Antigravity + Colab GPU Console
Comment=Open a terminal pre-configured for Colab L4/A100 Ollama 64K & OpenCode
Exec=$TERMINAL_LAUNCHER
Icon=utilities-terminal
Terminal=false
Categories=Development;System;TerminalEmulator;
StartupNotify=true
EOF
chmod +x "$DESKTOP_APP"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$HOME_DIR/.local/share/applications" >/dev/null 2>&1 || true
fi
if command -v gsettings >/dev/null 2>&1; then
  python3 - <<'PY' >/dev/null 2>&1 || true
import ast, subprocess
desktop_id = "colab-gpu-terminal.desktop"
raw = subprocess.check_output(
    ["gsettings", "get", "org.gnome.shell", "favorite-apps"], text=True
).strip()
apps = ast.literal_eval(raw)
if desktop_id not in apps:
    apps.append(desktop_id)
    subprocess.check_call(
        ["gsettings", "set", "org.gnome.shell", "favorite-apps", str(apps)]
    )
PY
fi
ok "Created pinnable desktop entry: $DESKTOP_APP"

log "Verification summary:"
"$COLAB_GPU_BIN" banner
cat <<EOF

Next Steps on $(hostname):
  1. Reload your shell PATH:
       source ~/.bashrc
  2. Sign in to Google Colab once (opens your browser):
       colab-gpu auth
  3. Pin the taskbar icon:
       Open your App Menu -> search "Colab GPU Terminal" -> right-click -> Pin to Taskbar / Dash
  4. In Antigravity -> MCP panel -> click Refresh to activate:
       - opencode-local-coder (delegate_to_opencode, ensure_colab_ollama, colab_ollama_status, stop_colab_ollama)
       - colab-mcp
  5. Test your first L4 -> A100 cloud GPU session:
       colab-gpu l4       # start L4 (24 GB VRAM) + Ollama 64K + SSH tunnel
       colab-gpu status   # verify GPU + models + CU balance
       colab-gpu a100     # switch to A100 (40 GB VRAM, stops L4 automatically)
       colab-gpu stop     # stop VM when finished to halt CU billing!
EOF
