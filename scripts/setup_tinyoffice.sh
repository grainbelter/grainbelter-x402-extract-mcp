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
