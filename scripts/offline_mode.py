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
