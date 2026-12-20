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
  2. opens a terminal running OpenCode (or the Antigravity Python SDK with
     `--sdk`) on your current Antigravity project — AGENTS.md / HANDOFF.md are
     read natively so the project context carries over, and
  3. shows "OFFLINE <model>" on the lower-right Model Router widget.

It never touches Antigravity auth, quota, or credentials, and reads no secrets.

Usage:
  agy-offline toggle            # on <-> off (what the widget / desktop icon call)
  agy-offline on [WORKDIR]      # enable + launch terminal agent
  agy-offline on --colab l4     # start Colab L4 first (colab-gpu l4), then launch
  agy-offline on --sdk          # Antigravity SDK REPL instead of OpenCode
  agy-offline launch            # re-open the terminal agent (stays enabled)
  agy-offline off               # disable (widget returns to normal routing)
  agy-offline status            # JSON status (enabled, model, reachable backends)
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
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
    found = shutil.which("opencode")
    if found:
        return found
    fallback = HOME / ".opencode" / "bin" / "opencode"
    return str(fallback) if fallback.is_file() else None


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
    agent_argv = build_agent_argv(
        route,
        workdir,
        prompt=getattr(args, "prompt", None) or DEFAULT_PROMPT,
        use_sdk=use_sdk,
        resume=bool(getattr(args, "resume", False)),
    )
    state.update(
        {
            "enabled": True,
            "target": route["target"],
            "model": route["model"],
            "port": route["port"],
            "gpu": route.get("gpu"),
            "harness": "antigravity-sdk" if use_sdk else "opencode",
            "workdir": str(workdir),
            "ts": time.time(),
        }
    )
    save_state(state)
    append_router_event(
        {
            "ts": _now_iso(),
            "target": route["target"],
            "model": route["model"],
            "port": route["port"],
            "gpu": route.get("gpu"),
            "status": "offline",
            "source": "agy-offline",
        }
    )
    term_argv = build_terminal_argv(agent_argv, workdir)
    if getattr(args, "dry_run", False):
        print(json.dumps({"route": route, "workdir": str(workdir), "argv": term_argv}, indent=2))
        return 0
    env = dict(os.environ, AGY_OFFLINE_MODEL=route["model"])
    env["PATH"] = f"{HOME}/.local/bin:{HOME}/.opencode/bin:" + env.get("PATH", "")
    if term_argv and term_argv[0] == "bash":  # no GUI terminal: run inline
        return subprocess.call(term_argv, env=env, cwd=str(workdir))
    subprocess.Popen(term_argv, env=env, cwd=str(workdir), start_new_session=True,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _notify("Offline Mode ON", f"{route['model']} in {workdir}")
    print(f"[agy-offline] ON -> {route['model']} ({route['target']}) in {workdir}")
    return 0


def cmd_off(_args: argparse.Namespace) -> int:
    state = load_state()
    state["enabled"] = False
    state["ts"] = time.time()
    save_state(state)
    _notify("Offline Mode OFF", "Widget back to normal Antigravity routing")
    print("[agy-offline] OFF")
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
