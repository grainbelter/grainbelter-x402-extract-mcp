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
