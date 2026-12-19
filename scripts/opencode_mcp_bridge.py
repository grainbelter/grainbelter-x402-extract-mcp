#!/usr/bin/env python3
"""FastMCP bridge exposing local OpenCode (Ollama) delegation + dynamic Colab GPU (L4/A100) backend."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import time
import urllib.request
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
LOCAL_PROVIDER_PREFIX = "ollama/"
RUN_TIMEOUT_SECONDS = 600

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
COLAB_TUNNEL_PORT = int(os.environ.get("COLAB_OLLAMA_PORT", "11436"))
OLLAMA_CONTEXT_LENGTH = "64000"

STATE_FILE = Path.home() / ".gemini" / "colab_ollama_state.json"
TUNNEL_LOG_FILE = Path.home() / ".gemini" / "colab_ollama_tunnel.log"

mcp = FastMCP("opencode-local-coder")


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
    for name in ("id_ed25519", "id_ecdsa"):
        key_path = ssh_dir / name
        if key_path.is_file():
            return key_path
    raise FileNotFoundError(
        "No SSH key found at ~/.ssh/id_ed25519 or ~/.ssh/id_ecdsa. "
        "Generate one with: ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519"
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


def _load_state() -> dict[str, Any]:
    if not STATE_FILE.is_file():
        return {}
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _save_state(state: dict[str, Any]) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def _clear_state() -> None:
    try:
        STATE_FILE.unlink(missing_ok=True)
    except OSError:
        pass


def _is_pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _stop_tunnel_pid(pid: int | None) -> bool:
    if not _is_pid_alive(pid):
        return False
    assert pid is not None
    try:
        os.kill(pid, signal.SIGTERM)
        for _ in range(20):
            if not _is_pid_alive(pid):
                return True
            time.sleep(0.1)
        os.kill(pid, signal.SIGKILL)
        return True
    except OSError:
        return False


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


def _query_local_ollama_tags(timeout: float = 2.0) -> tuple[bool, list[str], str | None]:
    return _query_ollama_tags(LOCAL_OLLAMA_PORT, timeout=timeout)


def _parse_hardware_from_status(status_text: str) -> str | None:
    """Extract GPU/hardware tier (e.g. 'L4', 'A100', 'T4', 'CPU') from `colab status` output."""
    match = re.search(r"Hardware:\s*([A-Za-z0-9_-]+)", status_text)
    if match:
        return match.group(1).upper()
    return None


def _run_colab(
    colab_bin: str,
    args: list[str],
    auth_mode: str = "oauth2",
    input_text: str | None = None,
    timeout: int = 120,
) -> tuple[int, str, str]:
    """Run a non-interactive colab CLI command (never hangs waiting on TTY/OAuth)."""
    if auth_mode not in VALID_AUTH_MODES:
        return 2, "", f"Invalid auth_mode '{auth_mode}'. Choose one of {VALID_AUTH_MODES}."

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


def _detect_live_session(
    colab_bin: str,
    session: str,
    auth_mode: str,
) -> tuple[bool, str | None, str]:
    """Query live `colab status -s <session>` to detect whether it exists and its GPU tier."""
    rc, out, err = _run_colab(colab_bin, ["status", "-s", session], auth_mode=auth_mode, timeout=30)
    combined = f"{out}\n{err}".strip()
    if rc != 0:
        return False, None, combined
    return True, _parse_hardware_from_status(combined), combined


def _bootstrap_ollama_on_colab(
    colab_bin: str,
    session: str,
    auth_mode: str,
    pull_models: list[str],
) -> tuple[int, str, str]:
    """Install/start Ollama (64K context) on the Colab GPU VM and pull requested models."""
    bootstrap_py = f"""
import json, os, shutil, subprocess, sys, time, urllib.request

models_to_pull = {json.dumps(pull_models)}
drive_models = "/content/drive/MyDrive/ollama_models"
models_dir = drive_models if os.path.isdir("/content/drive/MyDrive") else "/content/ollama_models"
os.makedirs(models_dir, exist_ok=True)

if not shutil.which("ollama"):
    if not shutil.which("zstd"):
        subprocess.run(
            ["bash", "-lc", "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq zstd pciutils"],
            capture_output=True,
            text=True,
            check=False,
        )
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

if not already_up:
    log_fh = open("/tmp/ollama.log", "ab")
    subprocess.Popen(
        ["ollama", "serve"],
        env=env,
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
    print("ERROR: Ollama failed to start on Colab VM", file=sys.stderr)
    sys.exit(1)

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
) -> tuple[int | None, str | None]:
    """Start background OpenSSH local forward 127.0.0.1:<COLAB_TUNNEL_PORT> -> Colab VM:11434."""
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return None, "OpenSSH client ('ssh') not found on PATH."

    try:
        identity = _resolve_ssh_identity()
    except FileNotFoundError as exc:
        return None, str(exc)

    proxy_cmd = " ".join(
        [
            shlex.quote(colab_bin),
            f"--auth={auth_mode}",
            "ssh",
            "--proxy-mode",
            "-s",
            shlex.quote(session),
            "--force",
            "-i",
            shlex.quote(str(identity)),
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
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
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
    log_fh = open(TUNNEL_LOG_FILE, "wb")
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
            log_fh.close()
            err_tail = TUNNEL_LOG_FILE.read_text(encoding="utf-8", errors="replace")[-1500:]
            return None, f"SSH tunnel exited early (code {proc.returncode}): {err_tail}"
        ok, _, _ = _query_colab_ollama_tags(timeout=1.5)
        if ok:
            return proc.pid, None
        time.sleep(1)

    _stop_tunnel_pid(proc.pid)
    log_fh.close()
    err_tail = TUNNEL_LOG_FILE.read_text(encoding="utf-8", errors="replace")[-1500:]
    return (
        None,
        f"Timed out waiting for tunneled Colab Ollama at {OLLAMA_HOST}:{COLAB_TUNNEL_PORT}. Log: {err_tail}",
    )


def _ensure_colab_ollama_impl(
    gpu: str = "L4",
    session: str = DEFAULT_COLAB_SESSION,
    pull_models: list[str] | None = None,
    high_mem: bool = False,
    auth_mode: str = "oauth2",
) -> dict[str, Any]:
    normalized_gpu = gpu.strip().upper()
    if normalized_gpu not in SUPPORTED_GPUS:
        return {
            "ok": False,
            "error": f"Unsupported GPU '{gpu}'. Must be one of {SUPPORTED_GPUS} "
            "(validated strictly because colab CLI falls back to A100 on unknown values).",
        }

    try:
        colab_bin = _resolve_colab_binary()
    except FileNotFoundError as exc:
        return {"ok": False, "error": str(exc)}

    models_to_pull = ["qwen3-coder:30b"] if pull_models is None else pull_models
    state = _load_state()
    endpoint = f"http://{OLLAMA_HOST}:{COLAB_TUNNEL_PORT}/v1"

    # Fast path: reuse existing session + live tunnel if GPU matches and requested models are ready.
    if (
        state.get("session") == session
        and state.get("gpu") == normalized_gpu
        and _is_pid_alive(state.get("tunnel_pid"))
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
                    "session": session,
                    "gpu": normalized_gpu,
                    "port": COLAB_TUNNEL_PORT,
                    "endpoint": endpoint,
                    "tunnel_pid": state.get("tunnel_pid"),
                    "available_models": available,
                }

    # Always inspect LIVE Colab session status so we never leave an orphaned GPU running
    # or trigger double-billing / allocation refusal when STATE_FILE is empty or stale.
    if state.get("tunnel_pid"):
        _stop_tunnel_pid(state.get("tunnel_pid"))

    live_exists, live_gpu, _ = _detect_live_session(colab_bin, session, auth_mode=auth_mode)
    effective_old_gpu = live_gpu or (state.get("gpu") if state.get("session") == session else None)
    switched_from = None
    need_new_vm = True

    if live_exists:
        if effective_old_gpu == normalized_gpu:
            need_new_vm = False
        else:
            switched_from = effective_old_gpu or "UNKNOWN"
            _run_colab(colab_bin, ["stop", "-s", session], auth_mode=auth_mode, timeout=60)
            # Brief pause so Colab releases the freed GPU assignment before re-allocating.
            time.sleep(3)

    if need_new_vm:
        new_args = ["new", "-s", session, "--gpu", normalized_gpu]
        if high_mem and normalized_gpu in HIGH_MEM_GPUS:
            new_args.append("--high-mem")
        rc, out, err = _run_colab(colab_bin, new_args, auth_mode=auth_mode, timeout=180)
        if rc != 0:
            return {
                "ok": False,
                "stage": "colab_new",
                "exit_code": rc,
                "gpu": normalized_gpu,
                "switched_from": switched_from,
                "stdout": out,
                "stderr": err,
                "hint": "Check active assignments with 'colab sessions' or retry if Colab capacity is momentarily busy.",
            }

    rc, boot_out, boot_err = _bootstrap_ollama_on_colab(
        colab_bin=colab_bin,
        session=session,
        auth_mode=auth_mode,
        pull_models=models_to_pull,
    )
    if rc != 0:
        return {
            "ok": False,
            "stage": "bootstrap_ollama",
            "exit_code": rc,
            "session": session,
            "gpu": normalized_gpu,
            "stdout": boot_out,
            "stderr": boot_err,
        }

    tunnel_pid, tunnel_err = _start_ssh_tunnel(
        colab_bin=colab_bin,
        session=session,
        auth_mode=auth_mode,
    )
    if not tunnel_pid:
        return {
            "ok": False,
            "stage": "ssh_tunnel",
            "session": session,
            "gpu": normalized_gpu,
            "port": COLAB_TUNNEL_PORT,
            "error": tunnel_err,
        }

    _, available, _ = _query_colab_ollama_tags(timeout=3.0)
    new_state = {
        "session": session,
        "gpu": normalized_gpu,
        "auth_mode": auth_mode,
        "tunnel_pid": tunnel_pid,
        "port": COLAB_TUNNEL_PORT,
        "endpoint": endpoint,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _save_state(new_state)

    return {
        "ok": True,
        "reused": False,
        "switched_from": switched_from,
        "session": session,
        "gpu": normalized_gpu,
        "port": COLAB_TUNNEL_PORT,
        "endpoint": endpoint,
        "tunnel_pid": tunnel_pid,
        "bootstrap_output": boot_out.strip(),
        "available_models": available,
        "reminder": f"Remember to call stop_colab_ollama('{session}') when done to halt Compute Unit billing.",
    }


def _route_model_for_colab(model: str) -> str:
    """When delegating with gpu=..., route 'ollama/<m>' to 'colab-ollama/<m>' (port 11435)."""
    if model.startswith(COLAB_PROVIDER_PREFIX):
        return model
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
        proc = subprocess.run(
            cmd,
            cwd=str(workspace_path),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=RUN_TIMEOUT_SECONDS,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr, False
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
        timeout_msg = f"\n[opencode_mcp_bridge] Timed out after {RUN_TIMEOUT_SECONDS}s."
        return 124, stdout, f"{stderr}{timeout_msg}".strip(), True


@mcp.tool()
def ensure_colab_ollama(
    gpu: str = "L4",
    session: str = DEFAULT_COLAB_SESSION,
    pull_models: list[str] | None = None,
    high_mem: bool = False,
    auth_mode: str = "oauth2",
) -> str:
    """Provision or switch the Colab GPU Ollama backend ('L4' <-> 'A100') and tunnel 127.0.0.1:11435.

    Inspects live Colab session state so switching tiers (e.g. L4 -> A100) always stops the
    mismatched GPU first and never double-bills or collides with local Ollama on port 11434.
    """
    result = _ensure_colab_ollama_impl(
        gpu=gpu,
        session=session,
        pull_models=pull_models,
        high_mem=high_mem,
        auth_mode=auth_mode,
    )
    return json.dumps(result, indent=2)


@mcp.tool()
def colab_ollama_status(
    session: str = DEFAULT_COLAB_SESSION,
    auth_mode: str = "oauth2",
) -> str:
    """Inspect Colab tunnel (127.0.0.1:11435), local Ollama (127.0.0.1:11434), Colab session, and CU usage."""
    state = _load_state()
    colab_reachable, colab_models, colab_err = _query_colab_ollama_tags(timeout=2.0)
    local_reachable, local_models, _ = _query_local_ollama_tags(timeout=1.5)
    tunnel_alive = _is_pid_alive(state.get("tunnel_pid"))

    colab_info: dict[str, Any] = {}
    try:
        colab_bin = _resolve_colab_binary()
        rc_s, out_s, err_s = _run_colab(colab_bin, ["status", "-s", session], auth_mode=auth_mode, timeout=20)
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
            "tunnel_alive": tunnel_alive,
            "colab_ollama_port": COLAB_TUNNEL_PORT,
            "colab_ollama_reachable": colab_reachable,
            "colab_ollama_models": colab_models,
            "colab_ollama_error": colab_err,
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
    """Stop the local SSH tunnel (port 11435) and terminate the Colab GPU session to halt CU billing."""
    state = _load_state()
    tunnel_stopped = _stop_tunnel_pid(state.get("tunnel_pid"))
    try:
        colab_bin = _resolve_colab_binary()
    except FileNotFoundError as exc:
        _clear_state()
        return json.dumps(
            {
                "ok": False,
                "tunnel_stopped": tunnel_stopped,
                "error": str(exc),
            },
            indent=2,
        )

    rc, out, err = _run_colab(colab_bin, ["stop", "-s", session], auth_mode=auth_mode, timeout=60)
    _clear_state()
    return json.dumps(
        {
            "ok": rc == 0,
            "session": session,
            "tunnel_stopped": tunnel_stopped,
            "exit_code": rc,
            "stdout": out.strip(),
            "stderr": err.strip(),
        },
        indent=2,
    )


@mcp.tool()
def delegate_to_opencode(
    task: str,
    workspace_dir: str,
    model: str = DEFAULT_MODEL,
    gpu: str | None = None,
    auth_mode: str = "oauth2",
) -> str:
    """Delegate a scoped coding task to OpenCode (Ollama) in workspace_dir.

    Pass `gpu` ('L4' or 'A100') to automatically ensure/switch the Colab GPU Ollama backend
    on 127.0.0.1:11435 (routing to the 'colab-ollama' provider). Falls back once to
    devstral:24b if the primary call exits non-zero or times out.
    """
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
            pull_models=[pull_target],
            auth_mode=auth_mode,
        )
        if not colab_setup.get("ok"):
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

    prompt = (
        "Read AGENTS.md and HANDOFF.md first. "
        "Complete this task and update HANDOFF.md when done:\n\n"
        f"{task}"
    )

    attempted_models = [effective_model]
    exit_code, stdout, stderr, timed_out = _run_opencode(
        opencode_bin=opencode_bin,
        model=effective_model,
        prompt=prompt,
        workspace_path=workspace_path,
    )

    if exit_code == 0:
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
        attempted_models.append(fallback_model)
        fb_code, fb_stdout, fb_stderr, fb_timed_out = _run_opencode(
            opencode_bin=opencode_bin,
            model=fallback_model,
            prompt=prompt,
            workspace_path=workspace_path,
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


def _query_local_fast_ollama_tags(timeout: float = 1.5) -> tuple[bool, list[str], str | None]:
    return _query_ollama_tags(LOCAL_FAST_OLLAMA_PORT, timeout=timeout)


def _extract_min_percentage(data: Any) -> float | None:
    """Recursively extract the lowest remaining-quota percentage from agy usage JSON/text."""
    found: list[float] = []

    def _walk(obj: Any, parent_key: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                lk = k.lower()
                if isinstance(v, (int, float)) and any(
                    tok in lk for tok in ("remain", "percent", "pct", "available", "quota")
                ):
                    val = float(v)
                    if 0.0 <= val <= 1.0 and "pct" not in lk and "percent" not in lk:
                        val *= 100.0
                    if 0.0 <= val <= 100.0:
                        found.append(val)
                else:
                    _walk(v, lk)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item, parent_key)
        elif isinstance(obj, str):
            for m in re.finditer(r"(\d+(?:\.\d+)?)\s*%", obj):
                val = float(m.group(1))
                if 0.0 <= val <= 100.0:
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
    match = re.search(r"Current balance:\s*([0-9]+(?:\.[0-9]+)?)\s*compute units", usage_text, re.I)
    return float(match.group(1)) if match else None


def _collect_usage_and_budget(
    session: str = DEFAULT_COLAB_SESSION,
    auth_mode: str = "oauth2",
) -> dict[str, Any]:
    """Aggregate live Antigravity quota, Colab Compute Units, active GPU, and local Ollama health."""
    state = _load_state()
    agy_info = _query_agy_usage()
    colab_up, colab_models, _ = _query_colab_ollama_tags(timeout=1.5)
    local_fast_up, local_fast_models, _ = _query_local_fast_ollama_tags(timeout=1.5)
    local_cpu_up, local_cpu_models, _ = _query_local_ollama_tags(timeout=1.5)

    live_gpu: str | None = None
    cu_balance: float | None = None
    colab_usage_raw = ""
    colab_available = False
    try:
        colab_bin = _resolve_colab_binary()
        colab_available = True
        rc_s, out_s, err_s = _run_colab(colab_bin, ["status", "-s", session], auth_mode=auth_mode, timeout=15)
        if rc_s == 0:
            live_gpu = _parse_hardware_from_status(f"{out_s}\n{err_s}")
        rc_u, out_u, err_u = _run_colab(colab_bin, ["usage"], auth_mode=auth_mode, timeout=15)
        colab_usage_raw = (out_u or err_u).strip()
        if rc_u == 0:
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
            "cu_balance": cu_balance,
            "cu_low": (cu_balance is not None and cu_balance < 100.0),
            "live_gpu": live_gpu,
            "tunnel_alive": _is_pid_alive(state.get("tunnel_pid")),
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
    cu_balance = colab.get("cu_balance")
    cu_ok = cu_balance is None or cu_balance >= 50.0
    a100_cu_ok = cu_balance is None or cu_balance >= 100.0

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

    # Route decision based on complexity + live usage posture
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
        # Quota critically low (<15%) -> offload to strongest Colab GPU
        gpu = "A100" if a100_cu_ok else "L4"
        return {
            "action": "delegate",
            "tier": f"colab_{gpu.lower()}",
            "complexity": comp,
            "model": COLAB_DEFAULT_MODEL,
            "gpu": gpu,
            "reason": f"Antigravity quota is critically low ({posture}); offloading complex task to Colab {gpu}.",
        }

    if comp == "light":
        if local_fast.get("reachable"):
            return {
                "action": "delegate",
                "tier": "local_fast",
                "complexity": comp,
                "model": LOCAL_CPU_MODEL,
                "gpu": None,
                "reason": "Lightweight task routed to local TinyOffice qwen3.5:4b ($0 Antigravity quota, 0 Colab CU).",
            }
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
        if colab.get("cli_available") and a100_cu_ok:
            return {
                "action": "delegate",
                "tier": "colab_a100",
                "complexity": comp,
                "model": COLAB_DEFAULT_MODEL,
                "gpu": "A100",
                "reason": "Heavy/64K task routed to Colab A100 (40 GB VRAM, stops L4 first if active).",
            }
        if colab.get("cli_available") and cu_ok:
            return {
                "action": "delegate",
                "tier": "colab_l4",
                "complexity": comp,
                "model": COLAB_DEFAULT_MODEL,
                "gpu": "L4",
                "reason": "Heavy task routed to Colab L4 (conserving remaining Colab CU balance).",
            }

    # Default medium coding task: reuse active Colab, else start L4 if CU available, else local fast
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
    if colab.get("cli_available") and cu_ok:
        return {
            "action": "delegate",
            "tier": "colab_l4",
            "complexity": comp,
            "model": COLAB_DEFAULT_MODEL,
            "gpu": "L4",
            "reason": f"Standard coding task ({posture} posture) routed to Colab L4 qwen3-coder:30b ($0 Antigravity quota).",
        }
    if local_fast.get("reachable"):
        return {
            "action": "delegate",
            "tier": "local_fast",
            "complexity": comp,
            "model": LOCAL_CPU_MODEL,
            "gpu": None,
            "reason": "Colab unavailable/low CU; routed to local TinyOffice qwen3.5:4b ($0 quota, 0 CU).",
        }

    return {
        "action": "handle_in_antigravity",
        "tier": "antigravity",
        "complexity": comp,
        "model": "antigravity-orchestrator",
        "gpu": None,
        "reason": "No local Ollama or Colab backend available; handle directly in Antigravity.",
    }


@mcp.tool()
def get_usage_and_budget(
    session: str = DEFAULT_COLAB_SESSION,
    auth_mode: str = "oauth2",
) -> str:
    """Monitor live Antigravity quota (via `agy usage`), Colab Compute Units, active GPU, and local Ollama health.

    Returns a budget posture (`NORMAL`, `CONSERVE`, or `OFFLOAD_ONLY`) so Antigravity can
    autonomously decide when to keep work in Antigravity vs. offload to local Qwen or Colab L4/A100.
    """
    return json.dumps(_collect_usage_and_budget(session=session, auth_mode=auth_mode), indent=2)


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
    """
    budget = _collect_usage_and_budget(session=session, auth_mode=auth_mode)
    decision = _classify_task_and_choose_route(task=task, budget=budget, complexity=complexity)

    if dry_run or decision["action"] == "handle_in_antigravity":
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

    exec_json = delegate_to_opencode(
        task=task,
        workspace_dir=workspace_dir,
        model=decision["model"],
        gpu=decision["gpu"],
        auth_mode=auth_mode,
    )
    exec_result = json.loads(exec_json)

    teardown_result = None
    if auto_stop_colab and decision["gpu"]:
        teardown_result = json.loads(stop_colab_ollama(session=session, auth_mode=auth_mode))

    succeeded = exec_result.get("model_succeeded")
    summary = (
        f"Routed to {decision['tier']} ({succeeded or decision['model']}) "
        f"[posture={budget['posture']}, exit={exec_result.get('exit_code')}]: {decision['reason']}"
    )
    return json.dumps(
        {
            "decision": decision,
            "budget_posture": budget["posture"],
            "colab_cu_balance": budget["colab"].get("cu_balance"),
            "executed": True,
            "execution": exec_result,
            "auto_stop_result": teardown_result,
            "summary": summary,
        },
        indent=2,
    )


if __name__ == "__main__":
    mcp.run()
