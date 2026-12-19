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
ROUTER_PANEL_URI = "ui://opencode-local-coder/router-monitor.html"
ROUTER_PANEL_MIME = "text/html;profile=mcp-app"
ROUTER_PANEL_HTML_CANDIDATES = (
    Path.home() / ".gemini" / "router_monitor_panel.html",
    Path(__file__).resolve().parent / "router_monitor_panel.html",
)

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


@mcp.tool(meta={"ui": {"visibility": ["model", "app"]}})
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


def _build_router_panel_snapshot(
    limit: int = 50,
    target_filter: str = "all",
    session: str = DEFAULT_COLAB_SESSION,
) -> dict[str, Any]:
    """Assemble a fast (<50ms) structured snapshot for the Antigravity Model Router side panel."""
    safe_limit = max(1, min(int(limit or 50), MAX_ROUTER_EVENTS))
    norm_filter = (target_filter or "all").strip().lower()
    if norm_filter not in ("all", "antigravity", "colab", "local"):
        norm_filter = "all"

    all_events = _read_router_event_list()
    # Counts exclude lifecycle 'stopped' markers so ratios reflect actual model requests.
    counts = {"antigravity": 0, "colab": 0, "local": 0, "total": 0}
    last_posture: str | None = None
    last_cu: float | None = None
    for ev in all_events:
        if ev.get("posture"):
            last_posture = str(ev["posture"])
        if isinstance(ev.get("cu_balance"), (int, float)):
            last_cu = float(ev["cu_balance"])
        if ev.get("status") == "stopped":
            continue
        tgt = str(ev.get("target") or "")
        if tgt in ("antigravity", "colab", "local"):
            counts[tgt] += 1
            counts["total"] += 1

    offloaded = counts["colab"] + counts["local"]
    offload_pct = round((offloaded / counts["total"]) * 100, 1) if counts["total"] > 0 else 0.0

    filtered = [
        ev for ev in all_events if norm_filter == "all" or ev.get("target") == norm_filter
    ]
    recent = list(reversed(filtered[-safe_limit:]))
    active = next((ev for ev in reversed(all_events) if ev.get("status") != "stopped"), None)

    state = _load_state(session)
    tunnel_alive = _is_bridge_tunnel_pid(state.get("tunnel_pid"))
    fast_up, fast_models, _ = _query_local_fast_ollama_tags(timeout=0.4)
    local_up, local_models, _ = _query_local_ollama_tags(timeout=0.4)
    colab_up, colab_models, _ = _query_colab_ollama_tags(timeout=0.4)

    return {
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target_filter": norm_filter,
        "active": active,
        "counts": counts,
        "offload_pct": offload_pct,
        "posture": last_posture or "NORMAL",
        "cu_balance": last_cu,
        "backends": {
            "colab": {
                "session": session,
                "gpu": state.get("gpu"),
                "port": COLAB_TUNNEL_PORT,
                "tunnel_alive": tunnel_alive,
                "reachable": colab_up,
                "models": colab_models,
                "stop_error": state.get("stop_error"),
            },
            "local_fast": {
                "port": LOCAL_FAST_OLLAMA_PORT,
                "reachable": fast_up,
                "models": fast_models,
            },
            "local_cpu": {
                "port": LOCAL_OLLAMA_PORT,
                "reachable": local_up,
                "models": local_models,
            },
        },
        "events": recent,
    }


def _load_router_panel_html() -> str:
    for candidate in ROUTER_PANEL_HTML_CANDIDATES:
        if candidate.is_file():
            return candidate.read_text(encoding="utf-8")
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Model Router</title></head><body style='font-family:system-ui;padding:16px'>"
        "<h3>Model Router Panel Missing</h3>"
        "<p>Install router_monitor_panel.html via <code>bash scripts/setup_tinyoffice.sh</code>.</p>"
        "</body></html>"
    )


@mcp.tool(meta={"ui": {"visibility": ["model", "app"]}})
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


@mcp.resource(ROUTER_PANEL_URI, mime_type=ROUTER_PANEL_MIME)
def router_monitor_panel_resource() -> str:
    """Self-contained HTML5 MCP App UI for the Antigravity Model Router side panel."""
    return _load_router_panel_html()


@mcp.tool(
    title="Model Router",
    meta={
        "ui": {
            "resourceUri": ROUTER_PANEL_URI,
            "visibility": ["model", "app"],
        },
        "com.google.antigravity/ui": {
            "entrypoints": [
                {"type": "aux_pane", "title": "Model Router"},
                {"type": "global", "title": "Model Router"},
            ]
        },
    },
)
def open_router_monitor(
    limit: int = 50,
    target_filter: str = "all",
    session: str = DEFAULT_COLAB_SESSION,
) -> dict[str, Any]:
    """Open the live Model Router side panel showing Antigravity, Colab GPU, and Local Ollama request routing."""
    try:
        safe_session = _validate_session_name(session)
    except ValueError:
        safe_session = DEFAULT_COLAB_SESSION
    return _build_router_panel_snapshot(
        limit=limit,
        target_filter=target_filter,
        session=safe_session,
    )


@mcp.tool(meta={"ui": {"visibility": ["model", "app"]}})
def get_router_events(
    limit: int = 50,
    target_filter: str = "all",
    clear: bool = False,
    session: str = DEFAULT_COLAB_SESSION,
) -> dict[str, Any]:
    """Fetch (or clear) live Model Router telemetry events and backend status for the side panel UI."""
    try:
        safe_session = _validate_session_name(session)
    except ValueError:
        safe_session = DEFAULT_COLAB_SESSION
    if clear:
        _clear_router_events()
    return _build_router_panel_snapshot(
        limit=limit,
        target_filter=target_filter,
        session=safe_session,
    )


if __name__ == "__main__":
    mcp.run()
