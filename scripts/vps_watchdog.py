"""Zero-Token On-VPS Health, Auto-Heal, Resource & Gas Watchdog.

Runs every 2 minutes via `x402-watchdog.timer` directly on the Ubuntu VPS CPU
using zero Antigravity/Gemini tokens and $0/mo extra infrastructure cost:

  1. Deep HTTP Probes:
     - `http://127.0.0.1:8000/health` (`status == "ok"`)
     - `http://127.0.0.1:11434/api/tags` (Ollama responsive)
     - `<PUBLIC_BASE_URL>/health` (Caddy public HTTPS/TLS proxy responsive)
  2. Two-Strike Auto-Healing + Anti-Flap Cooldown:
     - Restarts a hung daemon (`ollama.service`, `x402-extract-mcp.service`,
       or `caddy.service`) only after 2 consecutive failures and respects a
       configurable cooldown (`WATCHDOG_RESTART_COOLDOWN_SECONDS`, default 300s).
     - Dependency-aware: if local MCP is down, restarts `x402-extract-mcp.service`
       rather than needlessly restarting Caddy.
  3. Host Resource & Hot-Wallet Gas Checks:
     - Monitors disk usage (`< 85%`) and available memory (`>= 384 MiB`).
     - Checks `X402_PAY_TO` Base Mainnet ETH gas balance once per hour via
       JSON-RPC (`eth_getBalance`), warning if below `0.0005 ETH`.
  4. Optional Drop-In Phone/Webhook Alert Hooks (Silent Until Configured):
     - `WATCHDOG_NTFY_TOPIC`, `WATCHDOG_WEBHOOK_URL`, and `WATCHDOG_HC_PING_URL`
       are supported out of the box when the operator enables phone alerts later.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import pwd
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv

WEI_PER_ETH = 10**18
DEFAULT_MIN_GAS_WEI = 500_000_000_000_000  # 0.0005 ETH on Base L2
DEFAULT_GAS_CHECK_INTERVAL_SECONDS = 3_600
DEFAULT_CONSECUTIVE_STRIKES = 2
DEFAULT_RESTART_COOLDOWN_SECONDS = 300
DEFAULT_MAX_RESTARTS_PER_6H = 3
DEFAULT_ALERT_COOLDOWN_SECONDS = 1_800
DEFAULT_MAX_DISK_PCT = 85.0
DEFAULT_MIN_AVAIL_MEM_MB = 384
WATCHDOG_UA_HEADER = {"User-Agent": "x402-watchdog/1.0"}


@dataclass
class WatchdogConfig:
    state_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("WATCHDOG_STATE_PATH", "finance/watchdog_state.json")
        )
    )
    local_mcp_health_url: str = field(
        default_factory=lambda: os.getenv(
            "WATCHDOG_LOCAL_MCP_URL", "http://127.0.0.1:8000/health"
        ).strip()
    )
    ollama_tags_url: str = field(
        default_factory=lambda: (
            os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip().rstrip("/")
            + "/api/tags"
        )
    )
    public_base_url: str = field(
        default_factory=lambda: os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    )
    bridge_local_health_url: str = field(
        default_factory=lambda: os.getenv(
            "WATCHDOG_BRIDGE_LOCAL_URL", "http://127.0.0.1:8005/health"
        ).strip()
    )
    bridge_public_base_url: str = field(
        default_factory=lambda: os.getenv(
            "BRIDGE_PUBLIC_BASE_URL", "https://mcpmultitool.com"
        ).strip().rstrip("/")
    )
    bridge_data_dir: Path = field(
        default_factory=lambda: Path(
            os.getenv("WATCHDOG_BRIDGE_DATA_DIR", "/opt/agy-bridge-mcp/data")
        )
    )
    base_rpc_url: str = field(
        default_factory=lambda: os.getenv("BASE_RPC_URL", "https://mainnet.base.org").strip()
    )
    pay_to_address: str = field(
        default_factory=lambda: os.getenv("X402_PAY_TO", "").strip()
    )
    consecutive_strikes: int = field(
        default_factory=lambda: max(
            1, int(os.getenv("WATCHDOG_CONSECUTIVE_STRIKES", str(DEFAULT_CONSECUTIVE_STRIKES)))
        )
    )
    restart_cooldown_seconds: int = field(
        default_factory=lambda: max(
            30,
            int(
                os.getenv(
                    "WATCHDOG_RESTART_COOLDOWN_SECONDS",
                    str(DEFAULT_RESTART_COOLDOWN_SECONDS),
                )
            ),
        )
    )
    max_restarts_per_6h: int = field(
        default_factory=lambda: max(
            1,
            int(
                os.getenv(
                    "WATCHDOG_MAX_RESTARTS_PER_6H",
                    str(DEFAULT_MAX_RESTARTS_PER_6H),
                )
            ),
        )
    )
    max_disk_pct: float = field(
        default_factory=lambda: float(
            os.getenv("WATCHDOG_MAX_DISK_PCT", str(DEFAULT_MAX_DISK_PCT))
        )
    )
    min_avail_mem_mb: int = field(
        default_factory=lambda: max(
            64, int(os.getenv("WATCHDOG_MIN_AVAIL_MEM_MB", str(DEFAULT_MIN_AVAIL_MEM_MB)))
        )
    )
    min_gas_wei: int = field(
        default_factory=lambda: max(
            0, int(os.getenv("WATCHDOG_MIN_GAS_WEI", str(DEFAULT_MIN_GAS_WEI)))
        )
    )
    gas_check_interval_seconds: int = field(
        default_factory=lambda: max(
            60,
            int(
                os.getenv(
                    "WATCHDOG_GAS_CHECK_INTERVAL_SECONDS",
                    str(DEFAULT_GAS_CHECK_INTERVAL_SECONDS),
                )
            ),
        )
    )
    alert_cooldown_seconds: int = field(
        default_factory=lambda: max(
            60,
            int(
                os.getenv(
                    "WATCHDOG_ALERT_COOLDOWN_SECONDS",
                    str(DEFAULT_ALERT_COOLDOWN_SECONDS),
                )
            ),
        )
    )
    ntfy_topic: str = field(
        default_factory=lambda: os.getenv("WATCHDOG_NTFY_TOPIC", "").strip()
    )
    webhook_url: str = field(
        default_factory=lambda: os.getenv("WATCHDOG_WEBHOOK_URL", "").strip()
    )
    hc_ping_url: str = field(
        default_factory=lambda: os.getenv("WATCHDOG_HC_PING_URL", "").strip().rstrip("/")
    )
    http_timeout_seconds: float = 7.0
    check_public_tls: bool = True
    check_rest_discovery: bool = False
    check_bridge: bool = False


def _probe_rest_and_discovery(client: httpx.Client, public_base_url: str) -> tuple[bool, str]:
    """Zero-cost probe verifying POST /api/v1/validate_json_schema (402 + HTTP Bazaar) and discovery routes."""
    import base64

    base = public_base_url.rstrip("/")
    issues: list[str] = []
    try:
        r_402 = client.post(
            f"{base}/api/v1/validate_json_schema",
            json={},
            headers=WATCHDOG_UA_HEADER,
        )
        if r_402.status_code != 402:
            issues.append(f"rest_402={r_402.status_code}")
        else:
            raw_pr = r_402.headers.get("payment-required", "")
            if not raw_pr:
                issues.append("missing_payment_required_hdr")
            else:
                padded = raw_pr + "=" * (-len(raw_pr) % 4)
                pr_obj = json.loads(base64.b64decode(padded.encode("ascii")).decode("utf-8"))
                bz_type = (
                    ((pr_obj.get("extensions") or {}).get("bazaar") or {})
                    .get("info", {})
                    .get("input", {})
                    .get("type")
                )
                if bz_type != "http":
                    issues.append(f"bazaar_type={bz_type}")
    except Exception as exc:
        issues.append(f"rest_err={type(exc).__name__}")

    for path in ("/.well-known/x402", "/openapi.json", "/llms.txt"):
        try:
            rd = client.get(f"{base}{path}", headers=WATCHDOG_UA_HEADER)
            if rd.status_code != 200:
                issues.append(f"{path}={rd.status_code}")
        except Exception as exc:
            issues.append(f"{path}={type(exc).__name__}")

    if issues:
        return False, "; ".join(issues[:4])
    return True, "ok"


def _default_state() -> dict[str, Any]:
    return {
        "total_checks": 0,
        "last_checked_at": 0,
        "healthy": True,
        "consecutive_failures": {
            "ollama.service": 0,
            "x402-extract-mcp.service": 0,
            "agy-bridge-mcp.service": 0,
            "caddy.service": 0,
        },
        "last_restart_at": {
            "ollama.service": 0,
            "x402-extract-mcp.service": 0,
            "agy-bridge-mcp.service": 0,
            "caddy.service": 0,
        },
        "last_disk_vacuum_at": 0,
        "auto_restarts_total": 0,
        "restart_events": [],
        "gas_cache": {
            "checked_at": 0,
            "balance_wei": None,
            "balance_eth": None,
        },
        "last_alert_at": 0,
        "last_incident_active": False,
        "latest_snapshot": {},
    }


def load_watchdog_state(path: Path) -> dict[str, Any]:
    base = _default_state()
    if not path.is_file():
        return base
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            return base
        for key in (
            "total_checks",
            "last_checked_at",
            "healthy",
            "auto_restarts_total",
            "last_alert_at",
            "last_incident_active",
            "last_disk_vacuum_at",
        ):
            if key in loaded:
                base[key] = loaded[key]
        if isinstance(loaded.get("consecutive_failures"), dict):
            for k, v in loaded["consecutive_failures"].items():
                base["consecutive_failures"][str(k)] = int(v or 0)
        if isinstance(loaded.get("last_restart_at"), dict):
            for k, v in loaded["last_restart_at"].items():
                base["last_restart_at"][str(k)] = int(v or 0)
        if isinstance(loaded.get("restart_events"), list):
            base["restart_events"] = list(loaded["restart_events"])[-25:]
        if isinstance(loaded.get("gas_cache"), dict):
            base["gas_cache"].update(loaded["gas_cache"])
        if isinstance(loaded.get("latest_snapshot"), dict):
            base["latest_snapshot"] = loaded["latest_snapshot"]
        return base
    except Exception:
        return base


def save_watchdog_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(state, indent=2, sort_keys=True) + "\n")
    # Ensure x402swarm operator user can read state seamlessly if running as root
    if os.geteuid() == 0:
        try:
            pw = pwd.getpwnam("x402swarm")
            os.chown(tmp, pw.pw_uid, pw.pw_gid)
            os.chmod(tmp, 0o640)
        except KeyError:
            pass
    os.replace(str(tmp), str(path))


def _read_available_memory_mb() -> int | None:
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return None
    try:
        for line in meminfo.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                parts = line.split()
                if len(parts) >= 2:
                    return int(parts[1]) // 1024
    except Exception:
        return None
    return None


def _read_disk_used_pct(target: Path) -> float:
    check_dir = target if target.exists() else Path("/")
    usage = shutil.disk_usage(check_dir)
    if usage.total <= 0:
        return 0.0
    return round((usage.used / usage.total) * 100.0, 2)


def _should_check_public_url(public_base_url: str, enabled: bool) -> bool:
    if not enabled or not public_base_url:
        return False
    parsed = urlparse(public_base_url)
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    return host not in ("", "localhost", "127.0.0.1", "::1")


def _default_service_restarter(unit_name: str) -> tuple[bool, str]:
    if unit_name == "caddy.service":
        val = subprocess.run(
            ["caddy", "validate", "--config", "/etc/caddy/Caddyfile"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if val.returncode != 0:
            err = (val.stderr or val.stdout or f"validate_exit={val.returncode}").strip()
            return False, f"caddy_validate_failed:{err[:180]}"
    subprocess.run(
        ["systemctl", "reset-failed", unit_name],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    proc = subprocess.run(
        ["systemctl", "restart", unit_name],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode == 0:
        return True, "restarted"
    err = (proc.stderr or proc.stdout or f"exit={proc.returncode}").strip()
    return False, err[:240]


def _default_disk_vacuumer() -> tuple[bool, str]:
    proc = subprocess.run(
        ["journalctl", "--vacuum-time=7d", "--vacuum-size=250M"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if proc.returncode == 0:
        return True, (proc.stderr or proc.stdout or "vacuumed").strip()[:160]
    err = (proc.stderr or proc.stdout or f"exit={proc.returncode}").strip()
    return False, err[:160]


@contextlib.contextmanager
def _remediation_lock_nonblocking(state_dir: Path) -> Iterator[bool]:
    """Try acquiring the shared remediation.lock mutex non-blockingly so Watchdog never collides with Sentinel."""
    lock_path = state_dir / "remediation.lock"
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o660)
        if os.geteuid() == 0:
            try:
                pw = pwd.getpwnam("x402swarm")
                os.chown(lock_path, pw.pw_uid, pw.pw_gid)
                os.chmod(lock_path, 0o660)
            except (KeyError, OSError):
                pass
    except OSError:
        yield True
        return
    locked = False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except BlockingIOError:
            locked = False
        yield locked
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _probe_json_ok(client: httpx.Client, url: str, *, require_status_ok: bool) -> tuple[bool, str]:
    try:
        resp = client.get(url, headers=WATCHDOG_UA_HEADER)
        if resp.status_code != 200:
            return False, f"http_{resp.status_code}"
        if require_status_ok:
            body = resp.json()
            if not isinstance(body, dict) or body.get("status") != "ok":
                return False, "invalid_health_payload"
        return True, "ok"
    except Exception as exc:
        return False, type(exc).__name__


def _fetch_eth_balance_wei(client: httpx.Client, rpc_url: str, address: str) -> int | None:
    if not rpc_url or not address.startswith("0x") or len(address) != 42:
        return None
    try:
        resp = client.post(
            rpc_url,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_getBalance",
                "params": [address, "latest"],
            },
        )
        if resp.status_code != 200:
            return None
        result = resp.json().get("result")
        if isinstance(result, str) and result.startswith("0x"):
            return int(result, 16)
    except Exception:
        return None
    return None


def _dispatch_optional_alerts(
    client: httpx.Client,
    cfg: WatchdogConfig,
    *,
    healthy: bool,
    message: str,
    should_notify_incident: bool,
) -> list[str]:
    sent: list[str] = []
    if cfg.hc_ping_url:
        ping_target = cfg.hc_ping_url if healthy else f"{cfg.hc_ping_url}/fail"
        try:
            client.post(ping_target, content=message.encode("utf-8"))
            sent.append("healthchecks_io")
        except Exception:
            pass

    if not should_notify_incident:
        return sent

    if cfg.ntfy_topic:
        ntfy_url = (
            cfg.ntfy_topic
            if cfg.ntfy_topic.startswith(("http://", "https://"))
            else f"https://ntfy.sh/{cfg.ntfy_topic.lstrip('/')}"
        )
        try:
            client.post(
                ntfy_url,
                content=message.encode("utf-8"),
                headers={
                    "Title": "x402-extract-mcp VPS Watchdog",
                    "Priority": "default" if healthy else "high",
                },
            )
            sent.append("ntfy")
        except Exception:
            pass

    if cfg.webhook_url:
        try:
            client.post(
                cfg.webhook_url,
                json={"content": message, "text": message},
            )
            sent.append("webhook")
        except Exception:
            pass

    return sent


def _maybe_repair_finance_ownership(target_dir: Path) -> bool:
    """Ensure finance/ or bridge data/ and all SQLite WAL/report files remain writable by x402swarm after root tasks or deploys."""
    if os.geteuid() != 0 or not target_dir.is_dir():
        return False
    try:
        pw = pwd.getpwnam("x402swarm")
    except KeyError:
        return False
    repaired = False
    entries = [target_dir] + [
        p for p in target_dir.iterdir() if not p.is_symlink()
    ]
    for item in entries:
        try:
            st = item.stat()
            if st.st_uid != pw.pw_uid or st.st_gid != pw.pw_gid:
                os.chown(item, pw.pw_uid, pw.pw_gid)
                repaired = True
            if item.is_file():
                mode = st.st_mode & 0o777
                if item.suffix == ".pem" and mode != 0o600:
                    os.chmod(item, 0o600)
                    repaired = True
                elif item.name.startswith(("ledger.db", "bridge.db")) and (mode & 0o660) != 0o660:
                    os.chmod(item, 0o660)
                    repaired = True
        except OSError:
            continue
    return repaired


def run_watchdog_cycle(
    cfg: WatchdogConfig,
    *,
    auto_heal: bool = False,
    now: int | None = None,
    http_client: httpx.Client | None = None,
    restarter: Callable[[str], tuple[bool, str]] | None = None,
    disk_pct_reader: Callable[[Path], float] | None = None,
    mem_mb_reader: Callable[[], int | None] | None = None,
    disk_vacuumer: Callable[[], tuple[bool, str]] | None = None,
) -> dict[str, Any]:
    """Execute one zero-token watchdog check and optional two-strike auto-heal across ai-agentz.com & mcpmultitool.com."""
    ts = int(now if now is not None else time.time())
    if auto_heal:
        _maybe_repair_finance_ownership(cfg.state_path.parent)
        if cfg.check_bridge and cfg.bridge_data_dir.is_dir():
            _maybe_repair_finance_ownership(cfg.bridge_data_dir)
    state = load_watchdog_state(cfg.state_path)
    restart_fn = restarter or _default_service_restarter
    read_disk = disk_pct_reader or _read_disk_used_pct
    read_mem = mem_mb_reader or _read_available_memory_mb
    vacuum_fn = disk_vacuumer or _default_disk_vacuumer

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=cfg.http_timeout_seconds)
    try:
        ollama_ok, ollama_detail = _probe_json_ok(
            client, cfg.ollama_tags_url, require_status_ok=False
        )
        mcp_ok, mcp_detail = _probe_json_ok(
            client, cfg.local_mcp_health_url, require_status_ok=True
        )

        check_tls = _should_check_public_url(cfg.public_base_url, cfg.check_public_tls)
        if check_tls:
            caddy_ok, caddy_detail = _probe_json_ok(
                client, f"{cfg.public_base_url}/health", require_status_ok=True
            )
        else:
            caddy_ok, caddy_detail = True, "skipped"

        if check_tls and cfg.check_rest_discovery:
            rest_disc_ok, rest_disc_detail = _probe_rest_and_discovery(client, cfg.public_base_url)
        else:
            rest_disc_ok, rest_disc_detail = True, "skipped"

        # Optional mcpmultitool.com (agy-bridge-mcp) local + public HTTPS probes
        check_bridge_tls = _should_check_public_url(
            cfg.bridge_public_base_url, cfg.check_public_tls and cfg.check_bridge
        )
        if cfg.check_bridge and cfg.bridge_local_health_url:
            bridge_ok, bridge_detail = _probe_json_ok(
                client, cfg.bridge_local_health_url, require_status_ok=True
            )
        else:
            bridge_ok, bridge_detail = True, "skipped"

        if check_bridge_tls:
            bridge_caddy_ok, bridge_caddy_detail = _probe_json_ok(
                client, f"{cfg.bridge_public_base_url}/bridge/health", require_status_ok=True
            )
        else:
            bridge_caddy_ok, bridge_caddy_detail = True, "skipped"

        # Update consecutive failure counters with upstream dependency awareness:
        # If local MCP (or local bridge) is down, Caddy's public failure on that domain is an upstream symptom.
        strikes = state["consecutive_failures"]
        strikes["ollama.service"] = 0 if ollama_ok else int(strikes.get("ollama.service", 0)) + 1
        strikes["x402-extract-mcp.service"] = (
            0 if mcp_ok else int(strikes.get("x402-extract-mcp.service", 0)) + 1
        )
        if cfg.check_bridge:
            strikes["agy-bridge-mcp.service"] = (
                0 if bridge_ok else int(strikes.get("agy-bridge-mcp.service", 0)) + 1
            )
        else:
            strikes["agy-bridge-mcp.service"] = 0

        caddy_fault_x402 = check_tls and (not caddy_ok) and mcp_ok
        caddy_fault_bridge = check_bridge_tls and (not bridge_caddy_ok) and bridge_ok
        if caddy_fault_x402 or caddy_fault_bridge:
            strikes["caddy.service"] = int(strikes.get("caddy.service", 0)) + 1
        elif (not check_tls or caddy_ok) and (not check_bridge_tls or bridge_caddy_ok):
            strikes["caddy.service"] = 0

        restarted: list[dict[str, Any]] = []
        flap_quarantined: list[str] = []
        units_order = (
            "ollama.service",
            "x402-extract-mcp.service",
            "agy-bridge-mcp.service",
            "caddy.service",
        )
        six_hours_ago = ts - (6 * 3600)
        for unit in units_order:
            unit_strikes = int(strikes.get(unit, 0))
            last_restart = int(state["last_restart_at"].get(unit, 0))
            cooldown_ready = (ts - last_restart) >= cfg.restart_cooldown_seconds
            unit_restarts_6h = sum(
                1
                for ev in state["restart_events"]
                if ev.get("unit") == unit and int(ev.get("timestamp") or 0) >= six_hours_ago
            )
            if auto_heal and unit_strikes >= cfg.consecutive_strikes and cooldown_ready:
                if unit_restarts_6h >= cfg.max_restarts_per_6h:
                    flap_quarantined.append(f"{unit}:{unit_restarts_6h}/{cfg.max_restarts_per_6h}_in_6h")
                    continue
                with _remediation_lock_nonblocking(cfg.state_path.parent) as got_lock:
                    if not got_lock:
                        continue
                    ok_restart, r_detail = restart_fn(unit)
                state["last_restart_at"][unit] = ts
                if ok_restart:
                    state["auto_restarts_total"] = int(state.get("auto_restarts_total", 0)) + 1
                event = {
                    "timestamp": ts,
                    "unit": unit,
                    "strikes": unit_strikes,
                    "success": ok_restart,
                    "detail": r_detail,
                }
                restarted.append(event)
                state["restart_events"].append(event)
                state["restart_events"] = state["restart_events"][-25:]

        # Host resource checks (with autonomous journal vacuum before escalating disk pressure)
        disk_pct = read_disk(cfg.state_path.parent)
        disk_vacuumed: dict[str, Any] | None = None
        if auto_heal and disk_pct >= cfg.max_disk_pct:
            last_vac = int(state.get("last_disk_vacuum_at") or 0)
            if (ts - last_vac) >= cfg.restart_cooldown_seconds:
                ok_vac, vac_detail = vacuum_fn()
                state["last_disk_vacuum_at"] = ts
                new_disk_pct = read_disk(cfg.state_path.parent)
                disk_vacuumed = {
                    "success": ok_vac,
                    "detail": vac_detail,
                    "before_pct": disk_pct,
                    "after_pct": new_disk_pct,
                }
                disk_pct = new_disk_pct

        mem_avail_mb = read_mem()
        warnings: list[str] = []
        if flap_quarantined:
            warnings.append("restart_flap_quarantine:" + ",".join(flap_quarantined))
        if check_tls and cfg.check_rest_discovery and not rest_disc_ok:
            warnings.append(f"rest_discovery_degraded:{rest_disc_detail}")
        if disk_pct >= cfg.max_disk_pct:
            warnings.append(f"high_disk_usage:{disk_pct:.1f}%>={cfg.max_disk_pct:.1f}%")
        if mem_avail_mb is not None and mem_avail_mb < cfg.min_avail_mem_mb:
            warnings.append(f"low_available_ram:{mem_avail_mb}MB<{cfg.min_avail_mem_mb}MB")

        # Hourly Base Mainnet hot-wallet ETH gas check
        gas_cache = state["gas_cache"]
        last_gas_ts = int(gas_cache.get("checked_at") or 0)
        balance_wei = gas_cache.get("balance_wei")
        if cfg.pay_to_address and (
            balance_wei is None or (ts - last_gas_ts) >= cfg.gas_check_interval_seconds
        ):
            fetched_wei = _fetch_eth_balance_wei(client, cfg.base_rpc_url, cfg.pay_to_address)
            if fetched_wei is not None:
                balance_wei = fetched_wei
                gas_cache["checked_at"] = ts
                gas_cache["balance_wei"] = fetched_wei
                gas_cache["balance_eth"] = round(fetched_wei / WEI_PER_ETH, 8)

        if isinstance(balance_wei, int) and balance_wei < cfg.min_gas_wei:
            warnings.append(
                f"low_hot_wallet_eth_gas:{balance_wei / WEI_PER_ETH:.6f}ETH<{cfg.min_gas_wei / WEI_PER_ETH:.6f}ETH"
            )

        services_healthy = bool(
            ollama_ok
            and mcp_ok
            and (caddy_ok if check_tls else True)
            and (bridge_ok if cfg.check_bridge else True)
            and (bridge_caddy_ok if check_bridge_tls else True)
        )
        overall_healthy = bool(services_healthy and not warnings)

        # Determine whether an optional external webhook/ntfy alert should fire
        was_incident = bool(state.get("last_incident_active", False))
        incident_now = not overall_healthy or bool(restarted)
        cooldown_alert_ok = (ts - int(state.get("last_alert_at") or 0)) >= cfg.alert_cooldown_seconds
        should_notify = False
        alert_msg = "ai-agentz.com & mcpmultitool.com healthy"
        if incident_now and (not was_incident or bool(restarted) or cooldown_alert_ok):
            should_notify = True
            parts = []
            if not ollama_ok:
                parts.append(f"ollama={ollama_detail}")
            if not mcp_ok:
                parts.append(f"mcp={mcp_detail}")
            if check_tls and not caddy_ok:
                parts.append(f"caddy_x402={caddy_detail}")
            if cfg.check_bridge and not bridge_ok:
                parts.append(f"bridge={bridge_detail}")
            if check_bridge_tls and not bridge_caddy_ok:
                parts.append(f"caddy_bridge={bridge_caddy_detail}")
            if warnings:
                parts.extend(warnings)
            if restarted:
                parts.append(
                    "auto_restarted=" + ",".join(f"{e['unit']}:{e['detail']}" for e in restarted)
                )
            alert_msg = "ALERT x402-watchdog: " + "; ".join(parts)
        elif was_incident and overall_healthy:
            should_notify = True
            alert_msg = "RESOLVED x402-watchdog: all services & thresholds healthy"

        alerts_sent = _dispatch_optional_alerts(
            client,
            cfg,
            healthy=overall_healthy,
            message=alert_msg,
            should_notify_incident=should_notify,
        )
        if should_notify and alerts_sent:
            state["last_alert_at"] = ts
        state["last_incident_active"] = not overall_healthy

        restarts_24h = sum(
            1
            for ev in state["restart_events"]
            if int(ev.get("timestamp") or 0) >= (ts - 86_400) and ev.get("success")
        )

        snapshot = {
            "checked_at": ts,
            "healthy": overall_healthy,
            "services_healthy": services_healthy,
            "probes": {
                "ollama": {"ok": ollama_ok, "detail": ollama_detail},
                "mcp_local": {"ok": mcp_ok, "detail": mcp_detail},
                "caddy_public_tls": {"ok": caddy_ok, "detail": caddy_detail},
                "rest_and_discovery": {"ok": rest_disc_ok, "detail": rest_disc_detail},
                "bridge_local": {"ok": bridge_ok, "detail": bridge_detail},
                "bridge_public_tls": {"ok": bridge_caddy_ok, "detail": bridge_caddy_detail},
            },
            "resources": {
                "disk_used_pct": disk_pct,
                "mem_available_mb": mem_avail_mb,
                "hot_wallet_eth": gas_cache.get("balance_eth"),
                "hot_wallet_wei": balance_wei,
            },
            "consecutive_failures": dict(strikes),
            "restarted_this_cycle": restarted,
            "disk_vacuumed": disk_vacuumed,
            "auto_restarts_24h": restarts_24h,
            "auto_restarts_total": int(state.get("auto_restarts_total", 0)),
            "warnings": warnings,
            "alerts_sent": alerts_sent,
        }

        state["total_checks"] = int(state.get("total_checks", 0)) + 1
        state["last_checked_at"] = ts
        state["healthy"] = overall_healthy
        state["latest_snapshot"] = snapshot
        save_watchdog_state(cfg.state_path, state)
        return snapshot
    finally:
        if owns_client:
            client.close()
        if auto_heal:
            _maybe_repair_finance_ownership(cfg.state_path.parent)
            if cfg.check_bridge and cfg.bridge_data_dir.is_dir():
                _maybe_repair_finance_ownership(cfg.bridge_data_dir)


def _cli(argv: list[str] | None = None) -> int:
    if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
        load_dotenv()

    parser = argparse.ArgumentParser(
        description="Zero-token dual-domain (ai-agentz.com + mcpmultitool.com) VPS health, auto-heal & gas watchdog"
    )
    parser.add_argument(
        "--state-path",
        default=os.getenv("WATCHDOG_STATE_PATH", "finance/watchdog_state.json"),
        help="Path to persistent watchdog JSON state file",
    )
    parser.add_argument(
        "--auto-heal",
        action="store_true",
        help="Restart hung systemd units after N consecutive failures",
    )
    parser.add_argument(
        "--skip-public-tls",
        action="store_true",
        help="Skip probing PUBLIC_BASE_URL/health and BRIDGE_PUBLIC_BASE_URL/bridge/health",
    )
    parser.add_argument(
        "--skip-bridge",
        action="store_true",
        help="Skip probing mcpmultitool.com / agy-bridge-mcp.service",
    )
    parser.add_argument(
        "--fail-exit-code",
        action="store_true",
        help="Exit non-zero when unhealthy (omit under systemd timer so clean logs are preserved)",
    )
    args = parser.parse_args(argv)

    check_rest_env = os.getenv("WATCHDOG_CHECK_REST_DISCOVERY", "true").strip().lower() not in (
        "0",
        "false",
        "no",
    )
    check_bridge_env = os.getenv("WATCHDOG_CHECK_BRIDGE", "true").strip().lower() not in (
        "0",
        "false",
        "no",
    )
    bridge_installed = Path(os.getenv("WATCHDOG_BRIDGE_DATA_DIR", "/opt/agy-bridge-mcp/data")).is_dir()
    cfg = WatchdogConfig(
        state_path=Path(args.state_path),
        check_public_tls=not args.skip_public_tls,
        check_rest_discovery=(not args.skip_public_tls) and check_rest_env,
        check_bridge=(not args.skip_bridge) and check_bridge_env and (
            bridge_installed or bool(os.getenv("BRIDGE_PUBLIC_BASE_URL"))
        ),
    )
    result = run_watchdog_cycle(cfg, auto_heal=bool(args.auto_heal))
    print(json.dumps(result, sort_keys=True))
    if args.fail_exit_code and not result["healthy"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
