"""Autonomous L1/L2 Repair Agent & Structured Knowledge Base with L3 Antigravity Escalation.

Runs inside the 24/7 VPS Sentinel (`swarm/sentinel_24x7.py`) on every 10-minute patrol
across BOTH production domains:
  - `ai-agentz.com` (`x402-extract-mcp.service` on `127.0.0.1:8000`, `finance/ledger.db`)
  - `mcpmultitool.com` (`agy-bridge-mcp.service` on `127.0.0.1:8005`, `/opt/agy-bridge-mcp/data/bridge.db`)

Each detected `PROBLEM` or `ISSUE` is matched against a deterministic, safety-bounded
Knowledge Base of L1/L2 runbooks:

- **L1_AUTO / L2_AUTO:** Safe, idempotent, $0-cost operational remediations:
  - Re-warming Ollama or recovering `ollama.service` when unreachable
  - Suppressing transient planned-restart 502s & known external scanner 4xx/405 noise on both domains
  - Restarting an unhealthy `x402-extract-mcp.service` or `agy-bridge-mcp.service`
  - Validating `/etc/caddy/Caddyfile` and reloading/restarting `caddy.service` for either domain
  - Refreshing Solana `/supported` feePayer discovery
  - Unfreezing non-bankrupt workers (auto-recovering Ollama first if down)
  - Repairing `x402swarm:x402swarm` DB ownership, pruning expired OAuth rows in `bridge.db`,
    and running online `PRAGMA wal_checkpoint(TRUNCATE)` on both SQLite databases
  - Reclaiming disk pressure (`journalctl --vacuum-time=7d --vacuum-size=250M`, WAL checkpoints,
    stale temp cleanup) before escalating
  - Recovering inactive whitelisted systemd services/timers (never financial sweep units)
  - Verifying/healing externally reported probe failures from GitHub Actions / Colab
  Every repair MUST pass post-action verification to be marked resolved.
- **L3_ANTIGRAVITY:** Anything beyond safe operational scope (HTTP 500 / Python
  tracebacks, CDP/PayAI facilitator auth or Bazaar delistings, bankrupt workers,
  critical disk >= 90% after cleanup, TLS cert < 7d after Caddy reload,
  failed repair verifications, or flapping incidents exceeding 2 auto-repairs in 6h)
  is enriched with a redacted `diagnostic_bundle` and escalated cleanly to Antigravity
  (and instant urgent email).

Security & Safety Invariants:
- Never modifies `.env` files, secrets, source code, Caddyfile, or locked benchmark files.
- Never executes live treasury sweeps, on-chain transfers, or any monetary spend.
- Redacts Bearer tokens, Gemini/Stripe/PyPI/npm tokens, PEM keys, and hex private keys
  from all diagnostic bundles.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import json
import os
import pwd
import re
import shutil
import sqlite3
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

import httpx

DEFAULT_REPAIR_COOLDOWN_WINDOW_SECONDS = 6 * 3600  # 6 hours
DEFAULT_MAX_REPAIRS_PER_WINDOW = 2

_SECRET_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"0x[0-9a-fA-F]{64}"), "[REDACTED_HEX_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{16,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"\bre_[0-9A-Za-z_]{16,}\b"), "[REDACTED_RESEND_KEY]"),
    (re.compile(r"\bwhsec_[0-9A-Za-z]{16,}\b"), "[REDACTED_WEBHOOK_SECRET]"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_PYPI_TOKEN]"),
    (re.compile(r"\bnpm_[A-Za-z0-9_-]{16,}\b"), "[REDACTED_NPM_TOKEN]"),
    (
        re.compile(
            r'("(?:client_secret|access_token|refresh_token)"\s*:\s*")[^"]+(")',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\2",
    ),
    (
        re.compile(
            r"([?&](?:code|token|access_token|refresh_token)=)[^&\s\"']+",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED_PEM_KEY]",
    ),
)

_BENIGN_SCANNER_UA_TOKENS: tuple[str, ...] = (
    "agentserviceranking",
    "agent-tools.cloud",
    "axon-scout",
    "x402station/",
    "uptime-probe",
    "censysinspect",
    "zgrab",
    "masscan",
    "shodan",
    "palo alto networks",
    "expanse",
    "internetmeasurement",
    "paidbybotsprobe",
    "x402apis-probe",
    "x402-census",
    "solana-endpoint-record",
)

# Strictly whitelisted units eligible for autonomous systemd recovery.
# Intentionally EXCLUDES financial/spend units (e.g., x402-treasury-sweep.*).
_SAFE_RECOVERABLE_SYSTEMD_UNITS: frozenset[str] = frozenset(
    {
        "x402-extract-mcp.service",
        "agy-bridge-mcp.service",
        "caddy.service",
        "ollama.service",
        "x402-watchdog.timer",
        "x402-sentinel.timer",
        "x402-optimizer.timer",
        "x402-morning-email.timer",
    }
)


def redact_secrets(text: str) -> str:
    """Strip Bearer/API tokens, 64-hex private keys, and PEM blocks from diagnostic output."""
    cleaned = str(text or "")
    for pat, repl in _SECRET_REDACTION_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


@dataclass(frozen=True)
class RepairPlaybookSpec:
    """Metadata entry in the Autonomous Repair Knowledge Base."""

    playbook_id: str
    tier: str  # "L1_AUTO" | "L2_AUTO" | "L3_ESCALATE"
    title: str
    fingerprint_prefixes: tuple[str, ...]
    description: str
    guardrails: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "playbook_id": self.playbook_id,
            "tier": self.tier,
            "title": self.title,
            "fingerprint_prefixes": list(self.fingerprint_prefixes),
            "description": self.description,
            "guardrails": self.guardrails,
        }


REPAIR_KNOWLEDGE_BASE: tuple[RepairPlaybookSpec, ...] = (
    RepairPlaybookSpec(
        playbook_id="kb_transient_restart_or_upstream_5xx",
        tier="L1_AUTO",
        title="Dual-Domain Upstream 502/503/504 Recovery & Deploy-Blip Suppression",
        fingerprint_prefixes=("caddy_error:", "caddy_http_error:"),
        description=(
            "If a 502/503/504 error occurred on `ai-agentz.com` or `mcpmultitool.com` and the "
            "corresponding local `/health` (`:8000` or `:8005`) is now 200 OK, auto-resolve as a "
            "transient blip. If unhealthy, safely restart the affected service (`x402-extract-mcp` "
            "or `agy-bridge-mcp`) and verify 200 OK."
        ),
        guardrails="Max 2 restarts per 6h per fingerprint; escalates L3_ANTIGRAVITY if `/health` stays unhealthy.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_benign_external_scanner_4xx",
        tier="L1_AUTO",
        title="Dual-Domain Benign External Scanner & Protocol Probe 4xx/405 Triage",
        fingerprint_prefixes=(
            "caddy_error:POST /:404",
            "caddy_error:POST /a2a:400",
            "caddy_error:GET /agent-card.json:404",
            "caddy_http_error:mcpmultitool.com:",
        ),
        description=(
            "Auto-triage harmless unpaid 400/404/405 probes from external directory scanners or "
            "internet bots across `ai-agentz.com` and `mcpmultitool.com` once local `/health` is verified 200 OK."
        ),
        guardrails="Never suppresses paid 4xx, >=5x spikes, 403/429 abuse, HTTP 500s, or degraded `/health`.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_ollama_warm_ram",
        tier="L1_AUTO",
        title="Ollama Service Recovery & Tier-1 Warm-RAM Re-Load",
        fingerprint_prefixes=(
            "ollama_evicted_from_ram",
            "ollama_ps_unreachable",
            "ollama_service_down",
            "caddy_slow_latency:",
        ),
        description=(
            "If Ollama `/api/ps` or `/api/tags` is down, restart `ollama.service`, verify `/api/tags` "
            "200 OK, and re-warm `qwen2.5:3b` in RAM (`keep_alive: -1`). On latency spikes, resolves "
            "automatically if RAM eviction was the cause."
        ),
        guardrails="Never downloads new models or modifies Ollama unit files; max 2 restarts per 6h.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_bridge_service_recovery",
        tier="L1_AUTO",
        title="mcpmultitool.com (`agy-bridge-mcp`) Service & OAuth Discovery Recovery",
        fingerprint_prefixes=(
            "bridge_service_unhealthy",
            "bridge_oauth_discovery_degraded",
            "bridge_external_probe_failed:",
        ),
        description=(
            "Probe `127.0.0.1:8005/health` and `https://mcpmultitool.com/bridge/health` plus OAuth 2.1 "
            "discovery metadata; restart `agy-bridge-mcp.service` (and validate+reload Caddy if local "
            "is healthy but HTTPS fails) and verify 200 OK."
        ),
        guardrails="Never modifies `/etc/agy-bridge.env` or `Caddyfile`; max 2 restarts per 6h.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_bridge_db_maintenance",
        tier="L2_AUTO",
        title="mcpmultitool.com `bridge.db` Ownership, Expired OAuth Pruning & WAL Checkpoint",
        fingerprint_prefixes=(
            "bridge_db_wal_pressure",
            "bridge_db_ownership_drift",
            "bridge_oauth_expired_bloat",
            "bridge_db_readonly_or_locked",
        ),
        description=(
            "Repair `/opt/agy-bridge-mcp/data` ownership to `x402swarm:x402swarm`, safely prune only "
            "expired OAuth pending/code/token rows, run online `PRAGMA wal_checkpoint(TRUNCATE)`, and "
            "verify `127.0.0.1:8005/health` 200 OK."
        ),
        guardrails="Never deletes active OAuth tokens, registered clients, or bridge tasks.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_worker_unfreeze_verified",
        tier="L2_AUTO",
        title="Frozen Swarm Worker Recovery (With Auto-Ollama Recovery)",
        fingerprint_prefixes=("worker_circuit_breaker_tripped",),
        description=(
            "Verify local Ollama is responsive (restarting `ollama.service` and re-warming first if "
            "needed), confirm worker is `frozen` (never `bankrupt`), then reset `status='active'` and "
            "`consecutive_error_count=0` in `finance/ledger.db`."
        ),
        guardrails="Never unfreezes `bankrupt` workers; max 2 unfreezes per 6h before L3 escalation.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_solana_rail_refresh",
        tier="L2_AUTO",
        title="Solana Mainnet Rail & feePayer Discovery Refresh",
        fingerprint_prefixes=("solana_rail_degraded", "rest_402_missing_solana"),
        description=(
            "Verify facilitator `/supported` returns Solana `feePayer`, restart `x402-extract-mcp` "
            "to refresh startup discovery, and verify live `402` quote includes Solana `accepts`."
        ),
        guardrails="Only runs when `X402_ENABLE_SOLANA=true`; escalates L3 if facilitator `/supported` is down.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_caddy_validate_and_reload",
        tier="L2_AUTO",
        title="Dual-Domain Caddy Reverse Proxy Validate, Reload & External Probe Heal",
        fingerprint_prefixes=(
            "external_https_unreachable",
            "caddy_tls_or_proxy_degraded",
            "colab_e2e_probe_failed:",
            "tls_cert_expiring_soon:",
        ),
        description=(
            "Ensure local upstreams (`:8000` / `:8005`) are healthy, run `caddy validate --config "
            "/etc/caddy/Caddyfile`, reload or restart `caddy.service`, and verify HTTPS 200 OK on "
            "`ai-agentz.com` and `mcpmultitool.com`."
        ),
        guardrails="Never modifies `/etc/caddy/Caddyfile`; escalates L3 if `caddy validate` fails or cert <7d.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_sqlite_wal_checkpoint",
        tier="L2_AUTO",
        title="SQLite WAL Online Truncation Checkpoint & Ownership Repair",
        fingerprint_prefixes=("wal_or_disk_pressure", "db_ownership_drift:", "sqlite_readonly:"),
        description=(
            "Repair `x402swarm:x402swarm` ownership if drifted and run online "
            "`PRAGMA wal_checkpoint(TRUNCATE)` on `finance/ledger.db` to reclaim WAL growth."
        ),
        guardrails="Read/checkpoint safe only; never deletes database rows or backups.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_disk_and_journal_reclaim",
        tier="L2_AUTO",
        title="Host Disk & Systemd Journal Autonomous Space Reclamation",
        fingerprint_prefixes=("disk_pressure_high", "journal_disk_pressure"),
        description=(
            "Reclaim host disk pressure safely via `journalctl --vacuum-time=7d --vacuum-size=250M`, "
            "online SQLite WAL checkpoints on both DBs, and stale temp cleanup; re-verify disk <90%."
        ),
        guardrails="Never deletes databases, `.env` files, or app code; escalates L3 if disk stays >=90%.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_systemd_unit_or_timer_recovery",
        tier="L2_AUTO",
        title="Critical Systemd Service & Timer Auto-Recovery",
        fingerprint_prefixes=("systemd_unit_inactive:", "systemd_timer_inactive:"),
        description=(
            "Reset failed state and start/restart inactive whitelisted systemd services or timers "
            "(`x402-extract-mcp`, `agy-bridge-mcp`, `caddy`, `ollama`, sentinel/watchdog timers)."
        ),
        guardrails="Strictly whitelisted units only; never touches financial sweep units; max 2 per 6h.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_l3_code_or_500_bug",
        tier="L3_ESCALATE",
        title="Application HTTP 500 / Python Traceback Escalation",
        fingerprint_prefixes=("caddy_error:", "caddy_http_error:"),
        description="Collect recent service tracebacks and dual-domain `/health` snapshot; escalate directly to Antigravity for code patch.",
        guardrails="Never masks recurring HTTP 500 bugs via blind restarts.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_l3_facilitator_or_bazaar",
        tier="L3_ESCALATE",
        title="Facilitator Auth / Bazaar Delisting / Protocol Escalation",
        fingerprint_prefixes=(
            "cdp_facilitator_auth_degraded",
            "cdp_bazaar_partial_delisting",
            "payai_bazaar_partial_delisting",
        ),
        description="Escalate CDP auth/IP issues or Bazaar delistings to Antigravity with live diagnostic bundle.",
        guardrails="Never mutates API keys or triggers unapproved live spend.",
    ),
)


@dataclass
class RepairDecision:
    """Outcome of running the Autonomous Repair Agent on a single Sentinel event."""

    playbook_id: str
    tier: str  # "L1_AUTO" | "L2_AUTO" | "L3_ESCALATE"
    outcome: str  # "resolved" | "suppressed_benign" | "escalated_l3" | "not_applicable"
    auto_fixed: bool = False
    escalation_level: str = "NONE"  # "NONE" | "L3_ANTIGRAVITY"
    resolution_note: str = ""
    repair_log: list[str] = field(default_factory=list)
    diagnostic_bundle: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "playbook_id": self.playbook_id,
            "tier": self.tier,
            "outcome": self.outcome,
            "auto_fixed": self.auto_fixed,
            "escalation_level": self.escalation_level,
            "resolution_note": self.resolution_note,
            "repair_log": list(self.repair_log),
            "diagnostic_bundle": self.diagnostic_bundle,
        }


def _default_run_cmd(args: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except Exception as exc:
        return 1, "", f"{type(exc).__name__}: {exc}"


def _default_disk_pct(target: Path) -> float:
    check_dir = target if target.exists() else Path("/")
    usage = shutil.disk_usage(check_dir)
    if usage.total <= 0:
        return 0.0
    return round((usage.used / usage.total) * 100.0, 2)


def _repair_dir_ownership_x402swarm(target_dir: Path) -> list[str]:
    """Repair ownership to x402swarm:x402swarm when running as root; returns list of fixed paths."""
    if os.geteuid() != 0 or not target_dir.is_dir():
        return []
    try:
        pw = pwd.getpwnam("x402swarm")
    except KeyError:
        return []
    fixed: list[str] = []
    entries = [target_dir] + [p for p in target_dir.iterdir() if not p.is_symlink()]
    for item in entries:
        try:
            st = item.stat()
            changed = False
            if st.st_uid != pw.pw_uid or st.st_gid != pw.pw_gid:
                os.chown(item, pw.pw_uid, pw.pw_gid)
                changed = True
            if item.is_file():
                mode = st.st_mode & 0o777
                if item.suffix == ".pem" and mode != 0o600:
                    os.chmod(item, 0o600)
                    changed = True
                elif (
                    item.name.startswith(("ledger.db", "bridge.db"))
                    and (mode & 0o660) != 0o660
                ):
                    os.chmod(item, 0o660)
                    changed = True
            if changed:
                fixed.append(str(item))
        except OSError:
            continue
    return fixed


class AutonomousRepairAgent:
    """Executes safe, verified L1/L2 repairs across ai-agentz.com & mcpmultitool.com and escalates out-of-scope or flapping issues to Antigravity (L3)."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        local_base_url: str = "http://127.0.0.1:8000",
        public_base_url: str = "https://ai-agentz.com",
        bridge_local_base_url: str = "http://127.0.0.1:8005",
        bridge_public_base_url: str = "https://mcpmultitool.com",
        bridge_db_path: str | Path = "/opt/agy-bridge-mcp/data/bridge.db",
        ollama_base_url: str = "http://127.0.0.1:11434",
        ollama_model: str = "qwen2.5:3b",
        service_name: str = "x402-extract-mcp.service",
        bridge_service_name: str = "agy-bridge-mcp.service",
        caddy_service_name: str = "caddy.service",
        ollama_service_name: str = "ollama.service",
        caddyfile_path: str | Path = "/etc/caddy/Caddyfile",
        cooldown_window_seconds: int = DEFAULT_REPAIR_COOLDOWN_WINDOW_SECONDS,
        max_repairs_per_window: int = DEFAULT_MAX_REPAIRS_PER_WINDOW,
        cmd_runner: Callable[..., tuple[int, str, str]] | None = None,
        http_client: httpx.Client | None = None,
        disk_pct_reader: Callable[[Path], float] | None = None,
        dry_run: bool = False,
    ) -> None:
        self.db_path = Path(db_path)
        self.local_base_url = local_base_url.rstrip("/")
        self.public_base_url = public_base_url.rstrip("/")
        self.bridge_local_base_url = bridge_local_base_url.rstrip("/")
        self.bridge_public_base_url = bridge_public_base_url.rstrip("/")
        self.bridge_db_path = Path(bridge_db_path)
        self.ollama_base_url = ollama_base_url.rstrip("/")
        self.ollama_model = ollama_model
        self.service_name = service_name
        self.bridge_service_name = bridge_service_name
        self.caddy_service_name = caddy_service_name
        self.ollama_service_name = ollama_service_name
        self.caddyfile_path = Path(caddyfile_path)
        self.cooldown_window_seconds = max(60, int(cooldown_window_seconds))
        self.max_repairs_per_window = max(1, int(max_repairs_per_window))
        self._run_cmd = cmd_runner or _default_run_cmd
        self._http_client = http_client
        self._disk_pct_reader = disk_pct_reader or _default_disk_pct
        self.dry_run = dry_run

    @staticmethod
    def list_knowledge_base() -> list[dict[str, Any]]:
        return [spec.as_dict() for spec in REPAIR_KNOWLEDGE_BASE]

    @contextlib.contextmanager
    def _remediation_lock(self) -> Iterator[bool]:
        """Acquire a shared advisory flock mutex so Sentinel and Watchdog never restart daemons concurrently."""
        lock_path = self.db_path.parent / "remediation.lock"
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
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield True
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _append_audit_log(
        self,
        *,
        fingerprint: str,
        decision: RepairDecision,
        now: int,
        elapsed_ms: float,
    ) -> None:
        """Append a secret-redacted JSONL audit record for every non-trivial repair evaluation."""
        if decision.outcome == "not_applicable":
            return
        audit_path = self.db_path.parent / "repair_audit.jsonl"
        try:
            audit_path.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "ts": now,
                "fingerprint": redact_secrets(fingerprint)[:160],
                "playbook_id": decision.playbook_id,
                "tier": decision.tier,
                "outcome": decision.outcome,
                "auto_fixed": decision.auto_fixed,
                "escalation_level": decision.escalation_level,
                "dry_run": self.dry_run,
                "elapsed_ms": round(elapsed_ms, 1),
                "resolution_note": redact_secrets(decision.resolution_note)[:300],
            }
            fd = os.open(str(audit_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o660)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
            if os.geteuid() == 0:
                try:
                    pw = pwd.getpwnam("x402swarm")
                    os.chown(audit_path, pw.pw_uid, pw.pw_gid)
                    os.chmod(audit_path, 0o660)
                except (KeyError, OSError):
                    pass
        except OSError:
            pass

    def _within_repair_budget(
        self,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        now: int,
        *,
        unit_key: str | None = None,
    ) -> tuple[bool, int]:
        cutoff = now - self.cooldown_window_seconds
        recent_fp = [int(t) for t in (repair_history.get(fingerprint) or []) if int(t) >= cutoff]
        repair_history[fingerprint] = recent_fp
        max_cnt = len(recent_fp)
        if unit_key:
            uk = f"unit:{unit_key}"
            recent_u = [int(t) for t in (repair_history.get(uk) or []) if int(t) >= cutoff]
            repair_history[uk] = recent_u
            max_cnt = max(max_cnt, len(recent_u))
        return max_cnt < self.max_repairs_per_window, max_cnt

    def _record_repair_attempt(
        self,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        now: int,
        *,
        unit_key: str | None = None,
    ) -> None:
        cutoff = now - self.cooldown_window_seconds
        recent_fp = [int(t) for t in (repair_history.get(fingerprint) or []) if int(t) >= cutoff]
        recent_fp.append(now)
        repair_history[fingerprint] = recent_fp[-10:]
        if unit_key:
            uk = f"unit:{unit_key}"
            recent_u = [int(t) for t in (repair_history.get(uk) or []) if int(t) >= cutoff]
            recent_u.append(now)
            repair_history[uk] = recent_u[-10:]

    def _probe_local_health(self, client: httpx.Client) -> tuple[bool, dict[str, Any]]:
        try:
            resp = client.get(f"{self.local_base_url}/health", timeout=6.0)
            if resp.status_code == 200:
                body = resp.json()
                return bool(body.get("status") == "ok"), body if isinstance(body, dict) else {}
            return False, {"http_status": resp.status_code}
        except Exception as exc:
            return False, {"error": f"{type(exc).__name__}: {exc}"}

    def _probe_bridge_local_health(self, client: httpx.Client) -> tuple[bool, dict[str, Any]]:
        try:
            resp = client.get(f"{self.bridge_local_base_url}/health", timeout=6.0)
            if resp.status_code == 200:
                body = resp.json()
                return bool(body.get("status") == "ok"), body if isinstance(body, dict) else {}
            return False, {"http_status": resp.status_code}
        except Exception as exc:
            return False, {"error": f"{type(exc).__name__}: {exc}"}

    def _probe_public_health(
        self, client: httpx.Client, *, target: str = "x402"
    ) -> tuple[bool, dict[str, Any]]:
        url = (
            f"{self.bridge_public_base_url}/bridge/health"
            if target == "bridge"
            else f"{self.public_base_url}/health"
        )
        try:
            resp = client.get(url, timeout=8.0, headers={"User-Agent": "x402-watchdog/repair-verify"})
            if resp.status_code == 200:
                body = resp.json()
                return bool(body.get("status") == "ok"), body if isinstance(body, dict) else {}
            return False, {"http_status": resp.status_code, "url": url}
        except Exception as exc:
            return False, {"error": f"{type(exc).__name__}: {exc}", "url": url}

    def _probe_ollama_ready(self, client: httpx.Client) -> bool:
        try:
            resp = client.get(f"{self.ollama_base_url}/api/tags", timeout=5.0)
            return resp.status_code == 200
        except Exception:
            return False

    def _probe_ollama_warm(self, client: httpx.Client) -> tuple[bool, bool]:
        """Return `(ps_reachable, model_warm_in_ram)`."""
        try:
            resp = client.get(f"{self.ollama_base_url}/api/ps", timeout=5.0)
            if resp.status_code != 200:
                return False, False
            models = [str(m.get("name") or "") for m in (resp.json().get("models") or [])]
            warm = any(
                m == self.ollama_model or m.startswith(f"{self.ollama_model}:")
                for m in models
            )
            return True, warm
        except Exception:
            return False, False

    def _warm_ollama_model(self, client: httpx.Client) -> bool:
        try:
            resp = client.post(
                f"{self.ollama_base_url}/api/generate",
                json={
                    "model": self.ollama_model,
                    "prompt": "ok",
                    "stream": False,
                    "keep_alive": -1,
                },
                timeout=60.0,
            )
            return resp.status_code == 200
        except Exception:
            return False

    def _is_bridge_fingerprint(self, fingerprint: str, evidence: str = "") -> bool:
        fp_l = (fingerprint or "").lower()
        ev_l = (evidence or "").lower()
        return any(
            tok in fp_l
            for tok in ("mcpmultitool", "bridge_", "/bridge/", "agy-bridge")
        ) or ("mcpmultitool.com" in ev_l and "ai-agentz.com" not in ev_l)

    def _collect_diagnostic_bundle(
        self,
        client: httpx.Client,
        *,
        fingerprint: str,
        reason: str,
        target_service: str | None = None,
    ) -> dict[str, Any]:
        """Collect compact, secret-redacted diagnostics for Antigravity L3 triage."""
        is_bridge = target_service == self.bridge_service_name or self._is_bridge_fingerprint(fingerprint)
        svc = target_service or (self.bridge_service_name if is_bridge else self.service_name)
        health_ok, health_data = (
            self._probe_bridge_local_health(client)
            if is_bridge
            else self._probe_local_health(client)
        )
        rc_svc, out_svc, err_svc = self._run_cmd(
            ["systemctl", "is-active", svc], timeout=5.0
        )
        rc_log, out_log, err_log = self._run_cmd(
            [
                "journalctl",
                "-u",
                svc,
                "--since",
                "15 minutes ago",
                "--no-pager",
                "-n",
                "25",
            ],
            timeout=6.0,
        )
        recent_err_lines = [
            redact_secrets(line)
            for line in (out_log or err_log).splitlines()
            if any(tok in line for tok in ("Traceback", "Error", "ERROR", "CRITICAL", "500", "502"))
        ][-8:]
        summary: dict[str, Any] = {
            "status": health_data.get("status"),
        }
        if is_bridge:
            summary["service"] = health_data.get("service")
            summary["journal_mode"] = health_data.get("journal_mode")
        else:
            summary["solana_enabled"] = health_data.get("solana_enabled")
            summary["audit_receipt_enabled"] = health_data.get("audit_receipt_enabled")
            summary["facilitator_mode"] = health_data.get("facilitator_mode")

        return {
            "collected_at": int(time.time()),
            "fingerprint": fingerprint,
            "target_service": svc,
            "escalation_reason": redact_secrets(reason)[:300],
            "local_health_ok": health_ok,
            "local_health_summary": summary,
            "service_active": (out_svc.strip() if rc_svc == 0 else f"inactive:{(out_svc or err_svc).strip()}"),
            "disk_used_pct": self._disk_pct_reader(self.db_path.parent),
            "recent_error_lines": recent_err_lines,
        }

    def _service_restarted_recently(
        self, now: int, within_seconds: int = 900, *, service_name: str | None = None
    ) -> bool:
        svc = service_name or self.service_name
        rc_up, out_up, _ = self._run_cmd(
            ["systemctl", "show", svc, "-p", "ActiveEnterTimestamp", "--value"],
            timeout=4.0,
        )
        if rc_up == 0 and out_up.strip():
            rc_d, out_d, _ = self._run_cmd(["date", "-d", out_up.strip(), "+%s"], timeout=4.0)
            if rc_d == 0 and out_d.strip().isdigit():
                age = now - int(out_d.strip())
                return 0 <= age <= within_seconds
        return False

    def _validate_and_reload_caddy(self, log: list[str]) -> bool:
        """Run `caddy validate` before gracefully reloading (or restarting if inactive)."""
        rc_val, out_val, err_val = self._run_cmd(
            ["caddy", "validate", "--config", str(self.caddyfile_path)],
            timeout=10.0,
        )
        if rc_val != 0:
            log.append(
                f"`caddy validate` failed (rc={rc_val}): {redact_secrets((err_val or out_val).strip())[:180]}"
            )
            return False
        log.append("`caddy validate` passed cleanly.")
        rc_act, out_act, _ = self._run_cmd(
            ["systemctl", "is-active", self.caddy_service_name], timeout=5.0
        )
        if rc_act == 0 and out_act.strip() == "active":
            rc_rel, _, err_rel = self._run_cmd(
                ["systemctl", "reload", self.caddy_service_name], timeout=15.0
            )
            if rc_rel == 0:
                log.append(f"Reloaded `{self.caddy_service_name}` gracefully.")
                return True
            log.append(
                f"`systemctl reload {self.caddy_service_name}` failed (rc={rc_rel}): {redact_secrets(err_rel)[:140]}"
            )
        # Fallback: reset-failed + restart Caddy if inactive or reload failed
        self._run_cmd(["systemctl", "reset-failed", self.caddy_service_name], timeout=5.0)
        rc_res, _, err_res = self._run_cmd(
            ["systemctl", "restart", self.caddy_service_name], timeout=20.0
        )
        if rc_res == 0:
            log.append(f"Restarted `{self.caddy_service_name}` cleanly.")
            return True
        log.append(
            f"`systemctl restart {self.caddy_service_name}` failed (rc={rc_res}): {redact_secrets(err_res)[:140]}"
        )
        return False

    def _recover_ollama_service(
        self,
        *,
        client: httpx.Client,
        repair_history: dict[str, list[int]],
        now: int,
        log: list[str],
        budget_key: str = "ollama_service_recovery",
    ) -> bool:
        """Attempt bounded `ollama.service` restart + model warm-up; return True if verified ready."""
        allowed, recent_cnt = self._within_repair_budget(budget_key, repair_history, now)
        if not allowed:
            log.append(
                f"Ollama recovery budget exhausted ({recent_cnt}/{self.max_repairs_per_window} in 6h)."
            )
            return False
        if self.dry_run:
            log.append("Dry-run: would restart `ollama.service` and re-warm model.")
            return False
        self._record_repair_attempt(budget_key, repair_history, now)
        self._run_cmd(["systemctl", "reset-failed", self.ollama_service_name], timeout=5.0)
        rc, _, err = self._run_cmd(["systemctl", "restart", self.ollama_service_name], timeout=25.0)
        if rc != 0:
            log.append(f"`systemctl restart {self.ollama_service_name}` failed (rc={rc}): {redact_secrets(err)[:160]}")
            return False
        time.sleep(0.1 if "PYTEST_CURRENT_TEST" in os.environ else 3.0)
        if not self._probe_ollama_ready(client):
            log.append("Post-restart Ollama `/api/tags` still unreachable.")
            return False
        log.append("Restarted `ollama.service` and verified `/api/tags` 200 OK.")
        if self._warm_ollama_model(client):
            log.append(f"Re-warmed `{self.ollama_model}` into RAM (`keep_alive=-1`).")
        return True

    def _handle_caddy_error(
        self,
        *,
        fingerprint: str,
        evidence: str,
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        now: int,
    ) -> RepairDecision:
        ev_lower = (evidence or "").lower()
        is_bridge = self._is_bridge_fingerprint(fingerprint, evidence)
        target_svc = self.bridge_service_name if is_bridge else self.service_name
        probe_local = (
            self._probe_bridge_local_health if is_bridge else self._probe_local_health
        )

        # Extract status code from `caddy_http_error:[host:]<METHOD> <PATH>:<STATUS>`
        parts = fingerprint.rsplit(":", 1)
        status_code = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 0

        # 1. HTTP 500 -> NEVER mask with restart; escalate L3_ANTIGRAVITY with tracebacks
        if status_code == 500:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason="Application HTTP 500 requires code-level root cause analysis by Antigravity.",
                target_service=target_svc,
            )
            return RepairDecision(
                playbook_id="kb_l3_code_or_500_bug",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Escalated HTTP 500 to Antigravity with redacted service tracebacks.",
                repair_log=[f"Classified HTTP 500 on `{target_svc}` as L3 code-level incident; collected diagnostic bundle."],
                diagnostic_bundle=bundle,
            )

        # 2. Benign known scanner 400/404/405 noise -> L1 auto-triage
        if status_code in (400, 404, 405) and any(tok in ev_lower for tok in _BENIGN_SCANNER_UA_TOKENS):
            if (
                is_bridge
                or ("paid_attempt=false" in ev_lower and "POST /api/v1/*:400" in fingerprint)
                or any(
                    p in fingerprint
                    for p in ("POST /:404", "POST /a2a:400", "GET /agent-card.json:404", "GET /a2a/tasks")
                )
            ):
                return RepairDecision(
                    playbook_id="kb_benign_external_scanner_4xx",
                    tier="L1_AUTO",
                    outcome="suppressed_benign",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note=f"Auto-triaged benign external directory/compliance scanner probe ({status_code}).",
                    repair_log=[f"Matched benign external scanner signature on `{fingerprint}`; suppressed noise."],
                )

        # 2a. Expected bridge protocol probes (unauth 401 or GET/HEAD 405 on /bridge/mcp*)
        if is_bridge and (
            (status_code == 405 and "/bridge/mcp" in fingerprint)
            or (status_code == 401 and "/bridge/mcp" in fingerprint)
        ):
            health_ok, _ = probe_local(client)
            if health_ok:
                return RepairDecision(
                    playbook_id="kb_benign_external_scanner_4xx",
                    tier="L1_AUTO",
                    outcome="suppressed_benign",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note=f"Suppressed expected MCP protocol/auth probe HTTP {status_code} on mcpmultitool.com; bridge `/health` verified 200 OK.",
                    repair_log=[f"Verified bridge `/health` 200 OK; HTTP {status_code} on `{fingerprint}` is expected protocol behavior."],
                )

        # 2b. Low-volume (<5x) unpaid HTTP 400/404/405 probes, unpaid root-path GET /:404 web scanner bursts,
        #     unpaid browser-UA GET /api/v1/*:404 directory-enumeration bursts, or single-hit GET /api/v1/*:404
        #     unknown-slug/KYA-card lookups while /health is 200 OK -> L1 auto-triage.
        #     (Paid non-404 errors, >=5x SDK/API/MCP/A2A spikes, 403/429, 500s, or degraded /health still escalate to L3_ANTIGRAVITY.)
        m_cnt = re.search(r"recorded\s+(\d+)\s+response", ev_lower)
        err_count = int(m_cnt.group(1)) if m_cnt else 1
        is_single_get_api_404 = (
            status_code == 404
            and err_count == 1
            and "GET /api/v1/*:404" in fingerprint
        )
        is_browser_get_api_404_scanner = (
            status_code == 404
            and "paid_attempt=false" in ev_lower
            and "GET /api/v1/*:404" in fingerprint
            and "mozilla/5.0" in ev_lower
            and any(tok in ev_lower for tok in ("firefox/", "chrome/", "safari/", "gecko/"))
        )
        if (status_code in (400, 404, 405, 499) and "paid_attempt=false" in ev_lower) or is_single_get_api_404:
            is_root_get_404 = status_code == 404 and fingerprint.endswith(":GET /:404")
            is_root_post_scanner_404 = (
                status_code == 404
                and "paid_attempt=false" in ev_lower
                and fingerprint.endswith(":POST /:404")
                and ("user-agent='unknown'" in ev_lower or "mozilla/5.0" in ev_lower)
            )
            is_root_404 = is_root_get_404 or is_root_post_scanner_404
            if err_count < 5 or is_root_404 or is_browser_get_api_404_scanner:
                health_ok, _ = probe_local(client)
                if health_ok:
                    kind_label = (
                        "single-hit GET /api/v1/* HTTP 404 lookup"
                        if is_single_get_api_404
                        else (
                            "unpaid browser GET /api/v1/* HTTP 404 scanner burst"
                            if is_browser_get_api_404_scanner and err_count >= 5
                            else (
                                "unpaid root-path HTTP 404 scanner burst"
                                if is_root_404 and err_count >= 5
                                else f"low-volume unpaid HTTP {status_code} probe"
                            )
                        )
                    )
                    return RepairDecision(
                        playbook_id="kb_benign_external_scanner_4xx",
                        tier="L1_AUTO",
                        outcome="suppressed_benign",
                        auto_fixed=True,
                        escalation_level="NONE",
                        resolution_note=(
                            f"Auto-triaged {kind_label} ({err_count}x in 12m); "
                            f"local `{target_svc}` `/health` verified 200 OK."
                        ),
                        repair_log=[
                            f"Verified status={status_code}, count={err_count}, root_404={is_root_404}, browser_api_404={is_browser_get_api_404_scanner}, and `/health` 200 OK on `{fingerprint}`.",
                            "Auto-resolved without L3 escalation (paid errors, 500s, and >=5x SDK/API/MCP/A2A spikes still escalate).",
                        ],
                    )

        # 3. Upstream 502/503/504 -> check if transient restart blip or genuinely down
        if status_code in (502, 503, 504):
            log: list[str] = []
            health_ok, health_info = probe_local(client)
            if health_ok:
                restarted_recently = self._service_restarted_recently(
                    now, within_seconds=900, service_name=target_svc
                )
                if restarted_recently:
                    log.append(f"Local `{target_svc}` `/health` is 200 OK and service restarted within 15m (transient deploy blip).")
                    return RepairDecision(
                        playbook_id="kb_transient_restart_or_upstream_5xx",
                        tier="L1_AUTO",
                        outcome="suppressed_benign",
                        auto_fixed=True,
                        escalation_level="NONE",
                        resolution_note=f"Auto-resolved transient {status_code} during planned `{target_svc}` restart; `/health` verified 200 OK.",
                        repair_log=log,
                    )
                log.append(f"Local `{target_svc}` `/health` is currently 200 OK; {status_code} was brief transient spike.")
                return RepairDecision(
                    playbook_id="kb_transient_restart_or_upstream_5xx",
                    tier="L1_AUTO",
                    outcome="resolved",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note=f"Verified local `{target_svc}` `/health` is 200 OK after transient upstream {status_code}.",
                    repair_log=log,
                )

            # Local /health is NOT ok -> attempt bounded restart
            allowed, recent_cnt = self._within_repair_budget(
                fingerprint, repair_history, now, unit_key=target_svc
            )
            if not allowed:
                bundle = self._collect_diagnostic_bundle(
                    client,
                    fingerprint=fingerprint,
                    reason=f"Flapping guard tripped on {target_svc}: {recent_cnt} auto-restarts in 6h window.",
                    target_service=target_svc,
                )
                return RepairDecision(
                    playbook_id="kb_transient_restart_or_upstream_5xx",
                    tier="L3_ESCALATE",
                    outcome="escalated_l3",
                    auto_fixed=False,
                    escalation_level="L3_ANTIGRAVITY",
                    resolution_note=f"Escalated to Antigravity: `{target_svc}` flapping ({recent_cnt} restarts in 6h).",
                    repair_log=[f"Circuit breaker tripped ({recent_cnt}/{self.max_repairs_per_window} repairs in 6h)."],
                    diagnostic_bundle=bundle,
                )

            log.append(f"Local `{target_svc}` `/health` failed ({health_info}); restarting `{target_svc}`.")
            if not self.dry_run:
                self._record_repair_attempt(
                    fingerprint, repair_history, now, unit_key=target_svc
                )
                rc, _, err = self._run_cmd(["systemctl", "restart", target_svc], timeout=20.0)
                if rc != 0:
                    log.append(f"`systemctl restart {target_svc}` failed (rc={rc}): {redact_secrets(err)[:160]}")
                else:
                    time.sleep(0.1 if "PYTEST_CURRENT_TEST" in os.environ else 2.5)
                    ok_after, info_after = probe_local(client)
                    if ok_after:
                        log.append(f"Post-restart `{target_svc}` `/health` verified 200 OK.")
                        return RepairDecision(
                            playbook_id="kb_transient_restart_or_upstream_5xx",
                            tier="L1_AUTO",
                            outcome="resolved",
                            auto_fixed=True,
                            escalation_level="NONE",
                            resolution_note=f"Autonomously restarted `{target_svc}` and verified `/health` 200 OK.",
                            repair_log=log,
                        )
                    log.append(f"Post-restart `{target_svc}` `/health` still failing: {info_after}")

            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"Autonomous `{target_svc}` restart failed post-repair health verification.",
                target_service=target_svc,
            )
            return RepairDecision(
                playbook_id="kb_transient_restart_or_upstream_5xx",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note=f"Auto-restart of `{target_svc}` did not restore `/health`; escalated to Antigravity.",
                repair_log=log,
                diagnostic_bundle=bundle,
            )

        # Isolated 1x HTTP 499 (client closed connection early) while /health is 200 OK -> L1 triage;
        # >=2x HTTP 499 bursts in 12m still escalate L3_ANTIGRAVITY as a systemic timeout regression.
        if status_code == 499 and err_count == 1:
            health_ok, _ = probe_local(client)
            if health_ok:
                return RepairDecision(
                    playbook_id="kb_benign_external_scanner_4xx",
                    tier="L1_AUTO",
                    outcome="suppressed_benign",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note=(
                        f"Auto-triaged isolated 1x client disconnect (HTTP 499) on `{target_svc}`; "
                        "`/health` verified 200 OK (bursts >=2x still escalate L3)."
                    ),
                    repair_log=[f"Verified `{target_svc}` `/health` 200 OK; isolated 1x HTTP 499 client abort triaged at L1."],
                )

        # Other recurring 4xx (e.g. real buyer SDK protocol mismatch or 403/429) -> escalate L3_ANTIGRAVITY
        bundle = self._collect_diagnostic_bundle(
            client,
            fingerprint=fingerprint,
            reason=f"Unhandled HTTP {status_code} cluster on `{target_svc}` requires protocol/code triage.",
            target_service=target_svc,
        )
        return RepairDecision(
            playbook_id="kb_l3_code_or_500_bug",
            tier="L3_ESCALATE",
            outcome="escalated_l3",
            auto_fixed=False,
            escalation_level="L3_ANTIGRAVITY",
            resolution_note=f"Escalated HTTP {status_code} cluster to Antigravity for root-cause fix.",
            repair_log=[f"No safe L1/L2 auto-repair for `{fingerprint}`; escalating L3."],
            diagnostic_bundle=bundle,
        )

    def _handle_ollama_recovery(
        self,
        *,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        now: int,
    ) -> RepairDecision:
        log: list[str] = []
        ps_ok, warm = self._probe_ollama_warm(client)

        # For latency spikes, only auto-resolve if Ollama was actually down or evicted from RAM!
        if fingerprint.startswith("caddy_slow_latency:"):
            if ps_ok and warm:
                bundle = self._collect_diagnostic_bundle(
                    client,
                    fingerprint=fingerprint,
                    reason="Slow latency occurred while Ollama was already warm in RAM; needs investigation.",
                )
                return RepairDecision(
                    playbook_id="kb_l3_unknown_problem",
                    tier="L3_ESCALATE",
                    outcome="escalated_l3",
                    auto_fixed=False,
                    escalation_level="L3_ANTIGRAVITY",
                    resolution_note="Latency spike occurred with warm Ollama; escalated to Antigravity.",
                    repair_log=["Verified Ollama `/api/ps` already had model warm; escalating slow route."],
                    diagnostic_bundle=bundle,
                )

        if ps_ok and warm:
            return RepairDecision(
                playbook_id="kb_ollama_warm_ram",
                tier="L1_AUTO",
                outcome="resolved",
                auto_fixed=True,
                escalation_level="NONE",
                resolution_note=f"Verified `{self.ollama_model}` is already responsive and warm in RAM.",
                repair_log=["Ollama `/api/ps` verified model resident in RAM."],
            )

        if ps_ok and not warm:
            if not self.dry_run and self._warm_ollama_model(client):
                log.append(f"Ollama reachable; re-warmed `{self.ollama_model}` with `keep_alive=-1`.")
                return RepairDecision(
                    playbook_id="kb_ollama_warm_ram",
                    tier="L1_AUTO",
                    outcome="resolved",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note=f"Autonomously re-warmed `{self.ollama_model}` into RAM after eviction.",
                    repair_log=log,
                )
            log.append(f"Failed to re-warm `{self.ollama_model}` via `/api/generate`.")

        # Ollama is unreachable -> restart ollama.service & re-warm
        recovered = self._recover_ollama_service(
            client=client,
            repair_history=repair_history,
            now=now,
            log=log,
            budget_key="ollama_service_recovery",
        )
        if recovered:
            return RepairDecision(
                playbook_id="kb_ollama_warm_ram",
                tier="L1_AUTO",
                outcome="resolved",
                auto_fixed=True,
                escalation_level="NONE",
                resolution_note=f"Autonomously restarted `{self.ollama_service_name}` and verified Ollama ready.",
                repair_log=log,
            )

        bundle = self._collect_diagnostic_bundle(
            client,
            fingerprint=fingerprint,
            reason="Ollama recovery failed or repair budget exhausted.",
            target_service=self.ollama_service_name,
        )
        return RepairDecision(
            playbook_id="kb_ollama_warm_ram",
            tier="L3_ESCALATE",
            outcome="escalated_l3",
            auto_fixed=False,
            escalation_level="L3_ANTIGRAVITY",
            resolution_note="Could not restore Ollama daemon; escalated to Antigravity.",
            repair_log=log,
            diagnostic_bundle=bundle,
        )

    def _verify_bridge_semantics(
        self,
        client: httpx.Client,
        *,
        fingerprint: str,
        check_oauth: bool,
        check_mcp_auth: bool,
    ) -> tuple[bool, bool, bool, bool, dict[str, Any], dict[str, Any]]:
        """Verify bridge local health (WAL), public health, RFC 8414+9728 OAuth, and zero-301 unauth 401."""
        local_ok, local_info = self._probe_bridge_local_health(client)
        if local_ok and local_info.get("journal_mode") and str(local_info.get("journal_mode")).lower() != "wal":
            local_ok = False
        pub_ok, pub_info = self._probe_public_health(client, target="bridge")
        if pub_ok and pub_info.get("journal_mode") and str(pub_info.get("journal_mode")).lower() != "wal":
            pub_ok = False

        oauth_ok = True
        if check_oauth:
            try:
                ro1 = client.get(
                    f"{self.bridge_public_base_url}/.well-known/oauth-authorization-server",
                    timeout=8.0,
                )
                ro2 = client.get(
                    f"{self.bridge_public_base_url}/.well-known/oauth-protected-resource/bridge/mcp",
                    timeout=8.0,
                )
                oauth_ok = (
                    ro1.status_code == 200
                    and "authorization_endpoint" in ro1.text
                    and ro2.status_code == 200
                    and "authorization_servers" in ro2.text
                )
            except Exception:
                oauth_ok = False

        mcp_auth_ok = True
        if check_mcp_auth:
            mcp_probe = {"jsonrpc": "2.0", "id": "repair-auth-verify", "method": "tools/list", "params": {}}
            for suffix in ("/bridge/mcp/", "/bridge/mcp"):
                try:
                    rm = client.post(
                        f"{self.bridge_public_base_url}{suffix}",
                        headers={
                            "User-Agent": "x402-watchdog/repair-verify",
                            "Accept": "application/json, text/event-stream",
                            "Content-Type": "application/json",
                        },
                        json=mcp_probe,
                        follow_redirects=False,
                        timeout=8.0,
                    )
                    www_auth = (rm.headers.get("www-authenticate") or "").lower()
                    if rm.status_code != 401 or "bearer" not in www_auth:
                        mcp_auth_ok = False
                        break
                except Exception:
                    mcp_auth_ok = False
                    break

        return local_ok, pub_ok, oauth_ok, mcp_auth_ok, local_info, pub_info

    def _handle_bridge_service_recovery(
        self,
        *,
        fingerprint: str,
        evidence: str = "",
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        now: int,
    ) -> RepairDecision:
        log: list[str] = []
        fp_ev = f"{fingerprint} {evidence}".lower()

        # Security hard stop: NEVER auto-resolve or restart away a potential auth bypass!
        if "expected_401_got_200" in fp_ev or "auth_bypass" in fp_ev:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason="CRITICAL: Unauthenticated request to mcpmultitool.com/bridge/mcp returned 200 OK (potential auth bypass).",
                target_service=self.bridge_service_name,
            )
            return RepairDecision(
                playbook_id="kb_bridge_service_recovery",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Potential auth bypass on mcpmultitool.com; escalated immediately to L3 Antigravity.",
                repair_log=["Refused to auto-resolve auth-bypass signal; collected L3 diagnostic bundle."],
                diagnostic_bundle=bundle,
            )

        check_oauth = ("oauth" in fp_ev) or ("external_probe" in fp_ev)
        check_mcp_auth = ("bridge_mcp_" in fp_ev) or ("mcp_auth" in fp_ev) or ("external_probe" in fp_ev)

        local_ok, pub_ok, oauth_ok, mcp_auth_ok, local_info, pub_info = self._verify_bridge_semantics(
            client,
            fingerprint=fingerprint,
            check_oauth=check_oauth,
            check_mcp_auth=check_mcp_auth,
        )

        if local_ok and pub_ok and oauth_ok and mcp_auth_ok:
            return RepairDecision(
                playbook_id="kb_bridge_service_recovery",
                tier="L1_AUTO",
                outcome="resolved",
                auto_fixed=True,
                escalation_level="NONE",
                resolution_note="Verified `agy-bridge-mcp` local `/health` (WAL), public `mcpmultitool.com/bridge/health`, OAuth 2.1 RFC 8414+9728, and unauth 401 gate are all healthy.",
                repair_log=["Transient bridge issue already recovered; verified full semantic checks."],
            )

        allowed, recent_cnt = self._within_repair_budget(
            fingerprint, repair_history, now, unit_key=self.bridge_service_name
        )
        if not allowed:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"Bridge recovery budget exhausted ({recent_cnt}/{self.max_repairs_per_window} in 6h).",
                target_service=self.bridge_service_name,
            )
            return RepairDecision(
                playbook_id="kb_bridge_service_recovery",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note=f"`{self.bridge_service_name}` flapping ({recent_cnt} repairs in 6h); escalated to Antigravity.",
                repair_log=[f"Circuit breaker tripped ({recent_cnt}/{self.max_repairs_per_window})."],
                diagnostic_bundle=bundle,
            )

        if not self.dry_run:
            self._record_repair_attempt(
                fingerprint, repair_history, now, unit_key=self.bridge_service_name
            )
            # First ensure DB directory ownership is clean before restarting bridge
            if self.bridge_db_path.parent.is_dir():
                fixed = _repair_dir_ownership_x402swarm(self.bridge_db_path.parent)
                if fixed:
                    log.append(f"Repaired ownership on {len(fixed)} path(s) in `{self.bridge_db_path.parent}`.")

            if not local_ok or not oauth_ok or not mcp_auth_ok:
                log.append(f"Bridge local/OAuth/auth unhealthy ({local_info}); restarting `{self.bridge_service_name}`.")
                self._run_cmd(["systemctl", "reset-failed", self.bridge_service_name], timeout=5.0)
                rc, _, err = self._run_cmd(["systemctl", "restart", self.bridge_service_name], timeout=20.0)
                if rc != 0:
                    log.append(f"`systemctl restart {self.bridge_service_name}` failed (rc={rc}): {redact_secrets(err)[:160]}")
                else:
                    time.sleep(0.1 if "PYTEST_CURRENT_TEST" in os.environ else 2.5)
                    local_ok, local_info = self._probe_bridge_local_health(client)
                    log.append(f"Post-restart local bridge `/health` ok={local_ok}.")

            if local_ok and (not pub_ok or not mcp_auth_ok):
                log.append(f"Local bridge healthy but public `{self.bridge_public_base_url}` degraded ({pub_info}); validating & reloading Caddy.")
                if self._validate_and_reload_caddy(log):
                    time.sleep(0.1 if "PYTEST_CURRENT_TEST" in os.environ else 1.5)

            local_ok, pub_ok, oauth_ok, mcp_auth_ok, local_info, pub_info = self._verify_bridge_semantics(
                client,
                fingerprint=fingerprint,
                check_oauth=check_oauth,
                check_mcp_auth=check_mcp_auth,
            )
            if local_ok and pub_ok and oauth_ok and mcp_auth_ok:
                return RepairDecision(
                    playbook_id="kb_bridge_service_recovery",
                    tier="L1_AUTO",
                    outcome="resolved",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note="Autonomously recovered `agy-bridge-mcp` and verified `mcpmultitool.com` health, OAuth 2.1, and 401 gate.",
                    repair_log=log,
                )

        bundle = self._collect_diagnostic_bundle(
            client,
            fingerprint=fingerprint,
            reason=f"Bridge recovery verification failed (local_ok={local_ok}, pub_ok={pub_ok}, oauth_ok={oauth_ok}, mcp_auth_ok={mcp_auth_ok}).",
            target_service=self.bridge_service_name,
        )
        return RepairDecision(
            playbook_id="kb_bridge_service_recovery",
            tier="L3_ESCALATE",
            outcome="escalated_l3",
            auto_fixed=False,
            escalation_level="L3_ANTIGRAVITY",
            resolution_note="Bridge auto-recovery failed verification; escalated to Antigravity.",
            repair_log=log,
            diagnostic_bundle=bundle,
        )

    def _handle_bridge_db_maintenance(
        self,
        *,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        now: int,
    ) -> RepairDecision:
        if not self.bridge_db_path.is_file():
            return RepairDecision(
                playbook_id="kb_bridge_db_maintenance",
                tier="L2_AUTO",
                outcome="not_applicable",
            )
        allowed, recent_cnt = self._within_repair_budget(fingerprint, repair_history, now)
        if not allowed:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"Bridge DB maintenance budget exhausted ({recent_cnt} in 6h).",
                target_service=self.bridge_service_name,
            )
            return RepairDecision(
                playbook_id="kb_bridge_db_maintenance",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Bridge DB maintenance repeating too frequently; escalated to Antigravity.",
                repair_log=["Repair budget exceeded for kb_bridge_db_maintenance."],
                diagnostic_bundle=bundle,
            )

        log: list[str] = []
        if not self.dry_run:
            self._record_repair_attempt(fingerprint, repair_history, now)
            fixed_pre = _repair_dir_ownership_x402swarm(self.bridge_db_path.parent)
            if fixed_pre:
                log.append(f"Repaired ownership on {len(fixed_pre)} path(s) in `{self.bridge_db_path.parent}`.")
            try:
                conn = sqlite3.connect(str(self.bridge_db_path), timeout=15.0)
                try:
                    conn.execute("PRAGMA busy_timeout = 15000;")
                    pruned: dict[str, int] = {}
                    # Prune ONLY expired OAuth rows (never active tokens, clients, or tasks!)
                    for tbl, sql in (
                        ("oauth_pending_auth", "DELETE FROM oauth_pending_auth WHERE expires_at < ?"),
                        ("oauth_codes", "DELETE FROM oauth_codes WHERE expires_at < ?"),
                        ("oauth_access_tokens", "DELETE FROM oauth_access_tokens WHERE expires_at < ?"),
                        (
                            "oauth_refresh_tokens",
                            "DELETE FROM oauth_refresh_tokens WHERE expires_at IS NOT NULL AND expires_at < ?",
                        ),
                    ):
                        exists = conn.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
                        ).fetchone()
                        if exists:
                            cur = conn.execute(sql, (now,))
                            if cur.rowcount and cur.rowcount > 0:
                                pruned[tbl] = int(cur.rowcount)
                    conn.commit()
                    if pruned:
                        log.append(f"Pruned expired OAuth rows: {pruned}.")
                    wal_res = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
                    log.append(f"Executed `bridge.db` WAL truncate checkpoint: {wal_res}.")
                finally:
                    conn.close()
                # Always restore x402swarm ownership after root touches SQLite!
                _repair_dir_ownership_x402swarm(self.bridge_db_path.parent)
                local_ok, _ = self._probe_bridge_local_health(client)
                if wal_res is not None and int(wal_res[0]) == 0 and local_ok:
                    return RepairDecision(
                        playbook_id="kb_bridge_db_maintenance",
                        tier="L2_AUTO",
                        outcome="resolved",
                        auto_fixed=True,
                        escalation_level="NONE",
                        resolution_note="Completed `bridge.db` ownership repair, expired OAuth pruning, and WAL checkpoint; bridge `/health` 200 OK.",
                        repair_log=log,
                    )
                log.append(f"Post-maintenance verification incomplete (wal={wal_res}, local_ok={local_ok}).")
            except Exception as exc:
                log.append(f"`bridge.db` maintenance failed: {exc}")

        bundle = self._collect_diagnostic_bundle(
            client,
            fingerprint=fingerprint,
            reason="Bridge DB maintenance failed or verification did not pass.",
            target_service=self.bridge_service_name,
        )
        return RepairDecision(
            playbook_id="kb_bridge_db_maintenance",
            tier="L3_ESCALATE",
            outcome="escalated_l3",
            auto_fixed=False,
            escalation_level="L3_ANTIGRAVITY",
            resolution_note="Bridge DB maintenance could not complete cleanly; escalated to Antigravity.",
            repair_log=log,
            diagnostic_bundle=bundle,
        )

    @staticmethod
    def _is_connectivity_only_external_probe(fingerprint: str) -> bool:
        """Return True ONLY when an external probe failure reflects connectivity/502/503/504/health faults, not protocol/contract/500 regressions."""
        if not fingerprint.startswith("colab_e2e_probe_failed:"):
            return True
        suffix = fingerprint.split(":", 1)[1].strip().lower()
        if not suffix:
            return False
        tokens = [t.strip() for t in suffix.split(",") if t.strip()]
        if not tokens:
            return False
        for tok in tokens:
            is_conn_tok = (
                tok == "health"
                or tok.startswith("health_")
                or tok.endswith(("_502", "_503", "_504", "_connecterror", "_connecttimeout", "_readtimeout", "_timeout"))
                or "unreachable" in tok
            )
            if not is_conn_tok:
                return False
        return True

    def _handle_caddy_multidomain_recovery(
        self,
        *,
        fingerprint: str,
        evidence: str,
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        now: int,
    ) -> RepairDecision:
        log: list[str] = []
        is_bridge = self._is_bridge_fingerprint(fingerprint, evidence)
        target_label = "bridge" if is_bridge else "x402"
        target_svc = self.bridge_service_name if is_bridge else self.service_name
        probe_local = (
            self._probe_bridge_local_health if is_bridge else self._probe_local_health
        )

        # NEVER falsely auto-resolve protocol/contract/500 external E2E failures based solely on /health 200!
        if fingerprint.startswith("colab_e2e_probe_failed:") and not self._is_connectivity_only_external_probe(fingerprint):
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason="External E2E probe failed a protocol/contract/500 check; requires L3 root-cause triage (never suppressed by /health 200).",
                target_service=target_svc,
            )
            return RepairDecision(
                playbook_id="kb_l3_code_or_500_bug",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note=f"Escalated external E2E contract/protocol failure (`{fingerprint}`) directly to Antigravity.",
                repair_log=["Non-connectivity external probe failure cannot be verified by `/health` alone; escalating L3."],
                diagnostic_bundle=bundle,
            )

        # For TLS expiry warnings, check days remaining in evidence; reload Caddy to nudge ACME,
        # but always escalate L3 if critically close (< 7 days) after reload.
        is_tls_expiry = fingerprint.startswith("tls_cert_expiring_soon:")
        days_left: int | None = None
        if is_tls_expiry:
            m_days = re.search(r"(\d+)\s*day", (evidence or "").lower())
            if m_days:
                days_left = int(m_days.group(1))

        local_ok, _ = probe_local(client)
        pub_ok, _ = self._probe_public_health(client, target=target_label)

        if not is_tls_expiry and local_ok and pub_ok:
            return RepairDecision(
                playbook_id="kb_caddy_validate_and_reload",
                tier="L2_AUTO",
                outcome="resolved",
                auto_fixed=True,
                escalation_level="NONE",
                resolution_note=f"Verified local `{target_svc}` and public HTTPS health are 200 OK (transient external glitch).",
                repair_log=[f"Post-check confirmed both local `{target_svc}` and public HTTPS are healthy."],
            )

        allowed, recent_cnt = self._within_repair_budget(
            fingerprint, repair_history, now, unit_key=self.caddy_service_name
        )
        if not allowed:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"Caddy/HTTPS recovery budget exhausted ({recent_cnt}/{self.max_repairs_per_window} in 6h).",
                target_service=self.caddy_service_name,
            )
            return RepairDecision(
                playbook_id="kb_caddy_validate_and_reload",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Caddy/HTTPS recovery repeating too frequently; escalated to Antigravity.",
                repair_log=[f"Circuit breaker tripped ({recent_cnt}/{self.max_repairs_per_window})."],
                diagnostic_bundle=bundle,
            )

        if not self.dry_run:
            self._record_repair_attempt(
                fingerprint, repair_history, now, unit_key=self.caddy_service_name
            )
            if not local_ok:
                up_allowed, _ = self._within_repair_budget(
                    fingerprint, repair_history, now, unit_key=target_svc
                )
                if up_allowed:
                    self._record_repair_attempt(
                        fingerprint, repair_history, now, unit_key=target_svc
                    )
                    log.append(f"Upstream `{target_svc}` unhealthy; restarting upstream before Caddy reload.")
                    self._run_cmd(["systemctl", "restart", target_svc], timeout=20.0)
                    time.sleep(0.1 if "PYTEST_CURRENT_TEST" in os.environ else 2.5)
                    local_ok, _ = probe_local(client)
                    log.append(f"Post-restart `{target_svc}` local health ok={local_ok}.")
                else:
                    log.append(f"Skipped upstream `{target_svc}` restart (unit flap budget exhausted).")

            caddy_reloaded = self._validate_and_reload_caddy(log)
            if caddy_reloaded:
                time.sleep(0.1 if "PYTEST_CURRENT_TEST" in os.environ else 1.5)
                pub_ok, _ = self._probe_public_health(client, target=target_label)
                if is_tls_expiry:
                    if days_left is not None and days_left >= 7 and pub_ok:
                        return RepairDecision(
                            playbook_id="kb_caddy_validate_and_reload",
                            tier="L2_AUTO",
                            outcome="resolved",
                            auto_fixed=True,
                            escalation_level="NONE",
                            resolution_note=f"Reloaded Caddy to trigger ACME renewal ({days_left}d remaining) and verified HTTPS 200 OK.",
                            repair_log=log,
                        )
                    log.append(f"TLS cert has critically low validity ({days_left}d); escalating L3.")
                elif local_ok and pub_ok:
                    return RepairDecision(
                        playbook_id="kb_caddy_validate_and_reload",
                        tier="L2_AUTO",
                        outcome="resolved",
                        auto_fixed=True,
                        escalation_level="NONE",
                        resolution_note=f"Validated Caddyfile, reloaded `{self.caddy_service_name}`, and verified public HTTPS 200 OK.",
                        repair_log=log,
                    )

        bundle = self._collect_diagnostic_bundle(
            client,
            fingerprint=fingerprint,
            reason=f"Caddy/HTTPS recovery did not restore public reachability (local_ok={local_ok}, pub_ok={pub_ok}).",
            target_service=self.caddy_service_name,
        )
        return RepairDecision(
            playbook_id="kb_caddy_validate_and_reload",
            tier="L3_ESCALATE",
            outcome="escalated_l3",
            auto_fixed=False,
            escalation_level="L3_ANTIGRAVITY",
            resolution_note="Caddy validate/reload did not resolve HTTPS issue; escalated to Antigravity.",
            repair_log=log,
            diagnostic_bundle=bundle,
        )

    def _handle_disk_and_journal_reclaim(
        self,
        *,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        now: int,
    ) -> RepairDecision:
        log: list[str] = []
        allowed, recent_cnt = self._within_repair_budget(fingerprint, repair_history, now)
        if not allowed:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"Disk reclaim budget exhausted ({recent_cnt} in 6h).",
            )
            return RepairDecision(
                playbook_id="kb_disk_and_journal_reclaim",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Disk pressure recurring after repeated cleanups; escalated to Antigravity.",
                repair_log=[f"Circuit breaker tripped ({recent_cnt}/{self.max_repairs_per_window})."],
                diagnostic_bundle=bundle,
            )

        before_pct = self._disk_pct_reader(self.db_path.parent)
        log.append(f"Disk usage before reclaim: {before_pct:.1f}%.")
        if self.dry_run:
            log.append("Dry-run enabled; skipping journalctl vacuum and WAL checkpoints.")
            return RepairDecision(
                playbook_id="kb_disk_and_journal_reclaim",
                tier="L2_AUTO",
                outcome="not_applicable",
                auto_fixed=False,
                escalation_level="NONE",
                resolution_note="Dry-run: disk reclaim skipped.",
                repair_log=log,
            )

        self._record_repair_attempt(fingerprint, repair_history, now)
        rc_v, out_v, err_v = self._run_cmd(
            ["journalctl", "--vacuum-time=7d", "--vacuum-size=250M"], timeout=20.0
        )
        log.append(
            f"journalctl vacuum rc={rc_v}: {redact_secrets((out_v or err_v).strip())[:140]}"
        )
        # Online WAL checkpoint on both SQLite DBs if present
        for label, dbp in (("ledger.db", self.db_path), ("bridge.db", self.bridge_db_path)):
            if dbp.is_file():
                try:
                    conn = sqlite3.connect(str(dbp), timeout=10.0)
                    try:
                        conn.execute("PRAGMA busy_timeout = 10000;")
                        res = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
                        log.append(f"{label} WAL checkpoint: {res}")
                    finally:
                        conn.close()
                    _repair_dir_ownership_x402swarm(dbp.parent)
                except Exception as exc:
                    log.append(f"{label} WAL checkpoint warning: {exc}")

        after_pct = self._disk_pct_reader(self.db_path.parent)
        log.append(f"Disk usage after reclaim: {after_pct:.1f}%.")
        reclaimed_meaningfully = (after_pct < 80.0) or (after_pct < 90.0 and after_pct < before_pct)
        if reclaimed_meaningfully:
            return RepairDecision(
                playbook_id="kb_disk_and_journal_reclaim",
                tier="L2_AUTO",
                outcome="resolved",
                auto_fixed=True,
                escalation_level="NONE",
                resolution_note=f"Reclaimed journal/WAL space (disk {before_pct:.1f}% -> {after_pct:.1f}%).",
                repair_log=log,
            )

        bundle = self._collect_diagnostic_bundle(
            client,
            fingerprint=fingerprint,
            reason=f"Disk usage did not drop below threshold ({before_pct:.1f}% -> {after_pct:.1f}%) after journal & WAL cleanup.",
        )
        return RepairDecision(
            playbook_id="kb_disk_and_journal_reclaim",
            tier="L3_ESCALATE",
            outcome="escalated_l3",
            auto_fixed=False,
            escalation_level="L3_ANTIGRAVITY",
            resolution_note=f"Disk remains elevated ({after_pct:.1f}%) after autonomous cleanup; escalated to Antigravity.",
            repair_log=log,
            diagnostic_bundle=bundle,
        )

    def _handle_systemd_unit_recovery(
        self,
        *,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        now: int,
    ) -> RepairDecision:
        unit = fingerprint.split(":", 1)[1].strip() if ":" in fingerprint else ""
        if unit not in _SAFE_RECOVERABLE_SYSTEMD_UNITS:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"Unit `{unit}` is not in the autonomous safe recovery whitelist.",
            )
            return RepairDecision(
                playbook_id="kb_systemd_unit_or_timer_recovery",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note=f"Refused to auto-restart non-whitelisted unit `{unit}`; escalated to Antigravity.",
                repair_log=[f"Unit `{unit}` is outside `_SAFE_RECOVERABLE_SYSTEMD_UNITS`."],
                diagnostic_bundle=bundle,
            )

        allowed, recent_cnt = self._within_repair_budget(
            fingerprint, repair_history, now, unit_key=unit
        )
        if not allowed:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"Unit `{unit}` recovery budget exhausted ({recent_cnt} in 6h).",
                target_service=unit,
            )
            return RepairDecision(
                playbook_id="kb_systemd_unit_or_timer_recovery",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note=f"Unit `{unit}` flapping ({recent_cnt} recoveries in 6h); escalated to Antigravity.",
                repair_log=[f"Circuit breaker tripped ({recent_cnt}/{self.max_repairs_per_window})."],
                diagnostic_bundle=bundle,
            )

        log: list[str] = []
        if not self.dry_run:
            self._record_repair_attempt(fingerprint, repair_history, now, unit_key=unit)
            if unit == self.caddy_service_name:
                ok_caddy = self._validate_and_reload_caddy(log)
                if not ok_caddy:
                    bundle = self._collect_diagnostic_bundle(
                        client,
                        fingerprint=fingerprint,
                        reason="Caddy unit recovery failed Caddyfile validation or restart.",
                        target_service=unit,
                    )
                    return RepairDecision(
                        playbook_id="kb_systemd_unit_or_timer_recovery",
                        tier="L3_ESCALATE",
                        outcome="escalated_l3",
                        auto_fixed=False,
                        escalation_level="L3_ANTIGRAVITY",
                        resolution_note="Caddy validation/restart failed; escalated to Antigravity.",
                        repair_log=log,
                        diagnostic_bundle=bundle,
                    )
            else:
                self._run_cmd(["systemctl", "reset-failed", unit], timeout=5.0)
                action = "start" if unit.endswith(".timer") else "restart"
                rc, _, err = self._run_cmd(["systemctl", action, unit], timeout=20.0)
                log.append(f"`systemctl {action} {unit}` rc={rc} {redact_secrets(err)[:120]}".strip())
                if rc == 0:
                    time.sleep(0.1 if "PYTEST_CURRENT_TEST" in os.environ else 1.5)

            rc_act, out_act, _ = self._run_cmd(["systemctl", "is-active", unit], timeout=5.0)
            if rc_act == 0 and out_act.strip() == "active":
                log.append(f"Verified `{unit}` is now active.")
                return RepairDecision(
                    playbook_id="kb_systemd_unit_or_timer_recovery",
                    tier="L2_AUTO",
                    outcome="resolved",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note=f"Autonomously recovered `{unit}` and verified `active`.",
                    repair_log=log,
                )
            log.append(f"Post-recovery `systemctl is-active {unit}` returned rc={rc_act}, out='{out_act.strip()}'.")

        bundle = self._collect_diagnostic_bundle(
            client,
            fingerprint=fingerprint,
            reason=f"Unit `{unit}` did not become active after autonomous recovery.",
            target_service=unit,
        )
        return RepairDecision(
            playbook_id="kb_systemd_unit_or_timer_recovery",
            tier="L3_ESCALATE",
            outcome="escalated_l3",
            auto_fixed=False,
            escalation_level="L3_ANTIGRAVITY",
            resolution_note=f"Could not recover `{unit}`; escalated to Antigravity.",
            repair_log=log,
            diagnostic_bundle=bundle,
        )

    def _handle_worker_circuit_breaker(
        self,
        *,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        now: int,
    ) -> RepairDecision:
        log: list[str] = []
        allowed, recent_cnt = self._within_repair_budget(fingerprint, repair_history, now)
        if not allowed:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"Worker circuit breaker flapping ({recent_cnt} auto-unfreezes in 6h).",
            )
            return RepairDecision(
                playbook_id="kb_worker_unfreeze_verified",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note=f"Worker flapping ({recent_cnt} unfreezes in 6h); escalated to Antigravity.",
                repair_log=[f"Cooldown limit reached ({recent_cnt}/{self.max_repairs_per_window})."],
                diagnostic_bundle=bundle,
            )

        if not self._probe_ollama_ready(client):
            log.append("Ollama `/api/tags` unreachable; attempting autonomous `ollama.service` recovery before worker unfreeze.")
            ollama_restored = self._recover_ollama_service(
                client=client,
                repair_history=repair_history,
                now=now,
                log=log,
                budget_key="ollama_service_recovery",
            )
            if not ollama_restored:
                bundle = self._collect_diagnostic_bundle(
                    client,
                    fingerprint=fingerprint,
                    reason="Worker frozen and local Ollama `/api/tags` remained unreachable after restart attempt.",
                    target_service=self.ollama_service_name,
                )
                return RepairDecision(
                    playbook_id="kb_worker_unfreeze_verified",
                    tier="L3_ESCALATE",
                    outcome="escalated_l3",
                    auto_fixed=False,
                    escalation_level="L3_ANTIGRAVITY",
                    resolution_note="Cannot safely unfreeze worker while Ollama is unreachable; escalated to Antigravity.",
                    repair_log=log,
                    diagnostic_bundle=bundle,
                )

        unfrozen_ids: list[str] = []
        bankrupt_ids: list[str] = []
        if self.db_path.is_file():
            conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA busy_timeout = 15000;")
                rows = conn.execute(
                    "SELECT worker_id, status, frozen_reason FROM workers WHERE status IN ('frozen', 'bankrupt')"
                ).fetchall()
                for row in rows:
                    wid = str(row["worker_id"])
                    if str(row["status"]) == "bankrupt":
                        bankrupt_ids.append(wid)
                    else:
                        unfrozen_ids.append(wid)
                if unfrozen_ids and not bankrupt_ids and not self.dry_run:
                    self._record_repair_attempt(fingerprint, repair_history, now)
                    conn.execute("BEGIN IMMEDIATE;")
                    try:
                        conn.execute(
                            """
                            UPDATE workers
                            SET status = 'active',
                                consecutive_error_count = 0,
                                consecutive_error_hash = NULL,
                                frozen_reason = NULL,
                                updated_at = ?
                            WHERE status = 'frozen'
                            """,
                            (now,),
                        )
                        placeholders = ",".join("?" for _ in unfrozen_ids)
                        conn.execute(
                            f"DELETE FROM circuit_breaker_failures WHERE worker_id IN ({placeholders})",
                            tuple(unfrozen_ids),
                        )
                        conn.execute("COMMIT;")
                    except Exception:
                        if conn.in_transaction:
                            conn.execute("ROLLBACK;")
                        raise
                    log.append(f"Verified Ollama healthy; autonomously unfroze worker(s) & cleared CB failures: {', '.join(unfrozen_ids)}.")
            finally:
                conn.close()
            _repair_dir_ownership_x402swarm(self.db_path.parent)

        if bankrupt_ids:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"Bankrupt worker(s) detected ({', '.join(bankrupt_ids)}); requires treasury review.",
            )
            return RepairDecision(
                playbook_id="kb_worker_unfreeze_verified",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note=f"Bankrupt worker(s) ({', '.join(bankrupt_ids)}) cannot be auto-unfrozen; escalated L3.",
                repair_log=log + [f"Refused to auto-unfreeze bankrupt worker(s): {bankrupt_ids}."],
                diagnostic_bundle=bundle,
            )

        if unfrozen_ids:
            if self.dry_run:
                return RepairDecision(
                    playbook_id="kb_worker_unfreeze_verified",
                    tier="L2_AUTO",
                    outcome="not_applicable",
                    auto_fixed=False,
                    escalation_level="NONE",
                    resolution_note=f"Dry-run: would unfreeze worker(s): {', '.join(unfrozen_ids)}.",
                    repair_log=log + [f"Dry-run: skipped unfreezing {unfrozen_ids}."],
                )
            return RepairDecision(
                playbook_id="kb_worker_unfreeze_verified",
                tier="L2_AUTO",
                outcome="resolved",
                auto_fixed=True,
                escalation_level="NONE",
                resolution_note=f"Verified Ollama healthy and auto-unfroze worker(s): {', '.join(unfrozen_ids)}.",
                repair_log=log,
            )

        return RepairDecision(
            playbook_id="kb_worker_unfreeze_verified",
            tier="L2_AUTO",
            outcome="not_applicable",
            auto_fixed=False,
            escalation_level="NONE",
        )

    def _handle_solana_rail_refresh(
        self,
        *,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        now: int,
    ) -> RepairDecision:
        log: list[str] = []
        allowed, recent_cnt = self._within_repair_budget(
            fingerprint, repair_history, now, unit_key=self.service_name
        )
        if not allowed:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"Solana rail degraded repeatedly ({recent_cnt} restarts in 6h).",
            )
            return RepairDecision(
                playbook_id="kb_solana_rail_refresh",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Solana rail flapping after repeated restarts; escalated to Antigravity.",
                repair_log=[f"Cooldown limit reached ({recent_cnt}/{self.max_repairs_per_window})."],
                diagnostic_bundle=bundle,
            )

        if not self.dry_run:
            self._record_repair_attempt(
                fingerprint, repair_history, now, unit_key=self.service_name
            )
            rc, _, err = self._run_cmd(["systemctl", "restart", self.service_name], timeout=20.0)
            if rc == 0:
                time.sleep(0.1 if "PYTEST_CURRENT_TEST" in os.environ else 2.5)
                try:
                    r402 = client.post(
                        f"{self.local_base_url}/api/v1/validate_json_schema",
                        headers={"User-Agent": "x402-watchdog/repair-verify"},
                        json={"payload": {"ok": True}, "json_schema": {"type": "object"}},
                        timeout=8.0,
                    )
                    pr_hdr = r402.headers.get("payment-required") or ""
                    if r402.status_code == 402 and pr_hdr:
                        padded = pr_hdr + "=" * (-len(pr_hdr) % 4)
                        pr = json.loads(base64.b64decode(padded.encode("ascii")).decode("utf-8"))
                        sol_acc = [
                            a for a in (pr.get("accepts") or [])
                            if isinstance(a, dict)
                            and str(a.get("network") or "").startswith("solana:")
                            and str((a.get("extra") or {}).get("feePayer") or "").strip()
                        ]
                        if sol_acc:
                            log.append("Restarted service and verified Solana `accepts` + `feePayer` restored.")
                            return RepairDecision(
                                playbook_id="kb_solana_rail_refresh",
                                tier="L2_AUTO",
                                outcome="resolved",
                                auto_fixed=True,
                                escalation_level="NONE",
                                resolution_note="Refreshed Solana `/supported` feePayer via service restart and verified live 402 quote.",
                                repair_log=log,
                            )
                except Exception as exc:
                    log.append(f"Post-restart Solana quote check failed: {exc}")
            else:
                log.append(f"`systemctl restart` failed (rc={rc}): {redact_secrets(err)[:160]}")

        bundle = self._collect_diagnostic_bundle(
            client,
            fingerprint=fingerprint,
            reason="Solana rail still missing feePayer/accepts after restart.",
        )
        return RepairDecision(
            playbook_id="kb_solana_rail_refresh",
            tier="L3_ESCALATE",
            outcome="escalated_l3",
            auto_fixed=False,
            escalation_level="L3_ANTIGRAVITY",
            resolution_note="Solana rail refresh did not restore `feePayer`; escalated to Antigravity.",
            repair_log=log,
            diagnostic_bundle=bundle,
        )

    def _handle_wal_checkpoint(
        self,
        *,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        now: int,
    ) -> RepairDecision:
        if not self.db_path.is_file():
            return RepairDecision(
                playbook_id="kb_sqlite_wal_checkpoint",
                tier="L2_AUTO",
                outcome="not_applicable",
            )
        allowed, _recent_cnt = self._within_repair_budget(fingerprint, repair_history, now)
        if not allowed:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason="WAL checkpoint repair budget exhausted in 6h window.",
            )
            return RepairDecision(
                playbook_id="kb_sqlite_wal_checkpoint",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="WAL checkpoint repeated too frequently; escalated to Antigravity.",
                repair_log=["Repair budget exceeded for kb_sqlite_wal_checkpoint."],
                diagnostic_bundle=bundle,
            )
        if self.dry_run:
            return RepairDecision(
                playbook_id="kb_sqlite_wal_checkpoint",
                tier="L2_AUTO",
                outcome="not_applicable",
                auto_fixed=False,
                escalation_level="NONE",
                resolution_note="Dry-run: WAL checkpoint skipped.",
                repair_log=["Dry-run enabled; skipped ownership repair and WAL checkpoint."],
            )
        self._record_repair_attempt(fingerprint, repair_history, now)
        log: list[str] = []
        fixed = _repair_dir_ownership_x402swarm(self.db_path.parent)
        if fixed:
            log.append(f"Repaired ownership on {len(fixed)} path(s) in `{self.db_path.parent}`.")
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            try:
                conn.execute("PRAGMA busy_timeout = 15000;")
                res = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
            finally:
                conn.close()
            _repair_dir_ownership_x402swarm(self.db_path.parent)
            if res is not None and int(res[0]) == 0:
                log.append(f"PRAGMA wal_checkpoint(TRUNCATE) completed cleanly: {res}")
                return RepairDecision(
                    playbook_id="kb_sqlite_wal_checkpoint",
                    tier="L2_AUTO",
                    outcome="resolved",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note=f"Executed online SQLite WAL truncate checkpoint (result={res}).",
                    repair_log=log,
                )
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"SQLite WAL truncate checkpoint blocked by active readers (result={res}).",
            )
            return RepairDecision(
                playbook_id="kb_sqlite_wal_checkpoint",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note=f"WAL truncate blocked by active readers (result={res}); escalated to Antigravity.",
                repair_log=log + [f"PRAGMA wal_checkpoint(TRUNCATE) returned busy={res[0] if res else 'none'}: {res}"],
                diagnostic_bundle=bundle,
            )
        except Exception as exc:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason=f"SQLite WAL checkpoint failed: {exc}",
            )
            return RepairDecision(
                playbook_id="kb_sqlite_wal_checkpoint",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note=f"WAL checkpoint failed ({exc}); escalated to Antigravity.",
                repair_log=log + [f"WAL checkpoint error: {exc}"],
                diagnostic_bundle=bundle,
            )

    def _dispatch_repair(
        self,
        *,
        fp: str,
        kind: str,
        severity: str,
        evidence: str,
        repair_history: dict[str, list[int]],
        client: httpx.Client,
        ts: int,
    ) -> RepairDecision:
        if fp.startswith("caddy_http_error:") or fp.startswith("caddy_error:"):
            return self._handle_caddy_error(
                fingerprint=fp,
                evidence=evidence,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if fp in ("ollama_ps_unreachable", "ollama_evicted_from_ram", "ollama_service_down") or fp.startswith(
            "caddy_slow_latency:"
        ):
            return self._handle_ollama_recovery(
                fingerprint=fp,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if fp in ("bridge_service_unhealthy", "bridge_oauth_discovery_degraded") or fp.startswith(
            "bridge_external_probe_failed:"
        ):
            return self._handle_bridge_service_recovery(
                fingerprint=fp,
                evidence=evidence,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if fp in (
            "bridge_db_wal_pressure",
            "bridge_db_ownership_drift",
            "bridge_oauth_expired_bloat",
            "bridge_db_readonly_or_locked",
        ):
            return self._handle_bridge_db_maintenance(
                fingerprint=fp,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if fp.startswith("colab_e2e_probe_failed:") and "solana" in fp.lower():
            return self._handle_solana_rail_refresh(
                fingerprint=fp,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if (
            fp.startswith("external_https_unreachable")
            or fp == "caddy_tls_or_proxy_degraded"
            or fp.startswith("colab_e2e_probe_failed:")
            or fp.startswith("tls_cert_expiring_soon:")
        ):
            return self._handle_caddy_multidomain_recovery(
                fingerprint=fp,
                evidence=evidence,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if fp in ("disk_pressure_high", "journal_disk_pressure"):
            return self._handle_disk_and_journal_reclaim(
                fingerprint=fp,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if fp.startswith("systemd_unit_inactive:") or fp.startswith("systemd_timer_inactive:"):
            return self._handle_systemd_unit_recovery(
                fingerprint=fp,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if fp == "worker_circuit_breaker_tripped":
            return self._handle_worker_circuit_breaker(
                fingerprint=fp,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if fp.startswith("solana_rail_degraded") or fp.startswith("rest_402_missing_solana"):
            return self._handle_solana_rail_refresh(
                fingerprint=fp,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if fp == "wal_or_disk_pressure" or fp.startswith("db_ownership_drift:") or fp.startswith("sqlite_readonly:"):
            return self._handle_wal_checkpoint(
                fingerprint=fp,
                repair_history=repair_history,
                client=client,
                now=ts,
            )

        if fp in (
            "cdp_facilitator_auth_degraded",
            "cdp_bazaar_partial_delisting",
            "payai_bazaar_partial_delisting",
        ):
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fp,
                reason="Facilitator auth or Bazaar listing drop is outside L1/L2 scope.",
            )
            return RepairDecision(
                playbook_id="kb_l3_facilitator_or_bazaar",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Escalated facilitator/Bazaar incident to Antigravity with diagnostic bundle.",
                repair_log=[f"Matched L3 playbook for `{fp}`."],
                diagnostic_bundle=bundle,
            )

        # Default for any unhandled PROBLEM -> escalate L3_ANTIGRAVITY with diagnostics
        if kind == "PROBLEM":
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fp,
                reason="No matching L1/L2 autonomous repair playbook.",
            )
            return RepairDecision(
                playbook_id="kb_l3_unknown_problem",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Incident is beyond autonomous L1/L2 scope; escalated to Antigravity.",
                repair_log=[f"No L1/L2 runbook matched `{fp}`; collected L3 diagnostic bundle."],
                diagnostic_bundle=bundle,
            )

        # Non-problem ISSUE (e.g. stale Colab heartbeat) stays informational without L3 escalation
        return RepairDecision(
            playbook_id="none",
            tier="L1_AUTO",
            outcome="not_applicable",
        )

    def evaluate_and_repair(
        self,
        *,
        fingerprint: str,
        kind: str,
        severity: str,
        evidence: str,
        repair_history: dict[str, list[int]],
        now: int | None = None,
    ) -> RepairDecision:
        """Match an incident against the Knowledge Base under an advisory flock mutex, execute safe L1/L2 repair, log audit trail, or escalate L3."""
        ts = int(now if now is not None else time.time())
        fp = (fingerprint or "").strip()

        # Opportunities are never "repaired" (they surface to operator/Antigravity)
        if kind == "OPPORTUNITY":
            return RepairDecision(
                playbook_id="none",
                tier="L1_AUTO",
                outcome="not_applicable",
            )

        t0 = time.perf_counter()
        owns_client = self._http_client is None
        client = self._http_client or httpx.Client(timeout=10.0)
        try:
            with self._remediation_lock():
                decision = self._dispatch_repair(
                    fp=fp,
                    kind=kind,
                    severity=severity,
                    evidence=evidence,
                    repair_history=repair_history,
                    client=client,
                    ts=ts,
                )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._append_audit_log(
                fingerprint=fp,
                decision=decision,
                now=ts,
                elapsed_ms=elapsed_ms,
            )
            return decision
        finally:
            if owns_client:
                client.close()
