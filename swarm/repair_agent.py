"""Autonomous L1/L2 Repair Agent & Structured Knowledge Base with L3 Antigravity Escalation.

Runs inside the 24/7 VPS Sentinel (`swarm/sentinel_24x7.py`) on every 10-minute patrol.
Each detected `PROBLEM` or `ISSUE` is matched against a deterministic, safety-bounded
Knowledge Base of L1/L2 runbooks:

- **L1_AUTO / L2_AUTO:** Safe, idempotent operational remediations (re-warming Ollama,
  suppressing transient planned-restart 502s & known external scanner 4xx noise,
  restarting an unhealthy `x402-extract-mcp` service, refreshing Solana `/supported`
  feePayer discovery, unfreezing a non-bankrupt worker after verifying Ollama health,
  reloading Caddy after `caddy validate`, truncating oversized SQLite WAL files).
  Every repair MUST pass post-action verification to be marked resolved.
- **L3_ANTIGRAVITY:** Anything beyond safe operational scope (HTTP 500 / Python
  tracebacks, CDP/PayAI facilitator auth or Bazaar delistings, bankrupt workers,
  failed repair verifications, or flapping incidents exceeding 2 auto-repairs in 6h)
  is enriched with a redacted `diagnostic_bundle` and escalated cleanly to Antigravity's
  4-hour HTTPS patrol (and instant urgent email).

Security & Safety Invariants:
- Never modifies `.env` files, secrets, source code, or locked benchmark files.
- Never executes live treasury sweeps or on-chain transfers.
- Redacts Bearer tokens, PEM keys, and hex private keys from all diagnostic bundles.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sqlite3
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import httpx

DEFAULT_REPAIR_COOLDOWN_WINDOW_SECONDS = 6 * 3600  # 6 hours
DEFAULT_MAX_REPAIRS_PER_WINDOW = 2

_SECRET_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"0x[0-9a-fA-F]{64}"), "[REDACTED_HEX_KEY]"),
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
)


def redact_secrets(text: str) -> str:
    """Strip Bearer tokens, 64-hex private keys, and PEM blocks from diagnostic output."""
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
        title="Upstream 502/503 Recovery & Planned-Restart Blip Suppression",
        fingerprint_prefixes=("caddy_error:",),
        description=(
            "If a 502/503 error occurred within ±15m of a recent systemd restart and local "
            "`127.0.0.1:8000/health` is now 200 OK, auto-resolve as a transient restart blip. "
            "If local `/health` is unhealthy, safely restart `x402-extract-mcp` and verify 200 OK."
        ),
        guardrails="Max 2 restarts per 6h; escalates L3_ANTIGRAVITY if `/health` stays unhealthy.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_benign_external_scanner_4xx",
        tier="L1_AUTO",
        title="Benign External Directory/Compliance Scanner 400/404 Triage",
        fingerprint_prefixes=("caddy_error:POST /:404", "caddy_error:POST /a2a:400", "caddy_error:GET /agent-card.json:404"),
        description=(
            "Auto-triage harmless 400/404 probes from known external directory & compliance "
            "scanners (`AgentServiceRanking`, `agent-tools.cloud`, `AXON-Scout`) so they do not wake Antigravity."
        ),
        guardrails="Only suppresses when evidence matches known scanner UAs and status is 400/404.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_ollama_warm_ram",
        tier="L1_AUTO",
        title="Ollama Tier-1 Warm-RAM Re-Load",
        fingerprint_prefixes=("ollama_evicted_from_ram",),
        description="Re-warm `qwen2.5:3b` in RAM (`keep_alive: -1`) and verify presence in `/api/ps`.",
        guardrails="Never downloads new models or modifies Ollama systemd unit.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_worker_unfreeze_verified",
        tier="L2_AUTO",
        title="Frozen Swarm Worker Recovery (Post-Ollama Health Probe)",
        fingerprint_prefixes=("worker_circuit_breaker_tripped",),
        description=(
            "Verify local Ollama is responsive and check that worker is `frozen` (not `bankrupt`), "
            "then reset `status='active'` and `consecutive_error_count=0` in `finance/ledger.db`."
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
        title="Caddy Reverse Proxy Validate & Graceful Reload",
        fingerprint_prefixes=("external_https_unreachable",),
        description=(
            "When local `127.0.0.1:8000/health` is 200 OK but HTTPS fails, run `caddy validate` "
            "and `systemctl reload caddy` (or restart if inactive), then verify HTTPS 200 OK."
        ),
        guardrails="Never modifies `/etc/caddy/Caddyfile`; escalates L3 if `caddy validate` fails.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_sqlite_wal_checkpoint",
        tier="L2_AUTO",
        title="SQLite WAL Online Truncation Checkpoint",
        fingerprint_prefixes=("wal_or_disk_pressure",),
        description="Run safe online `PRAGMA wal_checkpoint(TRUNCATE)` on `finance/ledger.db` to reclaim WAL growth.",
        guardrails="Read/checkpoint safe only; never deletes database rows or backups.",
    ),
    RepairPlaybookSpec(
        playbook_id="kb_l3_code_or_500_bug",
        tier="L3_ESCALATE",
        title="Application HTTP 500 / Python Traceback Escalation",
        fingerprint_prefixes=("caddy_error:",),
        description="Collect recent service tracebacks and `/health` snapshot; escalate directly to Antigravity for code patch.",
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


class AutonomousRepairAgent:
    """Executes safe, verified L1/L2 repairs and escalates out-of-scope or flapping issues to Antigravity (L3)."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        local_base_url: str = "http://127.0.0.1:8000",
        public_base_url: str = "https://ai-agentz.com",
        ollama_base_url: str = "http://127.0.0.1:11434",
        ollama_model: str = "qwen2.5:3b",
        service_name: str = "x402-extract-mcp.service",
        caddy_service_name: str = "caddy.service",
        cooldown_window_seconds: int = DEFAULT_REPAIR_COOLDOWN_WINDOW_SECONDS,
        max_repairs_per_window: int = DEFAULT_MAX_REPAIRS_PER_WINDOW,
        cmd_runner: Callable[..., tuple[int, str, str]] | None = None,
        http_client: httpx.Client | None = None,
        dry_run: bool = False,
    ) -> None:
        self.db_path = Path(db_path)
        self.local_base_url = local_base_url.rstrip("/")
        self.public_base_url = public_base_url.rstrip("/")
        self.ollama_base_url = ollama_base_url.rstrip("/")
        self.ollama_model = ollama_model
        self.service_name = service_name
        self.caddy_service_name = caddy_service_name
        self.cooldown_window_seconds = max(60, int(cooldown_window_seconds))
        self.max_repairs_per_window = max(1, int(max_repairs_per_window))
        self._run_cmd = cmd_runner or _default_run_cmd
        self._http_client = http_client
        self.dry_run = dry_run

    @staticmethod
    def list_knowledge_base() -> list[dict[str, Any]]:
        return [spec.as_dict() for spec in REPAIR_KNOWLEDGE_BASE]

    def _within_repair_budget(
        self,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        now: int,
    ) -> tuple[bool, int]:
        cutoff = now - self.cooldown_window_seconds
        recent = [int(t) for t in (repair_history.get(fingerprint) or []) if int(t) >= cutoff]
        repair_history[fingerprint] = recent
        return len(recent) < self.max_repairs_per_window, len(recent)

    def _record_repair_attempt(
        self,
        fingerprint: str,
        repair_history: dict[str, list[int]],
        now: int,
    ) -> None:
        cutoff = now - self.cooldown_window_seconds
        recent = [int(t) for t in (repair_history.get(fingerprint) or []) if int(t) >= cutoff]
        recent.append(now)
        repair_history[fingerprint] = recent[-10:]

    def _probe_local_health(self, client: httpx.Client) -> tuple[bool, dict[str, Any]]:
        try:
            resp = client.get(f"{self.local_base_url}/health", timeout=6.0)
            if resp.status_code == 200:
                body = resp.json()
                return bool(body.get("status") == "ok"), body if isinstance(body, dict) else {}
            return False, {"http_status": resp.status_code}
        except Exception as exc:
            return False, {"error": f"{type(exc).__name__}: {exc}"}

    def _probe_ollama_ready(self, client: httpx.Client) -> bool:
        try:
            resp = client.get(f"{self.ollama_base_url}/api/tags", timeout=5.0)
            return resp.status_code == 200
        except Exception:
            return False

    def _collect_diagnostic_bundle(
        self,
        client: httpx.Client,
        *,
        fingerprint: str,
        reason: str,
    ) -> dict[str, Any]:
        """Collect compact, secret-redacted diagnostics for Antigravity L3 triage."""
        health_ok, health_data = self._probe_local_health(client)
        rc_svc, out_svc, err_svc = self._run_cmd(
            ["systemctl", "is-active", self.service_name], timeout=5.0
        )
        rc_log, out_log, err_log = self._run_cmd(
            [
                "journalctl",
                "-u",
                self.service_name,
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
        return {
            "collected_at": int(time.time()),
            "fingerprint": fingerprint,
            "escalation_reason": redact_secrets(reason)[:300],
            "local_health_ok": health_ok,
            "local_health_summary": {
                "status": health_data.get("status"),
                "solana_enabled": health_data.get("solana_enabled"),
                "audit_receipt_enabled": health_data.get("audit_receipt_enabled"),
                "facilitator_mode": health_data.get("facilitator_mode"),
            },
            "service_active": (out_svc.strip() if rc_svc == 0 else f"inactive:{(out_svc or err_svc).strip()}"),
            "recent_error_lines": recent_err_lines,
        }

    def _service_restarted_recently(self, now: int, within_seconds: int = 900) -> bool:
        rc_up, out_up, _ = self._run_cmd(
            ["systemctl", "show", self.service_name, "-p", "ActiveEnterTimestamp", "--value"],
            timeout=4.0,
        )
        if rc_up == 0 and out_up.strip():
            rc_d, out_d, _ = self._run_cmd(["date", "-d", out_up.strip(), "+%s"], timeout=4.0)
            if rc_d == 0 and out_d.strip().isdigit():
                age = now - int(out_d.strip())
                return 0 <= age <= within_seconds
        return False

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
        # Extract status code from `caddy_error:<METHOD> <PATH>:<STATUS>`
        parts = fingerprint.rsplit(":", 1)
        status_code = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 0

        # 1. HTTP 500 -> NEVER mask with restart; escalate L3_ANTIGRAVITY with tracebacks
        if status_code == 500:
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason="Application HTTP 500 requires code-level root cause analysis by Antigravity.",
            )
            return RepairDecision(
                playbook_id="kb_l3_code_or_500_bug",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Escalated HTTP 500 to Antigravity with redacted service tracebacks.",
                repair_log=["Classified HTTP 500 as L3 code-level incident; collected diagnostic bundle."],
                diagnostic_bundle=bundle,
            )

        # 2. Benign known scanner 400/404 noise -> L1 auto-triage
        if status_code in (400, 404) and any(tok in ev_lower for tok in _BENIGN_SCANNER_UA_TOKENS):
            if any(
                p in fingerprint
                for p in ("POST /:404", "POST /a2a:400", "GET /agent-card.json:404", "GET /a2a/tasks")
            ):
                return RepairDecision(
                    playbook_id="kb_benign_external_scanner_4xx",
                    tier="L1_AUTO",
                    outcome="suppressed_benign",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note="Auto-triaged benign external directory/compliance scanner probe (400/404).",
                    repair_log=[f"Matched benign external scanner signature on `{fingerprint}`; suppressed noise."],
                )

        # 2b. Low-volume (<5x) unpaid HTTP 400/404 probes, or unpaid root-path GET /:404 web scanner bursts
        #     while /health is 200 OK -> L1 auto-triage.
        #     (Paid 4xx, >=5x API/MCP/A2A spikes, 403/429, 500s, or degraded /health still escalate to L3_ANTIGRAVITY.)
        if status_code in (400, 404) and "paid_attempt=false" in ev_lower:
            m_cnt = re.search(r"recorded\s+(\d+)\s+response", ev_lower)
            err_count = int(m_cnt.group(1)) if m_cnt else 1
            is_root_get_404 = status_code == 404 and fingerprint.endswith(":GET /:404")
            if err_count < 5 or is_root_get_404:
                health_ok, _ = self._probe_local_health(client)
                if health_ok:
                    kind_label = (
                        "unpaid root-path HTTP 404 scanner burst"
                        if is_root_get_404 and err_count >= 5
                        else f"low-volume unpaid HTTP {status_code} probe"
                    )
                    return RepairDecision(
                        playbook_id="kb_benign_external_scanner_4xx",
                        tier="L1_AUTO",
                        outcome="suppressed_benign",
                        auto_fixed=True,
                        escalation_level="NONE",
                        resolution_note=(
                            f"Auto-triaged {kind_label} ({err_count}x in 12m); "
                            "local `/health` verified 200 OK."
                        ),
                        repair_log=[
                            f"Verified paid_attempt=False, status={status_code}, count={err_count}, root_404={is_root_get_404}, and `/health` 200 OK on `{fingerprint}`.",
                            "Auto-resolved without L3 escalation (paid errors, 500s, and >=5x API/MCP/A2A spikes still escalate).",
                        ],
                    )

        # 3. Upstream 502/503/504 -> check if transient restart blip or genuinely down
        if status_code in (502, 503, 504):
            log: list[str] = []
            health_ok, health_info = self._probe_local_health(client)
            if health_ok:
                restarted_recently = self._service_restarted_recently(now, within_seconds=900)
                if restarted_recently:
                    log.append("Local `/health` is 200 OK and service restarted within 15m (transient deploy blip).")
                    return RepairDecision(
                        playbook_id="kb_transient_restart_or_upstream_5xx",
                        tier="L1_AUTO",
                        outcome="suppressed_benign",
                        auto_fixed=True,
                        escalation_level="NONE",
                        resolution_note="Auto-resolved transient 502/503 during planned service restart; `/health` verified 200 OK.",
                        repair_log=log,
                    )
                log.append("Local `/health` is currently 200 OK; 502/503 was brief transient spike.")
                return RepairDecision(
                    playbook_id="kb_transient_restart_or_upstream_5xx",
                    tier="L1_AUTO",
                    outcome="resolved",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note="Verified local `/health` is 200 OK after transient upstream 502/503.",
                    repair_log=log,
                )

            # Local /health is NOT ok -> attempt bounded restart
            allowed, recent_cnt = self._within_repair_budget(fingerprint, repair_history, now)
            if not allowed:
                bundle = self._collect_diagnostic_bundle(
                    client,
                    fingerprint=fingerprint,
                    reason=f"Flapping guard tripped: {recent_cnt} auto-restarts in 6h window.",
                )
                return RepairDecision(
                    playbook_id="kb_transient_restart_or_upstream_5xx",
                    tier="L3_ESCALATE",
                    outcome="escalated_l3",
                    auto_fixed=False,
                    escalation_level="L3_ANTIGRAVITY",
                    resolution_note=f"Escalated to Antigravity: service flapping ({recent_cnt} restarts in 6h).",
                    repair_log=[f"Circuit breaker tripped ({recent_cnt}/{self.max_repairs_per_window} repairs in 6h)."],
                    diagnostic_bundle=bundle,
                )

            log.append(f"Local `/health` failed ({health_info}); restarting `{self.service_name}`.")
            if not self.dry_run:
                self._record_repair_attempt(fingerprint, repair_history, now)
                rc, _, err = self._run_cmd(["systemctl", "restart", self.service_name], timeout=20.0)
                if rc != 0:
                    log.append(f"`systemctl restart` failed (rc={rc}): {redact_secrets(err)[:160]}")
                else:
                    time.sleep(0.1 if "PYTEST_CURRENT_TEST" in os.environ else 2.5)
                    ok_after, info_after = self._probe_local_health(client)
                    if ok_after:
                        log.append("Post-restart `/health` verified 200 OK.")
                        return RepairDecision(
                            playbook_id="kb_transient_restart_or_upstream_5xx",
                            tier="L1_AUTO",
                            outcome="resolved",
                            auto_fixed=True,
                            escalation_level="NONE",
                            resolution_note=f"Autonomously restarted `{self.service_name}` and verified `/health` 200 OK.",
                            repair_log=log,
                        )
                    log.append(f"Post-restart `/health` still failing: {info_after}")

            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason="Autonomous service restart failed post-repair health verification.",
            )
            return RepairDecision(
                playbook_id="kb_transient_restart_or_upstream_5xx",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Auto-restart did not restore `/health`; escalated to Antigravity.",
                repair_log=log,
                diagnostic_bundle=bundle,
            )

        # Other recurring 4xx (e.g. real buyer SDK protocol mismatch) -> escalate L3_ANTIGRAVITY
        bundle = self._collect_diagnostic_bundle(
            client,
            fingerprint=fingerprint,
            reason=f"Unhandled HTTP {status_code} cluster requires protocol/code triage.",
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
            bundle = self._collect_diagnostic_bundle(
                client,
                fingerprint=fingerprint,
                reason="Worker frozen and local Ollama `/api/tags` is unreachable.",
            )
            return RepairDecision(
                playbook_id="kb_worker_unfreeze_verified",
                tier="L3_ESCALATE",
                outcome="escalated_l3",
                auto_fixed=False,
                escalation_level="L3_ANTIGRAVITY",
                resolution_note="Cannot safely unfreeze worker while Ollama is unreachable; escalated to Antigravity.",
                repair_log=["Ollama `/api/tags` probe failed; refusing to unfreeze worker."],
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
        allowed, recent_cnt = self._within_repair_budget(fingerprint, repair_history, now)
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
            self._record_repair_attempt(fingerprint, repair_history, now)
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
                reason="WAL checkpoint repair budget exhausted in 1h window.",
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
        self._record_repair_attempt(fingerprint, repair_history, now)
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            try:
                conn.execute("PRAGMA busy_timeout = 15000;")
                res = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
            finally:
                conn.close()
            if res is not None and int(res[0]) == 0:
                return RepairDecision(
                    playbook_id="kb_sqlite_wal_checkpoint",
                    tier="L2_AUTO",
                    outcome="resolved",
                    auto_fixed=True,
                    escalation_level="NONE",
                    resolution_note=f"Executed online SQLite WAL truncate checkpoint (result={res}).",
                    repair_log=[f"PRAGMA wal_checkpoint(TRUNCATE) completed cleanly: {res}"],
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
                repair_log=[f"PRAGMA wal_checkpoint(TRUNCATE) returned busy={res[0] if res else 'none'}: {res}"],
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
                repair_log=[f"WAL checkpoint error: {exc}"],
                diagnostic_bundle=bundle,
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
        """Match an incident against the Knowledge Base, execute safe L1/L2 repair, or escalate L3."""
        ts = int(now if now is not None else time.time())
        fp = (fingerprint or "").strip()

        # Opportunities are never "repaired" (they surface to operator/Antigravity)
        if kind == "OPPORTUNITY":
            return RepairDecision(
                playbook_id="none",
                tier="L1_AUTO",
                outcome="not_applicable",
            )

        owns_client = self._http_client is None
        client = self._http_client or httpx.Client(timeout=10.0)
        try:
            if fp.startswith("caddy_http_error:") or fp.startswith("caddy_error:"):
                return self._handle_caddy_error(
                    fingerprint=fp,
                    evidence=evidence,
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

            if fp == "wal_or_disk_pressure":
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
        finally:
            if owns_client:
                client.close()
