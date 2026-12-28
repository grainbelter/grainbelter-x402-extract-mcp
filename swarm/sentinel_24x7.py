"""24/7 Empirical Traffic, Funnel, Warm-RAM, Marketplace & Opportunity Sentinel.

Eliminates the blind spots of synthetic `/health`-only monitoring by continuously
auditing live production reality every 10 minutes on the VPS (Layer 1) and merging
out-of-band black-box probes & GPU/LLM market opportunity reports from 24/7 Google
Colab (Layer 2) into a unified persistent queue (`finance/sentinel_queue.json`) that
both triggers deduplicated instant alert emails and wakes Antigravity on its 24/7
scheduled trigger (Layer 3).

What Layer 1 checks every 10 minutes (zero AI token burn):
  1. Empirical Caddy Access-Log Forensics (`journalctl -u caddy.service`):
     - Real client HTTP 400/401/403/405/429/5xx rejections on `/mcp`, `/api/v1/*`,
       `/a2a*`, and `/.well-known/*` (ignoring random internet path scanners).
     - Slow requests (`>= 8.0s`) before 30s buyer `ReadTimeout`s happen.
     - High-intent unconverted external buyers (`>= 4` HTTP 402 quotes with 0 paid
       conversions in window).
  2. Ollama Warm-in-RAM Enforcement (`GET /api/ps`):
     - Verifies `OLLAMA_MODEL` (`qwen2.5:3b`) is resident in RAM (not merely on disk
       in `/api/tags`), automatically pre-warming it with `keep_alive=-1` if evicted.
  3. Ledger Revenue, Worker Health & Unmet Demand Opportunities (`SwarmLedger`):
     - Alerts on every new organic third-party USDC settlement (`OPPORTUNITY`).
     - Alerts on new or growing unmet MCP/A2A tool requests (`demand_signals`).
     - Alerts immediately on frozen or bankrupt workers (`CRITICAL PROBLEM`).
  4. Multi-Marketplace & Dual-Facilitator Live Audit (every 30m cached):
     - Coinbase CDP Facilitator `/supported` (`EdDSA`/`ES256` JWT) + CDP Bazaar `32/32`.
     - PayAI Bazaar `16/16` MCP listing status.
     - Checks external 24/7 Google Colab sentinel heartbeat freshness (when active).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import pwd
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from html import escape as _esc
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from finance.ledger import SwarmLedger  # noqa: E402
from scripts.publish_discovery import (  # noqa: E402
    check_cdp_bazaar_status,
    check_payai_bazaar_status,
    probe_cdp_supported,
)
from scripts.send_morning_briefing_email import dispatch_briefing_email  # noqa: E402
from server.x402_middleware import X402Config, build_full_pricing_registry  # noqa: E402
from swarm.repair_agent import AutonomousRepairAgent  # noqa: E402

DEFAULT_ALERT_COOLDOWN_SECONDS = 14_400  # 4h dedup cooldown per fingerprint
DEFAULT_MARKETPLACE_AUDIT_INTERVAL_SECONDS = 1_800  # 30m marketplace catalog check
DEFAULT_SLOW_REQUEST_SECONDS = 20.0
DEFAULT_BRIDGE_SLOW_REQUEST_SECONDS = 300.0  # /bridge/mcp synchronous cross-agent handoffs legitimately run 20-120s
DEFAULT_COLAB_STALE_SECONDS = 2_700  # 45m stale threshold once Colab sentinel connects
DEFAULT_GHA_STALE_SECONDS = 43_200  # 12h stale threshold for GitHub Actions public-repo cron jitter
DEFAULT_DISK_WARN_PCT = 80.0
DEFAULT_TLS_WARN_DAYS = 14
MAX_RETAINED_EVENTS = 200

_MONITORED_PATH_PREFIXES = (
    "/mcp",
    "/api/v1",
    "/a2a",
    "/.well-known/x402",
    "/.well-known/paycheck.json",
    "/.well-known/mcp",
    "/.well-known/agent",
    "/.well-known/openapi.json",
    "/.well-known/glama.json",
    "/openapi.json",
    "/llms.txt",
    "/agents.json",
    "/health",
)

_BRIDGE_MONITORED_PATH_PREFIXES = (
    "/bridge/mcp",
    "/bridge/health",
    "/.well-known/oauth-",
    "/authorize",
    "/oauth/",
    "/token",
    "/register",
    "/revoke",
    "/health",
)

_CRITICAL_SYSTEMD_UNITS = (
    "x402-extract-mcp.service",
    "agy-bridge-mcp.service",
    "caddy.service",
    "ollama.service",
    "x402-watchdog.timer",
    "x402-sentinel.timer",
)

_SYNTHETIC_UA_TOKENS = (
    "x402-watchdog",
    "x402-colab-sentinel",
    "lumiere-paycheck-prober",
    "x402-list-monitor",
    "x402-observer",
    "x402-router-crawler",
    "x402-discovery-probe",
    "x402-first-sight",
    "payai-bazaar",
    "mcpbeat/",
    "sentineloracle/",
    "agentic-router/",
    "coinbasebazaardiscovery",
    "mirendilbot",
    "x402station/",
    "uptime-probe",
    "carbonmonitor",
    "agora402-sondeo",
    "alalanet-prober",
    "settledprobe",
    "lapwingresearch",
    "blockchainiq",
    "x402watch",
    "agent402-probe",
    "toolvetprobe",
    "x402-service-finder-probe",
    "frames-ag-catalog-bot",
    "x402-doctor-trust-scan",
    "kertivostatus",
    "bxzxxr-archive",
    "vet402-observatory",
    "x402trust/",
    "apistrust/",
    "agents-trust-probe",
    "toolassay",
    "api-hub-observer",
    "paidbybotsprobe",
    "x402apis-probe",
    "x402-census",
    "x402 census",
    "solana-endpoint-record",
    "ocean_observer",
    "agentvalcon-collector",
    "agent-trust-collector",
    "valid8-probe",
    "vokkobot",
    "younanix-x402-benchmark",
    "sovereignbench-ai",
    "market402probe",
    "fiderail-livenessprobe",
    "phoenix402-radar",
)

# Self-declared unpaid bots, uptime monitors, crawlers, and directory indexers.
# Intentionally excludes normal buyer SDK UAs (httpx, curl, node, @x402/fetch, CustomAgent).
_SELF_DECLARED_UNPAID_UA_PHRASES = (
    "never pays",
    "never-pays",
    "no payment is made",
    "no payment attached",
    "no payments",
    "verification probe",
    "livenessprobe",
    "health check",
    "unpaid",
    "list-only",
    "never calls tools",
    "read-only",
    "uptime",
    "observatory",
    "crawler",
    "spider",
    "trust-scan",
    "trust-probe",
    "monitor",
    "scanner",
    "prober",
    "catalog-bot",
    "directory-bot",
    "status/",
    "check/",
    "healthcheck",
    "/bot",
    "ispettore",
    "x402-collector",
    "bazaar",
    "catalog",
)


def _is_synthetic_or_unpaid_scanner_ua(ua: str) -> bool:
    """Return True for internal probes and self-declared unpaid x402 directory/uptime monitors."""
    ua_lower = (ua or "").strip().lower()
    if not ua_lower or ua_lower == "unknown":
        return True
    if any(tok in ua_lower for tok in _SYNTHETIC_UA_TOKENS):
        return True
    if any(phrase in ua_lower for phrase in _SELF_DECLARED_UNPAID_UA_PHRASES):
        return True
    return False


def _chown_x402swarm_if_root(path: Path) -> None:
    if os.geteuid() != 0:
        return
    try:
        pw = pwd.getpwnam("x402swarm")
        os.chown(path, pw.pw_uid, pw.pw_gid)
    except (KeyError, OSError):
        pass


def _atomic_write_json(path: Path, payload: dict[str, Any], mode: int = 0o660) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    _chown_x402swarm_if_root(tmp)
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(str(tmp), str(path))


@dataclass
class SentinelEvent:
    """Actionable problem, issue, or revenue/product opportunity."""

    fingerprint: str
    kind: str  # "PROBLEM" | "ISSUE" | "OPPORTUNITY"
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "INFO"
    source: str  # "vps_sentinel" | "colab_24x7"
    title: str
    evidence: str
    recommended_action: str
    auto_fixed: bool = False
    created_at: int = 0
    updated_at: int = 0
    event_id: str = ""
    status: str = "open"  # "open" | "acknowledged"
    acknowledged_at: int | None = None
    resolution_note: str | None = None
    escalation_level: str = "NONE"  # "NONE" | "L3_ANTIGRAVITY"
    repair_playbook: str | None = None
    repair_log: list[str] = field(default_factory=list)
    diagnostic_bundle: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        ts = self.created_at or int(time.time())
        out: dict[str, Any] = {
            "event_id": self.event_id or f"evt-{uuid.uuid4().hex[:12]}",
            "fingerprint": self.fingerprint,
            "kind": self.kind,
            "severity": self.severity,
            "source": self.source,
            "title": self.title,
            "evidence": self.evidence,
            "recommended_action": self.recommended_action,
            "auto_fixed": self.auto_fixed,
            "created_at": ts,
            "updated_at": self.updated_at or ts,
            "status": self.status,
            "acknowledged_at": self.acknowledged_at,
            "resolution_note": self.resolution_note,
            "escalation_level": self.escalation_level,
        }
        if self.repair_playbook:
            out["repair_playbook"] = self.repair_playbook
        if self.repair_log:
            out["repair_log"] = list(self.repair_log)
        if self.diagnostic_bundle is not None:
            out["diagnostic_bundle"] = self.diagnostic_bundle
        return out


class SentinelQueueStore:
    """File-backed unified queue shared by VPS Sentinel, External Black-Box Sentinel, and Antigravity (flock-serialized)."""

    def __init__(self, queue_path: str | Path) -> None:
        self.queue_path = Path(queue_path)

    @contextlib.contextmanager
    def _lock(self) -> Iterator[None]:
        lock_path = self.queue_path.with_suffix(".lock")
        try:
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o660)
            _chown_x402swarm_if_root(lock_path)
            try:
                os.chmod(lock_path, 0o660)
            except OSError:
                pass
        except OSError:
            yield
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def load(self) -> dict[str, Any]:
        if not self.queue_path.is_file():
            return {
                "updated_at": 0,
                "events": [],
                "colab_heartbeat": None,
                "latest_scan_summary": None,
                "last_notified_by_fingerprint": {},
            }
        try:
            data = json.loads(self.queue_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("events", [])
                data.setdefault("colab_heartbeat", None)
                data.setdefault("latest_scan_summary", None)
                data.setdefault("last_notified_by_fingerprint", {})
                return data
        except Exception:
            pass
        return {
            "updated_at": 0,
            "events": [],
            "colab_heartbeat": None,
            "latest_scan_summary": None,
            "last_notified_by_fingerprint": {},
        }

    def save(self, data: dict[str, Any]) -> None:
        events = list(data.get("events") or [])
        if len(events) > MAX_RETAINED_EVENTS:
            open_evts = [e for e in events if e.get("status") == "open"]
            ack_evts = [e for e in events if e.get("status") != "open"]
            keep_ack = max(0, MAX_RETAINED_EVENTS - len(open_evts))
            events = (open_evts + ack_evts[-keep_ack:])[-MAX_RETAINED_EVENTS:]
        data["events"] = events
        _atomic_write_json(self.queue_path, data)

    def _merge_events_unlocked(
        self,
        data: dict[str, Any],
        incoming: list[SentinelEvent],
        *,
        ts: int,
        cooldown_seconds: int,
    ) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = list(data.get("events") or [])
        last_notified: dict[str, int] = {
            str(k): int(v)
            for k, v in (data.get("last_notified_by_fingerprint") or {}).items()
            if isinstance(v, (int, float))
        }

        open_by_fp: dict[str, dict[str, Any]] = {
            str(e.get("fingerprint")): e
            for e in events
            if isinstance(e, dict) and e.get("status") == "open" and e.get("fingerprint")
        }

        notifiable: list[dict[str, Any]] = []
        severity_rank = {"INFO": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

        for ev in incoming:
            fp = ev.fingerprint.strip()
            if not fp:
                continue
            if ev.status != "open":
                ev.created_at = ev.created_at or ts
                ev.updated_at = ts
                ev.acknowledged_at = ev.acknowledged_at or ts
                events.append(ev.as_dict())
                continue
            existing = open_by_fp.get(fp)
            prev_sent_at = last_notified.get(fp, 0)
            cooldown_expired = (ts - prev_sent_at) >= cooldown_seconds

            if existing is not None:
                old_sev = str(existing.get("severity", "INFO")).upper()
                new_sev = ev.severity.upper()
                escalated = severity_rank.get(new_sev, 0) > severity_rank.get(old_sev, 0)
                existing["updated_at"] = ts
                existing["evidence"] = ev.evidence
                existing["recommended_action"] = ev.recommended_action
                existing["title"] = ev.title
                if ev.escalation_level != "NONE":
                    existing["escalation_level"] = ev.escalation_level
                if ev.repair_playbook:
                    existing["repair_playbook"] = ev.repair_playbook
                if ev.repair_log:
                    existing["repair_log"] = list(ev.repair_log)
                if ev.diagnostic_bundle is not None:
                    existing["diagnostic_bundle"] = ev.diagnostic_bundle
                if ev.resolution_note:
                    existing["resolution_note"] = ev.resolution_note
                if escalated:
                    existing["severity"] = new_sev
                if escalated or cooldown_expired:
                    notifiable.append(existing)
                    last_notified[fp] = ts
            else:
                ev.created_at = ev.created_at or ts
                ev.updated_at = ts
                rec = ev.as_dict()
                events.append(rec)
                open_by_fp[fp] = rec
                if cooldown_expired:
                    notifiable.append(rec)
                    last_notified[fp] = ts

        data["events"] = events
        data["last_notified_by_fingerprint"] = last_notified
        data["updated_at"] = ts
        return notifiable

    def upsert_events(
        self,
        incoming: list[SentinelEvent],
        *,
        now: int | None = None,
        cooldown_seconds: int = DEFAULT_ALERT_COOLDOWN_SECONDS,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Merge events by fingerprint under flock; return `(queue_data, newly_notifiable_events)`."""
        ts = int(now if now is not None else time.time())
        with self._lock():
            data = self.load()
            notifiable = self._merge_events_unlocked(
                data, incoming, ts=ts, cooldown_seconds=cooldown_seconds
            )
            self.save(data)
            return data, notifiable

    def commit_scan_results(
        self,
        incoming: list[SentinelEvent],
        *,
        ext_updates: dict[str, dict[str, Any]],
        scan_summary: dict[str, Any],
        now: int | None = None,
        cooldown_seconds: int = DEFAULT_ALERT_COOLDOWN_SECONDS,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Atomically reload fresh queue under flock, apply external-event repair updates, merge findings, and save without clobbering concurrent ingests/ACKs."""
        ts = int(now if now is not None else time.time())
        with self._lock():
            data = self.load()
            last_notified: dict[str, int] = {
                str(k): int(v)
                for k, v in (data.get("last_notified_by_fingerprint") or {}).items()
                if isinstance(v, (int, float))
            }
            extra_notifiable: list[dict[str, Any]] = []
            if ext_updates:
                for ev in data.get("events", []):
                    if not isinstance(ev, dict) or ev.get("status") != "open":
                        continue
                    eid = str(ev.get("event_id") or "")
                    patch = ext_updates.get(eid)
                    if not patch:
                        continue
                    was_l3 = ev.get("escalation_level") == "L3_ANTIGRAVITY"
                    ev.update(patch)
                    if (
                        not was_l3
                        and ev.get("status") == "open"
                        and ev.get("escalation_level") == "L3_ANTIGRAVITY"
                    ):
                        fp = str(ev.get("fingerprint") or "")
                        prev_sent = last_notified.get(fp, 0)
                        if (ts - prev_sent) >= cooldown_seconds:
                            extra_notifiable.append(ev)
                            last_notified[fp] = ts
                data["last_notified_by_fingerprint"] = last_notified

            notifiable = self._merge_events_unlocked(
                data, incoming, ts=ts, cooldown_seconds=cooldown_seconds
            )
            seen_ids = {str(e.get("event_id") or "") for e in notifiable}
            for ex in extra_notifiable:
                if str(ex.get("event_id") or "") not in seen_ids:
                    notifiable.append(ex)
            data["latest_scan_summary"] = scan_summary
            data["updated_at"] = ts
            self.save(data)
            return data, notifiable

    def ingest_external_report(
        self,
        payload: dict[str, Any],
        *,
        now: int | None = None,
        cooldown_seconds: int = DEFAULT_ALERT_COOLDOWN_SECONDS,
    ) -> dict[str, Any]:
        """Ingest a 24/7 external sentinel heartbeat and optional problem/opportunity events under flock."""
        ts = int(now if now is not None else time.time())
        raw_events = payload.get("events") if isinstance(payload.get("events"), list) else []
        parsed_events: list[SentinelEvent] = []
        for item in raw_events[:25]:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "").strip()[:200]
            if not title:
                continue
            kind = str(item.get("kind") or "ISSUE").strip().upper()
            if kind not in ("PROBLEM", "ISSUE", "OPPORTUNITY"):
                kind = "ISSUE"
            sev = str(item.get("severity") or "MEDIUM").strip().upper()
            if sev not in ("CRITICAL", "HIGH", "MEDIUM", "INFO"):
                sev = "MEDIUM"
            fp = str(item.get("fingerprint") or "").strip()[:120]
            if not fp:
                fp = "colab:" + hashlib.sha256(f"{kind}:{title}".encode("utf-8")).hexdigest()[:16]
            parsed_events.append(
                SentinelEvent(
                    fingerprint=fp,
                    kind=kind,
                    severity=sev,
                    source=str(item.get("source") or "colab_24x7").strip()[:40],
                    title=title,
                    evidence=str(item.get("evidence") or "Reported by external 24/7 Sentinel.")[:1500],
                    recommended_action=str(
                        item.get("recommended_action") or "Inspect finding in Antigravity 24/7 sentinel queue."
                    )[:800],
                    auto_fixed=bool(item.get("auto_fixed", False)),
                    created_at=ts,
                )
            )

        with self._lock():
            data = self.load()
            notifiable = self._merge_events_unlocked(
                data, parsed_events, ts=ts, cooldown_seconds=cooldown_seconds
            )
            hb = payload.get("heartbeat")
            if isinstance(hb, dict):
                try:
                    lat_ms = float(hb.get("external_latency_ms", 0.0) or 0.0)
                except (TypeError, ValueError):
                    lat_ms = 0.0
                try:
                    checks_n = int(hb.get("checks_completed", 0) or 0)
                except (TypeError, ValueError):
                    checks_n = 0
                bridge_lat_raw = hb.get("bridge_latency_ms")
                try:
                    bridge_lat_ms = float(bridge_lat_raw) if bridge_lat_raw is not None else None
                except (TypeError, ValueError):
                    bridge_lat_ms = None
                hb_rec: dict[str, Any] = {
                    "last_seen_at": ts,
                    "runtime_tier": str(hb.get("runtime_tier") or "cpu")[:32],
                    "ollama_model": str(hb.get("ollama_model") or "none")[:64],
                    "external_e2e_ok": bool(hb.get("external_e2e_ok", True)),
                    "external_latency_ms": lat_ms,
                    "cdp_indexed_count": hb.get("cdp_indexed_count"),
                    "payai_indexed_count": hb.get("payai_indexed_count"),
                    "checks_completed": checks_n,
                    "notes": str(hb.get("notes") or "")[:300],
                }
                if "bridge_e2e_ok" in hb:
                    hb_rec["bridge_e2e_ok"] = bool(hb.get("bridge_e2e_ok"))
                if bridge_lat_ms is not None:
                    hb_rec["bridge_latency_ms"] = bridge_lat_ms
                data["colab_heartbeat"] = hb_rec
                data["updated_at"] = ts
            self.save(data)

        open_events = [e for e in data.get("events", []) if e.get("status") == "open"]
        return {
            "accepted": True,
            "ingested_events": len(parsed_events),
            "newly_notifiable": len(notifiable),
            "notifiable_events": notifiable,
            "open_events_total": len(open_events),
            "colab_heartbeat": data.get("colab_heartbeat"),
        }

    def acknowledge(
        self,
        *,
        fingerprints: list[str] | None = None,
        event_ids: list[str] | None = None,
        acknowledge_all: bool = False,
        note: str = "",
        now: int | None = None,
    ) -> int:
        ts = int(now if now is not None else time.time())
        fp_set = {f.strip() for f in (fingerprints or []) if f and f.strip()}
        id_set = {i.strip() for i in (event_ids or []) if i and i.strip()}
        with self._lock():
            data = self.load()
            acked = 0
            for ev in data.get("events", []):
                if not isinstance(ev, dict) or ev.get("status") != "open":
                    continue
                if (
                    acknowledge_all
                    or str(ev.get("fingerprint") or "") in fp_set
                    or str(ev.get("event_id") or "") in id_set
                ):
                    ev["status"] = "acknowledged"
                    ev["acknowledged_at"] = ts
                    ev["updated_at"] = ts
                    if note:
                        ev["resolution_note"] = note[:500]
                    acked += 1
            if acked > 0:
                data["updated_at"] = ts
                self.save(data)
            return acked

    def snapshot(self) -> dict[str, Any]:
        data = self.load()
        events = [e for e in data.get("events", []) if isinstance(e, dict)]
        open_events = [e for e in events if e.get("status") == "open"]
        return {
            "updated_at": data.get("updated_at", 0),
            "open_count": len(open_events),
            "open_problems": [e for e in open_events if e.get("kind") == "PROBLEM"],
            "open_issues": [e for e in open_events if e.get("kind") == "ISSUE"],
            "open_opportunities": [e for e in open_events if e.get("kind") == "OPPORTUNITY"],
            "l3_escalations": [
                e for e in open_events if e.get("escalation_level") == "L3_ANTIGRAVITY"
            ],
            "recent_auto_repairs": [e for e in events if e.get("auto_fixed") is True][-10:],
            "recent_acknowledged": [e for e in events if e.get("status") != "open"][-10:],
            "colab_heartbeat": data.get("colab_heartbeat"),
            "latest_scan_summary": data.get("latest_scan_summary"),
        }


def analyze_caddy_json_logs(
    lines: list[str],
    *,
    slow_threshold_seconds: float = DEFAULT_SLOW_REQUEST_SECONDS,
    bridge_slow_threshold_seconds: float = DEFAULT_BRIDGE_SLOW_REQUEST_SECONDS,
) -> dict[str, Any]:
    """Extract empirical error clusters, latency spikes, and conversion funnel metrics from Caddy JSON logs across both ai-agentz.com and mcpmultitool.com."""
    monitored_requests = 0
    bridge_requests = 0
    quotes_402_by_ua: dict[str, int] = {}
    quotes_402_by_uri: dict[str, int] = {}
    paid_attempts = 0
    settled_200_paid = 0
    error_buckets: dict[tuple[str, int], dict[str, Any]] = {}
    slow_requests: list[dict[str, Any]] = []

    for raw in lines:
        stripped = raw.strip()
        if not stripped.startswith("{"):
            continue
        try:
            rec = json.loads(stripped)
        except Exception:
            continue
        req = rec.get("request")
        if not isinstance(req, dict):
            continue
        raw_uri = str(req.get("uri") or "")
        path = raw_uri.split("?", 1)[0]
        host = str(req.get("host") or "").strip().lower().split(":")[0]
        is_bridge_host = host == "mcpmultitool.com" or path.startswith("/bridge/")

        if is_bridge_host:
            if not path.startswith(_BRIDGE_MONITORED_PATH_PREFIXES):
                continue
            bridge_requests += 1
        else:
            if not (path == "/" or path.startswith(_MONITORED_PATH_PREFIXES)):
                continue

        monitored_requests += 1
        method = str(req.get("method") or "GET").upper()
        status = int(rec.get("status") or 0)
        duration = float(rec.get("duration") or 0.0)
        hdrs = req.get("headers") if isinstance(req.get("headers"), dict) else {}
        ua_list = hdrs.get("User-Agent") or hdrs.get("user-agent") or []
        ua = str(ua_list[0] if isinstance(ua_list, list) and ua_list else (ua_list or "unknown"))[:120]
        is_synthetic = _is_synthetic_or_unpaid_scanner_ua(ua)

        has_payment_sig = (not is_bridge_host) and bool(
            hdrs.get("Payment-Signature")
            or hdrs.get("payment-signature")
            or hdrs.get("X-Payment")
            or hdrs.get("x-payment")
            or hdrs.get("X-Blind-X402-Token")
            or hdrs.get("X-Blind-x402-Token")
            or hdrs.get("x-blind-x402-token")
            or hdrs.get("X-Api-Key")
            or hdrs.get("x-api-key")
            or (
                path.startswith("/api/v1/")
                and not path.startswith("/api/v1/billing/")
                and bool(hdrs.get("Authorization") or hdrs.get("authorization"))
            )
        )
        if has_payment_sig:
            paid_attempts += 1
            if status == 200:
                settled_200_paid += 1

        if not is_bridge_host and status == 402 and not is_synthetic:
            quotes_402_by_ua[ua] = quotes_402_by_ua.get(ua, 0) + 1
            quotes_402_by_uri[path] = quotes_402_by_uri.get(path, 0) + 1

        eff_slow_threshold = bridge_slow_threshold_seconds if is_bridge_host else slow_threshold_seconds
        if duration >= eff_slow_threshold:
            slow_requests.append(
                {
                    "host": host or "ai-agentz.com",
                    "method": method,
                    "path": path,
                    "status": status,
                    "duration_s": round(duration, 2),
                    "user_agent": ua,
                }
            )

        # Benign expected statuses across both domains:
        # - 200, 201, 204, 304
        # - 402 (x402 quote challenge)
        # - 405 on GET /mcp (Streamable HTTP stateless SSE probe per MCP spec)
        # - 422 on paid deterministic rejection (zero-debit-on-failure working as designed)
        # - 401 on API-key-gated billing endpoints (/api/v1/billing/usage, /api/v1/billing/portal)
        # - On mcpmultitool.com:
        #   - 302/303 on /authorize or /oauth/* (OAuth 2.1 redirect flow)
        #   - 401 on /bridge/mcp* (expected OAuth/Bearer discovery challenge for unauthenticated probes)
        #   - 405 on GET/HEAD /bridge/mcp* (Streamable HTTP stateless probe)
        if is_bridge_host:
            is_expected = (
                status in (200, 201, 204, 304)
                or (status in (302, 303) and (path.startswith("/authorize") or path.startswith("/oauth/")))
                or (status == 401 and path.startswith("/bridge/mcp"))
                or (status == 405 and path.startswith("/bridge/mcp") and method in ("GET", "HEAD"))
            )
        else:
            is_expected = (
                status in (200, 201, 204, 304, 402, 422)
                or (status == 405 and path.rstrip("/") == "/mcp" and method == "GET")
                or (status == 404 and method == "GET" and "/.well-known/oauth-" in path)
                or (status == 401 and path.rstrip("/") in ("/api/v1/billing/usage", "/api/v1/billing/portal"))
            )
        if not is_expected and status >= 400:
            norm_path = "/api/v1/*" if path.startswith("/api/v1/") else path
            route_label = (
                f"mcpmultitool.com:{method} {norm_path}"
                if is_bridge_host
                else f"{method} {norm_path}"
            )
            key = (route_label, status)
            bucket = error_buckets.setdefault(
                key,
                {
                    "route": key[0],
                    "host": host or ("mcpmultitool.com" if is_bridge_host else "ai-agentz.com"),
                    "status": status,
                    "count": 0,
                    "sample_ua": ua,
                    "paid_attempt": False,
                },
            )
            bucket["count"] += 1
            if has_payment_sig:
                bucket["paid_attempt"] = True

    return {
        "monitored_requests": monitored_requests,
        "bridge_requests": bridge_requests,
        "external_402_quotes": sum(quotes_402_by_ua.values()),
        "quotes_402_by_ua": quotes_402_by_ua,
        "quotes_402_by_uri": quotes_402_by_uri,
        "paid_attempts": paid_attempts,
        "settled_200_paid": settled_200_paid,
        "error_clusters": sorted(error_buckets.values(), key=lambda x: int(x["count"]), reverse=True),
        "slow_requests": slow_requests[:10],
    }


def _default_caddy_log_fetcher(window_minutes: int = 12) -> list[str]:
    try:
        res = subprocess.run(
            [
                "journalctl",
                "-u",
                "caddy.service",
                "-o",
                "cat",
                "--since",
                f"{max(2, int(window_minutes))} minutes ago",
                "--no-pager",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout.splitlines()
    except Exception:
        pass
    return []


def _check_tls_cert_days_remaining(hostname: str, *, port: int = 443, timeout: float = 5.0) -> int | None:
    """Return remaining validity days for a live HTTPS certificate, or None if unreachable."""
    host = (hostname or "").strip()
    if not host or host in ("localhost", "127.0.0.1", "::1"):
        return None
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter") if isinstance(cert, dict) else None
        if not not_after:
            return None
        expiry_dt = dt.datetime.strptime(str(not_after), "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=dt.timezone.utc
        )
        delta = expiry_dt - dt.datetime.now(tz=dt.timezone.utc)
        return int(delta.total_seconds() // 86400)
    except Exception:
        return None


def _check_systemd_unit_active(unit_name: str) -> tuple[bool, str]:
    try:
        res = subprocess.run(
            ["systemctl", "is-active", unit_name],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        state = (res.stdout or res.stderr or "").strip() or f"rc={res.returncode}"
        return (res.returncode == 0 and state == "active"), state
    except Exception as exc:
        return False, f"err:{type(exc).__name__}"


def _inspect_bridge_db_health(bridge_db_path: Path, *, now: int) -> dict[str, Any]:
    """Read-only health inspection of `/opt/agy-bridge-mcp/data/bridge.db` (WAL size, ownership, expired OAuth bloat)."""
    info: dict[str, Any] = {
        "exists": bridge_db_path.is_file(),
        "wal_mb": 0.0,
        "ownership_drift": False,
        "expired_oauth_rows": 0,
    }
    if not info["exists"]:
        return info
    wal_p = Path(f"{bridge_db_path}-wal")
    if wal_p.is_file():
        try:
            info["wal_mb"] = round(wal_p.stat().st_size / (1024 * 1024), 2)
        except OSError:
            pass
    if os.geteuid() == 0:
        try:
            pw = pwd.getpwnam("x402swarm")
            for p in (bridge_db_path.parent, bridge_db_path, wal_p):
                if p.exists():
                    st = p.stat()
                    if st.st_uid != pw.pw_uid or st.st_gid != pw.pw_gid:
                        info["ownership_drift"] = True
                        break
        except (KeyError, OSError):
            pass
    try:
        conn = sqlite3.connect(f"file:{bridge_db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            cutoff = now - 3600
            total_exp = 0
            for tbl, sql in (
                ("oauth_pending_auth", "SELECT COUNT(*) FROM oauth_pending_auth WHERE expires_at < ?"),
                ("oauth_codes", "SELECT COUNT(*) FROM oauth_codes WHERE expires_at < ?"),
                ("oauth_access_tokens", "SELECT COUNT(*) FROM oauth_access_tokens WHERE expires_at < ?"),
            ):
                exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
                ).fetchone()
                if exists:
                    row = conn.execute(sql, (cutoff,)).fetchone()
                    total_exp += int(row[0] or 0) if row else 0
            info["expired_oauth_rows"] = total_exp
        finally:
            conn.close()
    except Exception as exc:
        info["db_error"] = f"{type(exc).__name__}: {exc}"
    return info


class Sentinel24x7:
    """Continuous empirical monitor & autonomous self-healing sentinel for ai-agentz.com and mcpmultitool.com."""

    def __init__(
        self,
        *,
        db_path: str | Path | None = None,
        queue_path: str | Path | None = None,
        state_path: str | Path | None = None,
        x402_config: X402Config | None = None,
        ollama_base_url: str | None = None,
        ollama_model: str | None = None,
        bridge_local_url: str | None = None,
        bridge_public_url: str | None = None,
        bridge_db_path: str | Path | None = None,
        check_bridge: bool | None = None,
        check_system_health: bool | None = None,
    ) -> None:
        self.db_path = Path(db_path or os.getenv("LEDGER_DB_PATH", "finance/ledger.db"))
        self.queue_store = SentinelQueueStore(
            queue_path or (self.db_path.parent / "sentinel_queue.json")
        )
        self.state_path = Path(state_path or (self.db_path.parent / "sentinel_state.json"))
        self.cfg = x402_config or X402Config()
        self.ollama_base_url = (
            ollama_base_url or os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
        ).rstrip("/")
        self.ollama_model = (ollama_model or os.getenv("OLLAMA_MODEL", "qwen2.5:3b")).strip()
        self.bridge_local_url = (
            bridge_local_url or os.getenv("BRIDGE_LOCAL_BASE_URL", "http://127.0.0.1:8005")
        ).rstrip("/")
        self.bridge_public_url = (
            bridge_public_url or os.getenv("BRIDGE_PUBLIC_BASE_URL", "https://mcpmultitool.com")
        ).rstrip("/")
        self.bridge_db_path = Path(
            bridge_db_path or os.getenv("BRIDGE_DB_PATH", "/opt/agy-bridge-mcp/data/bridge.db")
        )
        in_pytest = "PYTEST_CURRENT_TEST" in os.environ
        if check_bridge is None:
            env_flag = os.getenv("SENTINEL_CHECK_BRIDGE", "").strip().lower()
            if env_flag in ("0", "false", "no"):
                self.check_bridge = False
            elif env_flag in ("1", "true", "yes"):
                self.check_bridge = True
            else:
                self.check_bridge = (not in_pytest) and (
                    self.bridge_db_path.is_file() or bool(os.getenv("BRIDGE_PUBLIC_BASE_URL"))
                )
        else:
            self.check_bridge = bool(check_bridge)
        if check_system_health is None:
            self.check_system_health = not in_pytest
        else:
            self.check_system_health = bool(check_system_health)

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            return {}
        try:
            parsed = json.loads(self.state_path.read_text(encoding="utf-8"))
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    def _save_state(self, state: dict[str, Any]) -> None:
        _atomic_write_json(self.state_path, state)

    def run_scan(
        self,
        *,
        auto_fix: bool = True,
        send_email_alerts: bool = True,
        force_marketplace_audit: bool = False,
        now: int | None = None,
        caddy_log_lines: list[str] | None = None,
        http_client: httpx.Client | None = None,
        email_dispatcher: Callable[..., dict[str, Any]] | None = None,
        enable_auto_repair: bool = True,
        repair_agent: AutonomousRepairAgent | None = None,
    ) -> dict[str, Any]:
        ts = int(now if now is not None else time.time())
        prev_state = self._load_state()
        findings: list[SentinelEvent] = []
        reg = build_full_pricing_registry()
        active_tools = [s.tool_name for s in reg.list_active()]
        expected_total_endpoints = len(active_tools) * 2

        # ------------------------------------------------------------------
        # 1. Empirical Caddy Access-Log Forensics
        # ------------------------------------------------------------------
        lines = (
            caddy_log_lines
            if caddy_log_lines is not None
            else _default_caddy_log_fetcher(window_minutes=12)
        )
        log_forensics = analyze_caddy_json_logs(lines)

        for err in log_forensics["error_clusters"]:
            status = int(err["status"])
            route = str(err["route"])
            cnt = int(err["count"])
            paid_attempt = bool(err.get("paid_attempt"))
            if status >= 500 or paid_attempt or cnt >= 2 or status in (401, 403, 429):
                sev = "CRITICAL" if (status >= 500 or paid_attempt) else "HIGH"
                findings.append(
                    SentinelEvent(
                        fingerprint=f"caddy_http_error:{route}:{status}",
                        kind="PROBLEM",
                        severity=sev,
                        source="vps_sentinel",
                        title=f"Live Client HTTP {status} Detected on {route} ({cnt}x in 12m)",
                        evidence=(
                            f"Caddy access log recorded {cnt} response(s) with HTTP {status} on `{route}` "
                            f"(paid_attempt={paid_attempt}, sample User-Agent='{err['sample_ua']}')."
                        ),
                        recommended_action=(
                            "Inspect request payload/headers for protocol mismatch or upstream error so external x402/MCP clients convert cleanly."
                        ),
                        created_at=ts,
                    )
                )

        if log_forensics["slow_requests"]:
            worst = max(log_forensics["slow_requests"], key=lambda r: float(r["duration_s"]))
            findings.append(
                SentinelEvent(
                    fingerprint=f"caddy_slow_latency:{worst['path']}",
                    kind="PROBLEM",
                    severity="HIGH" if float(worst["duration_s"]) >= 20.0 else "MEDIUM",
                    source="vps_sentinel",
                    title=f"Slow Endpoint Latency Spike ({worst['duration_s']}s on {worst['path']})",
                    evidence=(
                        f"{len(log_forensics['slow_requests'])} request(s) exceeded {DEFAULT_SLOW_REQUEST_SECONDS}s; "
                        f"slowest={worst['method']} {worst['path']} -> HTTP {worst['status']} in {worst['duration_s']}s "
                        f"(UA='{worst['user_agent']}')."
                    ),
                    recommended_action=(
                        "Verify Ollama warm-RAM pin (`OLLAMA_KEEP_ALIVE=-1`) and upstream RPC/API timeouts so callers never hit 30s ReadTimeouts."
                    ),
                    created_at=ts,
                )
            )

        if log_forensics["external_402_quotes"] >= 4 and log_forensics["settled_200_paid"] == 0:
            top_ua, top_cnt = max(log_forensics["quotes_402_by_ua"].items(), key=lambda kv: kv[1])
            top_uri, uri_cnt = max(log_forensics["quotes_402_by_uri"].items(), key=lambda kv: kv[1])
            if top_cnt >= 4:
                findings.append(
                    SentinelEvent(
                        fingerprint=f"funnel_unconverted_quotes:{top_uri}",
                        kind="OPPORTUNITY",
                        severity="MEDIUM",
                        source="vps_sentinel",
                        title=f"High-Intent Buyer Requested {top_cnt} Quotes on {top_uri} Without Settling Yet",
                        evidence=(
                            f"External agent `{top_ua}` triggered {top_cnt} x402 quotes ({uri_cnt} on `{top_uri}`) "
                            "in the last 12 minutes with 0 completed settlements."
                        ),
                        recommended_action=(
                            "Review quote signaling / pricing / input schema friction on this endpoint to capture waiting buyer demand."
                        ),
                        created_at=ts,
                    )
                )

        # ------------------------------------------------------------------
        # 2. Ollama Warm-in-RAM Check (/api/ps) & Pre-Emptive Auto-Warm
        # ------------------------------------------------------------------
        owns_client = http_client is None
        client = http_client or httpx.Client(timeout=15.0)
        ollama_warm_in_ram = False
        marketplace_snapshot: dict[str, Any] = dict(prev_state.get("marketplace_snapshot") or {})

        try:
            try:
                ps_resp = client.get(f"{self.ollama_base_url}/api/ps")
                if ps_resp.status_code == 200:
                    running_models = [
                        str(m.get("name") or "") for m in (ps_resp.json().get("models") or [])
                    ]
                    ollama_warm_in_ram = any(
                        m == self.ollama_model or m.startswith(f"{self.ollama_model}:")
                        for m in running_models
                    )
                    if not ollama_warm_in_ram and auto_fix:
                        w_resp = client.post(
                            f"{self.ollama_base_url}/api/generate",
                            json={
                                "model": self.ollama_model,
                                "prompt": "ok",
                                "stream": False,
                                "keep_alive": -1,
                            },
                            timeout=60.0,
                        )
                        if w_resp.status_code == 200:
                            ollama_warm_in_ram = True
                            findings.append(
                                SentinelEvent(
                                    fingerprint="ollama_model_auto_rewarmed",
                                    kind="ISSUE",
                                    severity="INFO",
                                    source="vps_sentinel",
                                    title=f"Pre-Emptively Re-Warmed '{self.ollama_model}' Into RAM",
                                    evidence=(
                                        f"`GET {self.ollama_base_url}/api/ps` showed `{self.ollama_model}` unloaded; "
                                        "automatically reloaded with `keep_alive=-1` before any buyer call arrived."
                                    ),
                                    recommended_action="Check `/etc/systemd/system/ollama.service.d/keepalive.conf` if unloading recurs.",
                                    auto_fixed=True,
                                    created_at=ts,
                                )
                            )
            except Exception as exc:
                findings.append(
                    SentinelEvent(
                        fingerprint="ollama_ps_unreachable",
                        kind="PROBLEM",
                        severity="HIGH",
                        source="vps_sentinel",
                        title="Local Ollama Daemon Unreachable on /api/ps",
                        evidence=f"Error querying `{self.ollama_base_url}/api/ps`: {type(exc).__name__}: {exc}",
                        recommended_action="Verify `ollama.service` is active on the VPS.",
                        created_at=ts,
                    )
                )

            # ------------------------------------------------------------------
            # 3. Multi-Marketplace & Dual-Facilitator Live Audit (every 30m)
            # ------------------------------------------------------------------
            last_mkt_at = int(prev_state.get("last_marketplace_audit_at", 0))
            if force_marketplace_audit or (ts - last_mkt_at) >= DEFAULT_MARKETPLACE_AUDIT_INTERVAL_SECONDS:
                cdp_probe = probe_cdp_supported(
                    cdp_signer=self.cfg.cdp_signer,
                    expected_network=self.cfg.network,
                    http_client=client,
                )
                cdp_cat = check_cdp_bazaar_status(
                    pay_to=self.cfg.pay_to,
                    public_base_url=self.cfg.public_base_url,
                    http_client=client,
                    expected_count=expected_total_endpoints,
                )
                payai_fac = (
                    self.cfg.facilitator_url
                    if "payai.network" in self.cfg.facilitator_url
                    else "https://facilitator.payai.network"
                )
                payai_cat = check_payai_bazaar_status(
                    facilitator_url=payai_fac,
                    public_mcp_url=f"{self.cfg.public_base_url}{self.cfg.mcp_path}",
                    pay_to=self.cfg.pay_to,
                    tool_names=active_tools,
                    http_client=client,
                )
                payai_listed_mcp = sum(
                    1 for t in payai_cat.get("per_tool_status", []) if t.get("listed") is True
                )
                marketplace_snapshot = {
                    "checked_at": ts,
                    "cdp_auth_ok": bool(cdp_probe.get("ok")),
                    "cdp_indexed_total": int(cdp_cat.get("indexed_count_for_service", 0)),
                    "cdp_indexed_rest": int(cdp_cat.get("indexed_rest_count", 0)),
                    "cdp_indexed_mcp": int(cdp_cat.get("indexed_mcp_count", 0)),
                    "payai_indexed_total": int(payai_cat.get("indexed_count_for_pay_to", 0)),
                    "payai_listed_mcp": payai_listed_mcp,
                }
                prev_state["last_marketplace_audit_at"] = ts
                prev_state["marketplace_snapshot"] = marketplace_snapshot

                if self.cfg.cdp_signer is not None and not cdp_probe.get("ok"):
                    findings.append(
                        SentinelEvent(
                            fingerprint="cdp_facilitator_auth_degraded",
                            kind="PROBLEM",
                            severity="CRITICAL",
                            source="vps_sentinel",
                            title="Coinbase CDP Facilitator /supported Probe Failed",
                            evidence=f"CDP `/supported` returned `{cdp_probe}` (failover to PayAI is active, but new CDP indexing is paused).",
                            recommended_action="Check CDP API key status / IP allowlist in Coinbase Developer Portal.",
                            created_at=ts,
                        )
                    )

                cdp_total = marketplace_snapshot["cdp_indexed_total"]
                cdp_scan_complete = bool(cdp_cat.get("scan_complete", True))
                if self.cfg.cdp_signer is not None:
                    if cdp_total >= expected_total_endpoints:
                        prev_state["cdp_drop_streak"] = 0
                    elif cdp_scan_complete and cdp_total < expected_total_endpoints:
                        prev_state["cdp_drop_streak"] = int(prev_state.get("cdp_drop_streak", 0)) + 1
                    else:
                        # Incomplete pagination (mid-scan HTTP 429/5xx): do not increment drop streak
                        prev_state["cdp_drop_streak"] = int(prev_state.get("cdp_drop_streak", 0))

                if (
                    self.cfg.cdp_signer is not None
                    and cdp_scan_complete
                    and cdp_total < expected_total_endpoints
                    and int(prev_state.get("cdp_drop_streak", 0)) >= 2
                ):
                    findings.append(
                        SentinelEvent(
                            fingerprint="cdp_bazaar_partial_delisting",
                            kind="PROBLEM",
                            severity="HIGH",
                            source="vps_sentinel",
                            title=f"Coinbase CDP Bazaar Indexing Dropped Below {expected_total_endpoints} ({cdp_total}/{expected_total_endpoints})",
                            evidence=(
                                f"CDP `/discovery/resources` listed {marketplace_snapshot['cdp_indexed_rest']} REST + "
                                f"{marketplace_snapshot['cdp_indexed_mcp']} MCP endpoints across {prev_state['cdp_drop_streak']} "
                                f"consecutive complete scans (expected {len(active_tools)} + {len(active_tools)})."
                            ),
                            recommended_action="Run `scripts/publish_discovery.py --seed-cdp-catalog --confirm-live-spend` for any missing tools.",
                            created_at=ts,
                        )
                    )

                if 0 < payai_listed_mcp < len(active_tools):
                    findings.append(
                        SentinelEvent(
                            fingerprint="payai_bazaar_partial_delisting",
                            kind="PROBLEM",
                            severity="HIGH",
                            source="vps_sentinel",
                            title=f"PayAI Bazaar Listed MCP Tools Dropped ({payai_listed_mcp}/{len(active_tools)})",
                            evidence=f"PayAI `/discovery/listing-status` reported {payai_listed_mcp}/{len(active_tools)} listed MCP tools.",
                            recommended_action="Inspect `hiddenReason` via `scripts/publish_discovery.py --check-payai`.",
                            created_at=ts,
                        )
                    )

            # ------------------------------------------------------------------
            # 3b. mcpmultitool.com (`agy-bridge-mcp`) Health, OAuth 2.1 & DB Audit
            # ------------------------------------------------------------------
            bridge_snapshot: dict[str, Any] = {"enabled": self.check_bridge}
            if self.check_bridge:
                bridge_local_ok = False
                bridge_pub_ok = False
                bridge_oauth_ok = False
                try:
                    rl = client.get(f"{self.bridge_local_url}/health", timeout=6.0)
                    bridge_local_ok = (
                        rl.status_code == 200
                        and isinstance(rl.json(), dict)
                        and rl.json().get("status") == "ok"
                    )
                except Exception as exc:
                    bridge_snapshot["local_error"] = f"{type(exc).__name__}: {exc}"

                if not bridge_local_ok:
                    findings.append(
                        SentinelEvent(
                            fingerprint="bridge_service_unhealthy",
                            kind="PROBLEM",
                            severity="CRITICAL",
                            source="vps_sentinel",
                            title="mcpmultitool.com Local Bridge (`agy-bridge-mcp`) Unhealthy",
                            evidence=f"`GET {self.bridge_local_url}/health` failed ({bridge_snapshot.get('local_error', 'non-200')}).",
                            recommended_action="Restart `agy-bridge-mcp.service` and verify `127.0.0.1:8005/health` 200 OK.",
                            created_at=ts,
                        )
                    )

                try:
                    rp = client.get(
                        f"{self.bridge_public_url}/bridge/health",
                        headers={"User-Agent": "x402-watchdog/sentinel"},
                        timeout=8.0,
                    )
                    bridge_pub_ok = (
                        rp.status_code == 200
                        and isinstance(rp.json(), dict)
                        and rp.json().get("status") == "ok"
                    )
                except Exception as exc:
                    bridge_snapshot["public_error"] = f"{type(exc).__name__}: {exc}"

                if bridge_local_ok and not bridge_pub_ok:
                    findings.append(
                        SentinelEvent(
                            fingerprint="external_https_unreachable:mcpmultitool.com",
                            kind="PROBLEM",
                            severity="CRITICAL",
                            source="vps_sentinel",
                            title="mcpmultitool.com Public HTTPS `/bridge/health` Unreachable",
                            evidence=(
                                f"Local `{self.bridge_local_url}/health` is 200 OK, but "
                                f"`{self.bridge_public_url}/bridge/health` failed ({bridge_snapshot.get('public_error', 'non-200')})."
                            ),
                            recommended_action="Validate `/etc/caddy/Caddyfile` and reload/restart `caddy.service`.",
                            created_at=ts,
                        )
                    )

                try:
                    ro1 = client.get(
                        f"{self.bridge_public_url}/.well-known/oauth-authorization-server",
                        headers={"User-Agent": "x402-watchdog/sentinel"},
                        timeout=8.0,
                    )
                    ro2 = client.get(
                        f"{self.bridge_public_url}/.well-known/oauth-protected-resource/bridge/mcp",
                        headers={"User-Agent": "x402-watchdog/sentinel"},
                        timeout=8.0,
                    )
                    bridge_oauth_ok = (
                        ro1.status_code == 200
                        and "authorization_endpoint" in ro1.text
                        and ro2.status_code == 200
                        and "authorization_servers" in ro2.text
                    )
                except Exception as exc:
                    bridge_snapshot["oauth_error"] = f"{type(exc).__name__}: {exc}"

                if bridge_pub_ok and not bridge_oauth_ok:
                    findings.append(
                        SentinelEvent(
                            fingerprint="bridge_oauth_discovery_degraded",
                            kind="PROBLEM",
                            severity="HIGH",
                            source="vps_sentinel",
                            title="mcpmultitool.com OAuth 2.1 Discovery Metadata Degraded",
                            evidence="One or more RFC 8414 / RFC 9728 OAuth discovery endpoints on mcpmultitool.com failed.",
                            recommended_action="Restart `agy-bridge-mcp.service` and re-verify OAuth metadata.",
                            created_at=ts,
                        )
                    )

                bdb = _inspect_bridge_db_health(self.bridge_db_path, now=ts)
                if bdb.get("ownership_drift"):
                    findings.append(
                        SentinelEvent(
                            fingerprint="bridge_db_ownership_drift",
                            kind="ISSUE",
                            severity="HIGH",
                            source="vps_sentinel",
                            title="mcpmultitool.com `bridge.db` Ownership Drifted From x402swarm",
                            evidence=f"`{self.bridge_db_path.parent}` contains files not owned by `x402swarm:x402swarm`.",
                            recommended_action="Repair ownership to `x402swarm:x402swarm` and verify bridge health.",
                            created_at=ts,
                        )
                    )
                if float(bdb.get("wal_mb", 0.0)) >= 32.0:
                    findings.append(
                        SentinelEvent(
                            fingerprint="bridge_db_wal_pressure",
                            kind="ISSUE",
                            severity="MEDIUM",
                            source="vps_sentinel",
                            title=f"mcpmultitool.com `bridge.db` WAL Grew Large ({bdb['wal_mb']} MB)",
                            evidence=f"`{self.bridge_db_path}-wal` is {bdb['wal_mb']} MB (threshold 32 MB).",
                            recommended_action="Run online `PRAGMA wal_checkpoint(TRUNCATE)` on `bridge.db`.",
                            created_at=ts,
                        )
                    )
                if int(bdb.get("expired_oauth_rows", 0)) >= 20:
                    findings.append(
                        SentinelEvent(
                            fingerprint="bridge_oauth_expired_bloat",
                            kind="ISSUE",
                            severity="INFO",
                            source="vps_sentinel",
                            title=f"mcpmultitool.com `bridge.db` Has {bdb['expired_oauth_rows']} Expired OAuth Rows",
                            evidence=f"Found {bdb['expired_oauth_rows']} expired OAuth pending/code/token rows older than 1h.",
                            recommended_action="Prune expired OAuth rows and checkpoint `bridge.db` WAL.",
                            created_at=ts,
                        )
                    )

                bridge_snapshot.update(
                    {
                        "local_ok": bridge_local_ok,
                        "public_ok": bridge_pub_ok,
                        "oauth_discovery_ok": bridge_oauth_ok,
                        "db": bdb,
                    }
                )

            # ------------------------------------------------------------------
            # 3c. Host System, Public HTTPS & Dual-Domain TLS Certificate Audit
            # ------------------------------------------------------------------
            system_health: dict[str, Any] = {"enabled": self.check_system_health}
            if self.check_system_health:
                # Public HTTPS reachability on ai-agentz.com
                x402_pub = (self.cfg.public_base_url or "").rstrip("/")
                if x402_pub.startswith("https://"):
                    try:
                        rxp = client.get(
                            f"{x402_pub}/health",
                            headers={"User-Agent": "x402-watchdog/sentinel"},
                            timeout=8.0,
                        )
                        x402_pub_ok = rxp.status_code == 200 and rxp.json().get("status") == "ok"
                    except Exception:
                        x402_pub_ok = False
                    system_health["ai_agentz_https_ok"] = x402_pub_ok
                    if not x402_pub_ok:
                        findings.append(
                            SentinelEvent(
                                fingerprint="external_https_unreachable:ai-agentz.com",
                                kind="PROBLEM",
                                severity="CRITICAL",
                                source="vps_sentinel",
                                title="ai-agentz.com Public HTTPS `/health` Unreachable",
                                evidence=f"`GET {x402_pub}/health` failed from VPS sentinel.",
                                recommended_action="Verify `x402-extract-mcp.service`, validate Caddyfile, and reload Caddy.",
                                created_at=ts,
                            )
                        )

                # Disk pressure check
                try:
                    usage = shutil.disk_usage(self.db_path.parent if self.db_path.parent.exists() else Path("/"))
                    disk_pct = round((usage.used / usage.total) * 100.0, 2) if usage.total > 0 else 0.0
                except OSError:
                    disk_pct = 0.0
                system_health["disk_used_pct"] = disk_pct
                if disk_pct >= DEFAULT_DISK_WARN_PCT:
                    findings.append(
                        SentinelEvent(
                            fingerprint="disk_pressure_high",
                            kind="PROBLEM" if disk_pct >= 90.0 else "ISSUE",
                            severity="CRITICAL" if disk_pct >= 90.0 else "HIGH",
                            source="vps_sentinel",
                            title=f"VPS Root Disk Usage High ({disk_pct:.1f}%)",
                            evidence=f"Root filesystem usage is {disk_pct:.1f}% (warning threshold {DEFAULT_DISK_WARN_PCT:.0f}%).",
                            recommended_action="Vacuum systemd journal, checkpoint SQLite WALs, and verify disk drops below 90%.",
                            created_at=ts,
                        )
                    )

                # TLS certificate validity check on both domains (every 30m or when forced)
                last_tls_at = int(prev_state.get("last_tls_audit_at", 0))
                tls_days: dict[str, int | None] = dict(prev_state.get("tls_days_remaining") or {})
                if force_marketplace_audit or (ts - last_tls_at) >= DEFAULT_MARKETPLACE_AUDIT_INTERVAL_SECONDS:
                    domains_to_check: list[str] = []
                    for url_val in (self.cfg.public_base_url, self.bridge_public_url if self.check_bridge else ""):
                        host = (urlparse(url_val).hostname or "").strip().lower()
                        if host and host not in ("localhost", "127.0.0.1", "::1") and host not in domains_to_check:
                            domains_to_check.append(host)
                    tls_days = {}
                    for dom in domains_to_check:
                        days_rem = _check_tls_cert_days_remaining(dom)
                        tls_days[dom] = days_rem
                        if days_rem is not None and days_rem < DEFAULT_TLS_WARN_DAYS:
                            findings.append(
                                SentinelEvent(
                                    fingerprint=f"tls_cert_expiring_soon:{dom}",
                                    kind="PROBLEM",
                                    severity="CRITICAL" if days_rem < 7 else "HIGH",
                                    source="vps_sentinel",
                                    title=f"TLS Certificate for {dom} Expires in {days_rem} Day(s)",
                                    evidence=f"Live HTTPS certificate on `{dom}:443` has {days_rem} days remaining (threshold {DEFAULT_TLS_WARN_DAYS}d).",
                                    recommended_action="Reload Caddy to trigger ACME renewal and verify certificate expiry.",
                                    created_at=ts,
                                )
                            )
                    prev_state["last_tls_audit_at"] = ts
                    prev_state["tls_days_remaining"] = tls_days
                system_health["tls_days_remaining"] = tls_days

                # Critical systemd unit/timer health check
                unit_states: dict[str, str] = {}
                units_to_check = list(_CRITICAL_SYSTEMD_UNITS)
                if not self.check_bridge and "agy-bridge-mcp.service" in units_to_check:
                    units_to_check.remove("agy-bridge-mcp.service")
                for unit in units_to_check:
                    is_act, st_str = _check_systemd_unit_active(unit)
                    unit_states[unit] = st_str
                    if not is_act:
                        prefix = "systemd_timer_inactive" if unit.endswith(".timer") else "systemd_unit_inactive"
                        findings.append(
                            SentinelEvent(
                                fingerprint=f"{prefix}:{unit}",
                                kind="PROBLEM",
                                severity="CRITICAL" if unit.endswith(".service") else "HIGH",
                                source="vps_sentinel",
                                title=f"Critical Systemd Unit Inactive: {unit} ({st_str})",
                                evidence=f"`systemctl is-active {unit}` returned `{st_str}`.",
                                recommended_action=f"Reset-failed and restart/start `{unit}` autonomously.",
                                created_at=ts,
                            )
                        )
                system_health["systemd_units"] = unit_states
        finally:
            if owns_client:
                client.close()

        # ------------------------------------------------------------------
        # 4. Ledger Organic Revenue, Worker Health & Unmet Demand Signals
        # ------------------------------------------------------------------
        ledger = SwarmLedger(self.db_path)
        summary = ledger.get_summary()
        treasury = ledger.get_treasury_balances()

        if int(summary.get("frozen_workers", 0)) > 0 or int(summary.get("bankrupt_workers", 0)) > 0:
            findings.append(
                SentinelEvent(
                    fingerprint="worker_circuit_breaker_tripped",
                    kind="PROBLEM",
                    severity="CRITICAL",
                    source="vps_sentinel",
                    title="Swarm Worker Frozen or Bankrupt in Ledger",
                    evidence=(
                        f"active_workers={summary.get('active_workers')}, "
                        f"frozen_workers={summary.get('frozen_workers')}, "
                        f"bankrupt_workers={summary.get('bankrupt_workers')}."
                    ),
                    recommended_action="Inspect error-hash failure cluster and unfreeze/re-seed worker after verifying Tier-1 model health.",
                    created_at=ts,
                )
            )

        cur_organic_calls = int(summary.get("settled_transactions", 0))
        prev_organic_calls = prev_state.get("organic_settled_transactions")
        if isinstance(prev_organic_calls, int) and cur_organic_calls > prev_organic_calls:
            delta_calls = cur_organic_calls - prev_organic_calls
            findings.append(
                SentinelEvent(
                    fingerprint=f"new_organic_revenue_milestone:{cur_organic_calls}",
                    kind="OPPORTUNITY",
                    severity="HIGH",
                    source="vps_sentinel",
                    title=f"New Organic Third-Party x402 Revenue Settled (+{delta_calls} Call(s), {cur_organic_calls} Total)",
                    evidence=(
                        f"Organic third-party settlements advanced from {prev_organic_calls} to {cur_organic_calls}. "
                        f"Treasury buckets: operating={treasury.get('operating_reinvestment', 0)} atomic, "
                        f"reserve={treasury.get('swarm_reserve', 0)} atomic, owner_sweep={treasury.get('owner_sweep', 0)} atomic."
                    ),
                    recommended_action=(
                        "Inspect buyer repeat pattern & winning tool category to double down on adjacent high-demand endpoints."
                    ),
                    created_at=ts,
                )
            )
        prev_state["organic_settled_transactions"] = cur_organic_calls

        known_unmet: dict[str, int] = {
            str(k): int(v)
            for k, v in (prev_state.get("known_unmet_hits") or {}).items()
            if isinstance(v, (int, float))
        }
        for channel in ("mcp_unmet", "rest_unmet", "a2a_unmet"):
            for sig in ledger.list_demand_signals(channel=channel, limit=10):
                tname = str(sig.target_name or "").strip()
                hits = int(sig.hit_count or 0)
                if not tname or tname.startswith("__") or hits <= 0:
                    continue
                prev_hits = known_unmet.get(f"{channel}:{tname}", 0)
                if prev_hits == 0 or (hits - prev_hits) >= 3:
                    findings.append(
                        SentinelEvent(
                            fingerprint=f"unmet_demand:{channel}:{tname}",
                            kind="OPPORTUNITY",
                            severity="MEDIUM",
                            source="vps_sentinel",
                            title=f"External Agent Requested Unbuilt Capability '{tname}' ({hits} hit(s) on {channel})",
                            evidence=(
                                f"`demand_signals` recorded {hits} request(s) for `{tname}` via `{channel}` "
                                f"(verified_buyer_hits={sig.verified_buyer_hits})."
                            ),
                            recommended_action=(
                                f"Evaluate shipping `{tname}` as a zero-marginal-cost x402 REST + MCP tool to monetize live inbound demand."
                            ),
                            created_at=ts,
                        )
                    )
                    known_unmet[f"{channel}:{tname}"] = hits
        prev_state["known_unmet_hits"] = known_unmet

        # ------------------------------------------------------------------
        # 5. External 24/7 Sentinel Heartbeat Freshness Check (Colab or GitHub Actions)
        # ------------------------------------------------------------------
        current_queue = self.queue_store.load()
        colab_hb = current_queue.get("colab_heartbeat")
        if isinstance(colab_hb, dict) and colab_hb.get("last_seen_at"):
            age_s = ts - int(colab_hb["last_seen_at"])
            rt_tier = str(colab_hb.get("runtime_tier") or "").strip().lower()
            is_gha = rt_tier == "github-actions"
            stale_limit = DEFAULT_GHA_STALE_SECONDS if is_gha else DEFAULT_COLAB_STALE_SECONDS
            if age_s > stale_limit:
                findings.append(
                    SentinelEvent(
                        fingerprint="colab_24x7_heartbeat_stale",
                        kind="ISSUE",
                        severity="MEDIUM",
                        source="vps_sentinel",
                        title=(
                            f"External 24/7 GitHub Actions Sentinel Heartbeat Stale ({age_s // 60}m since last check-in)"
                            if is_gha
                            else f"External 24/7 Colab Sentinel Heartbeat Stale ({age_s // 60}m since last check-in)"
                        ),
                        evidence=(
                            f"Last GitHub Actions sentinel check-in was {age_s // 60} minutes ago (tier=github-actions, threshold={stale_limit // 60}m)."
                            if is_gha
                            else f"Last Colab sentinel check-in was {age_s // 60} minutes ago (tier={colab_hb.get('runtime_tier')}). Google Colab recycles VMs after ~24h."
                        ),
                        recommended_action=(
                            "Inspect GitHub Actions workflow `.github/workflows/external-sentinel.yml` runs or trigger a manual `workflow_dispatch`."
                            if is_gha
                            else "Re-run `colab/x402_24x7_colab_sentinel.ipynb` (1 click in Colab) to resume external black-box & GPU market monitoring."
                        ),
                        created_at=ts,
                    )
                )

        # ------------------------------------------------------------------
        # 5b. SQLite WAL Pressure Check (>64 MB triggers safe online truncate)
        # ------------------------------------------------------------------
        wal_path = Path(f"{self.db_path}-wal")
        if wal_path.is_file():
            try:
                wal_mb = wal_path.stat().st_size / (1024 * 1024)
                if wal_mb >= 64.0:
                    findings.append(
                        SentinelEvent(
                            fingerprint="wal_or_disk_pressure",
                            kind="ISSUE",
                            severity="MEDIUM",
                            source="vps_sentinel",
                            title=f"SQLite WAL File Grew Large ({wal_mb:.1f} MB)",
                            evidence=f"{wal_path.name} is {wal_mb:.1f} MB (threshold 64 MB).",
                            recommended_action="Run online `PRAGMA wal_checkpoint(TRUNCATE)` on finance/ledger.db.",
                            created_at=ts,
                        )
                    )
            except OSError:
                pass

        # ------------------------------------------------------------------
        # 5c. Autonomous L1/L2 Repair Agent + L3 Antigravity Escalation Gate
        # ------------------------------------------------------------------
        repair_history: dict[str, list[int]] = {
            str(k): [int(x) for x in v if isinstance(x, (int, float))]
            for k, v in (prev_state.get("repair_history") or {}).items()
            if isinstance(v, list)
        }
        auto_repaired_count = 0
        l3_escalated_count = 0
        active_repair_agent = repair_agent or AutonomousRepairAgent(
            db_path=self.db_path,
            public_base_url=self.cfg.public_base_url,
            bridge_local_base_url=self.bridge_local_url,
            bridge_public_base_url=self.bridge_public_url,
            bridge_db_path=self.bridge_db_path,
            ollama_base_url=self.ollama_base_url,
            ollama_model=self.ollama_model,
            http_client=http_client,
        )
        if enable_auto_repair:
            for ev in findings:
                if ev.kind == "OPPORTUNITY" or ev.auto_fixed:
                    continue
                decision = active_repair_agent.evaluate_and_repair(
                    fingerprint=ev.fingerprint,
                    kind=ev.kind,
                    severity=ev.severity,
                    evidence=ev.evidence,
                    repair_history=repair_history,
                    now=ts,
                )
                if decision.outcome in ("resolved", "suppressed_benign"):
                    ev.auto_fixed = True
                    ev.status = "acknowledged"
                    ev.acknowledged_at = ts
                    ev.resolution_note = decision.resolution_note
                    ev.repair_playbook = decision.playbook_id
                    ev.repair_log = decision.repair_log
                    auto_repaired_count += 1
                elif decision.outcome == "escalated_l3":
                    ev.escalation_level = "L3_ANTIGRAVITY"
                    ev.repair_playbook = decision.playbook_id
                    ev.repair_log = decision.repair_log
                    ev.diagnostic_bundle = decision.diagnostic_bundle
                    if decision.resolution_note:
                        ev.resolution_note = decision.resolution_note
                    l3_escalated_count += 1

            # Also attempt autonomous self-healing on any open externally ingested PROBLEM events
            # (e.g., from GitHub Actions external-sentinel.yml) before escalating to L3!
            ext_updates: dict[str, dict[str, Any]] = {}
            for ext_ev in current_queue.get("events", []):
                if (
                    not isinstance(ext_ev, dict)
                    or ext_ev.get("status") != "open"
                    or ext_ev.get("kind") != "PROBLEM"
                    or ext_ev.get("source") == "vps_sentinel"
                    or ext_ev.get("escalation_level") == "L3_ANTIGRAVITY"
                ):
                    continue
                ext_fp = str(ext_ev.get("fingerprint") or "").strip()
                ext_id = str(ext_ev.get("event_id") or "").strip()
                if not ext_fp or not ext_id:
                    continue
                ext_dec = active_repair_agent.evaluate_and_repair(
                    fingerprint=ext_fp,
                    kind=str(ext_ev.get("kind") or "PROBLEM"),
                    severity=str(ext_ev.get("severity") or "HIGH"),
                    evidence=str(ext_ev.get("evidence") or ""),
                    repair_history=repair_history,
                    now=ts,
                )
                if ext_dec.outcome in ("resolved", "suppressed_benign"):
                    ext_updates[ext_id] = {
                        "auto_fixed": True,
                        "status": "acknowledged",
                        "acknowledged_at": ts,
                        "updated_at": ts,
                        "resolution_note": ext_dec.resolution_note,
                        "repair_playbook": ext_dec.playbook_id,
                        "repair_log": ext_dec.repair_log,
                    }
                    auto_repaired_count += 1
                elif ext_dec.outcome == "escalated_l3":
                    patch: dict[str, Any] = {
                        "escalation_level": "L3_ANTIGRAVITY",
                        "updated_at": ts,
                        "repair_playbook": ext_dec.playbook_id,
                        "repair_log": ext_dec.repair_log,
                        "diagnostic_bundle": ext_dec.diagnostic_bundle,
                    }
                    if ext_dec.resolution_note:
                        patch["resolution_note"] = ext_dec.resolution_note
                    ext_updates[ext_id] = patch
                    l3_escalated_count += 1
        else:
            ext_updates = {}
        prev_state["repair_history"] = repair_history

        # Persist merged queue + scan summary atomically under flock without clobbering concurrent ingests/ACKs
        scan_summary = {
            "scanned_at": ts,
            "monitored_requests_12m": log_forensics["monitored_requests"],
            "bridge_requests_12m": log_forensics["bridge_requests"],
            "external_402_quotes_12m": log_forensics["external_402_quotes"],
            "paid_attempts_12m": log_forensics["paid_attempts"],
            "error_clusters_12m": len(log_forensics["error_clusters"]),
            "slow_requests_12m": len(log_forensics["slow_requests"]),
            "ollama_warm_in_ram": ollama_warm_in_ram,
            "auto_repaired_count": auto_repaired_count,
            "l3_escalated_count": l3_escalated_count,
            "repair_kb_playbooks": len(AutonomousRepairAgent.list_knowledge_base()),
            "organic_settled_by_network": summary.get("organic_settled_by_network", {}),
            "organic_settled_transactions": cur_organic_calls,
            "marketplace_snapshot": marketplace_snapshot,
            "bridge_snapshot": bridge_snapshot,
            "system_health": system_health,
        }

        queue_data, newly_notifiable = self.queue_store.commit_scan_results(
            findings,
            ext_updates=ext_updates,
            scan_summary=scan_summary,
            now=ts,
        )
        self._save_state(prev_state)

        # ------------------------------------------------------------------
        # 6. Deduplicated Instant Email Alert for Urgent Problems & High-Value Opportunities
        # ------------------------------------------------------------------
        urgent_to_email = [
            e
            for e in newly_notifiable
            if (e.get("kind") == "PROBLEM" and e.get("severity") in ("CRITICAL", "HIGH"))
            or (e.get("kind") == "OPPORTUNITY" and e.get("severity") == "HIGH")
        ]
        email_result: dict[str, Any] | None = None
        if send_email_alerts and urgent_to_email:
            email_result = self._try_send_alert_email(
                urgent_to_email,
                scan_summary=scan_summary,
                dispatcher=email_dispatcher,
            )

        snap = self.queue_store.snapshot()
        return {
            "ok": len(snap["open_problems"]) == 0,
            "scan_summary": scan_summary,
            "newly_notifiable_count": len(newly_notifiable),
            "urgent_emailed_count": len(urgent_to_email) if email_result and email_result.get("sent") else 0,
            "email_delivery": email_result,
            "queue_snapshot": snap,
        }

    def _try_send_alert_email(
        self,
        events: list[dict[str, Any]],
        *,
        scan_summary: dict[str, Any],
        dispatcher: Callable[..., dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
            email_env = os.getenv("EMAIL_ENV_FILE", "/etc/x402-email.env").strip()
            if not os.getenv("VPS_BRIEFING_EMAIL_SECRET") and email_env and Path(email_env).is_file():
                try:
                    load_dotenv(email_env, override=False)
                except PermissionError:
                    pass

        raw_to = os.getenv("BRIEFING_EMAIL_TO", "").strip()
        secret = (
            os.getenv("VPS_BRIEFING_EMAIL_SECRET", "").strip()
            or os.getenv("BRIEFING_EMAIL_SECRET", "").strip()
        )
        to_addrs = [a.strip() for a in raw_to.split(",") if a.strip()]
        if not to_addrs or not secret:
            return {"sent": False, "reason": "email_credentials_not_configured"}

        has_problem = any(e.get("kind") == "PROBLEM" for e in events)
        tag = "[x402 24/7 PROBLEM ALERT]" if has_problem else "[x402 24/7 OPPORTUNITY]"
        lead = str(events[0].get("title") or "Sentinel Notification")[:90]
        extra = f" (+{len(events) - 1} more)" if len(events) > 1 else ""
        subject = f"{tag} {lead}{extra}"

        txt_lines = [
            f"x402-extract-mcp 24/7 Sentinel Alert ({self.cfg.public_base_url})",
            f"Timestamp (UTC): {dt.datetime.now(tz=dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            "=" * 72,
            "",
        ]
        html_items: list[str] = []
        for ev in events:
            txt_lines.extend(
                [
                    f"[{ev.get('kind')} | {ev.get('severity')}] {ev.get('title')}",
                    f"  Source  : {ev.get('source')}",
                    f"  Evidence: {ev.get('evidence')}",
                    f"  Action  : {ev.get('recommended_action')}",
                    "",
                ]
            )
            badge_color = "#ef4444" if ev.get("kind") == "PROBLEM" else "#22c55e"
            html_items.append(
                f"<div style='background:#1e293b;border-left:4px solid {badge_color};padding:12px;margin-bottom:12px;border-radius:6px'>"
                f"<div style='font-weight:700;color:#f8fafc'>[{_esc(str(ev.get('kind')))} &middot; {_esc(str(ev.get('severity')))}] {_esc(str(ev.get('title')))}</div>"
                f"<div style='color:#cbd5e1;font-size:13px;margin-top:6px'><strong>Evidence:</strong> {_esc(str(ev.get('evidence')))}</div>"
                f"<div style='color:#38bdf8;font-size:13px;margin-top:4px'><strong>Recommended Action:</strong> {_esc(str(ev.get('recommended_action')))}</div>"
                "</div>"
            )

        txt_lines.extend(
            [
                "Live Telemetry Snapshot:",
                f"  - 12m Monitored Requests : {scan_summary.get('monitored_requests_12m')}",
                f"  - 12m External 402 Quotes: {scan_summary.get('external_402_quotes_12m')}",
                f"  - Ollama Warm in RAM     : {scan_summary.get('ollama_warm_in_ram')}",
                f"  - Organic Settlements    : {scan_summary.get('organic_settled_transactions')}",
                "  - Antigravity 24/7 Trigger will also review this automatically in sentinel_queue.json.",
            ]
        )
        html_body = (
            "<!doctype html><html><body style='background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;padding:20px'>"
            f"<h2 style='margin-top:0;color:#f8fafc'>x402-extract-mcp 24/7 Sentinel ({_esc(self.cfg.public_base_url)})</h2>"
            + "".join(html_items)
            + "</body></html>"
        )

        send_fn = dispatcher or dispatch_briefing_email
        try:
            delivery = send_fn(
                subject=subject,
                text_body="\n".join(txt_lines),
                html_body=html_body,
                to_addrs=to_addrs,
                secret=secret,
                from_addr=os.getenv("BRIEFING_EMAIL_FROM", ""),
                provider=os.getenv("BRIEFING_EMAIL_PROVIDER", ""),
                smtp_host=os.getenv("BRIEFING_SMTP_HOST", "smtp.gmail.com"),
                smtp_port=int(os.getenv("BRIEFING_SMTP_PORT", "465")),
                smtp_user=os.getenv("BRIEFING_SMTP_USER", ""),
            )
            return {"sent": True, "delivery": delivery, "subject": subject}
        except Exception as exc:
            return {"sent": False, "error": f"{type(exc).__name__}: {exc}"}


def _cli(argv: list[str] | None = None) -> int:
    if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
        load_dotenv(REPO_ROOT / ".env")

    parser = argparse.ArgumentParser(
        description="24/7 empirical traffic, funnel, warm-RAM, marketplace & opportunity sentinel"
    )
    parser.add_argument("--db", default=os.getenv("LEDGER_DB_PATH", "finance/ledger.db"))
    parser.add_argument("--no-email", action="store_true", help="Skip outbound email dispatch")
    parser.add_argument("--no-auto-fix", action="store_true", help="Disable automatic Ollama warm-up")
    parser.add_argument(
        "--force-marketplace-audit",
        action="store_true",
        help="Force live Coinbase CDP + PayAI Bazaar catalog check immediately",
    )
    parser.add_argument(
        "--snapshot-only",
        action="store_true",
        help="Print current sentinel_queue.json snapshot without running a new scan",
    )
    parser.add_argument(
        "--ack-all",
        action="store_true",
        help="Acknowledge all currently open events in sentinel_queue.json",
    )
    parser.add_argument("--ack-note", default="", help="Optional resolution note for --ack-all")
    args = parser.parse_args(argv)

    sentinel = Sentinel24x7(db_path=args.db)
    if args.ack_all:
        count = sentinel.queue_store.acknowledge(acknowledge_all=True, note=args.ack_note)
        print(json.dumps({"acknowledged_count": count, "snapshot": sentinel.queue_store.snapshot()}, indent=2))
        return 0
    if args.snapshot_only:
        print(json.dumps(sentinel.queue_store.snapshot(), indent=2, sort_keys=True))
        return 0

    result = sentinel.run_scan(
        auto_fix=not args.no_auto_fix,
        send_email_alerts=not args.no_email,
        force_marketplace_audit=args.force_marketplace_audit,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
