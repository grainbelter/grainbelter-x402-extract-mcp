"""Tests for the 24/7 Autonomous L1/L2 Repair Agent & L3 Antigravity Escalation."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import httpx

from finance.ledger import SwarmLedger
from server.x402_middleware import X402Config
from swarm.repair_agent import AutonomousRepairAgent, redact_secrets
from swarm.sentinel_24x7 import Sentinel24x7


def test_repair_agent_secret_redaction() -> None:
    raw = (
        "Authorization: Bearer super_secret_token_1234567890 "
        "key=0x" + "ab" * 32 + " "
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----"
    )
    redacted = redact_secrets(raw)
    assert "super_secret_token_1234567890" not in redacted
    assert "ab" * 32 not in redacted
    assert "MIIEvQIBADAN" not in redacted
    assert "[REDACTED]" in redacted
    assert "[REDACTED_HEX_KEY]" in redacted
    assert "[REDACTED_PEM_KEY]" in redacted


def test_repair_agent_l1_auto_restart_recovery_and_flapping_l3_escalation(tmp_path: Path) -> None:
    db_path = tmp_path / "repair_502.db"
    SwarmLedger(db_path)

    state = {"health_ok": False, "restarts": 0}

    def fake_cmd(args: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
        if args[:2] == ["systemctl", "restart"]:
            state["restarts"] += 1
            state["health_ok"] = True
            return 0, "", ""
        if args[:2] == ["systemctl", "is-active"]:
            return 0, "active\n", ""
        return 0, "", ""

    def fake_http(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            if state["health_ok"]:
                return httpx.Response(200, json={"status": "ok", "solana_enabled": True})
            return httpx.Response(503, json={"status": "down"})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(fake_http)) as client:
        agent = AutonomousRepairAgent(
            db_path=db_path,
            cmd_runner=fake_cmd,
            http_client=client,
            max_repairs_per_window=2,
        )
        history: dict[str, list[int]] = {}

        # Attempt 1: unhealthy -> restarts service -> verifies 200 OK -> resolved!
        d1 = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:GET /mcp:502",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="Caddy recorded 502 on GET /mcp",
            repair_history=history,
            now=1_900_000_000,
        )
        assert d1.outcome == "resolved"
        assert d1.auto_fixed is True
        assert d1.escalation_level == "NONE"
        assert state["restarts"] == 1

        # Attempt 2: goes unhealthy again -> restarts a 2nd time -> resolved!
        state["health_ok"] = False
        d2 = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:GET /mcp:502",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="Caddy recorded 502 on GET /mcp",
            repair_history=history,
            now=1_900_001_000,
        )
        assert d2.outcome == "resolved"
        assert state["restarts"] == 2

        # Attempt 3 within 6h window -> flapping circuit breaker trips -> ESCALATE L3_ANTIGRAVITY!
        state["health_ok"] = False
        d3 = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:GET /mcp:502",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="Caddy recorded 502 on GET /mcp",
            repair_history=history,
            now=1_900_002_000,
        )
        assert d3.outcome == "escalated_l3"
        assert d3.auto_fixed is False
        assert d3.escalation_level == "L3_ANTIGRAVITY"
        assert d3.diagnostic_bundle is not None
        assert state["restarts"] == 2  # Did NOT restart a 3rd time!


def test_repair_agent_l2_unfreeze_frozen_worker_but_escalate_bankrupt(tmp_path: Path) -> None:
    db_path = tmp_path / "workers.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    # Freeze worker manually
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "UPDATE workers SET status = 'frozen', consecutive_error_count = 3, frozen_reason = 'err' WHERE worker_id = 'tier1-ollama-primary'"
    )
    conn.commit()
    conn.close()

    def ok_http(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5:3b"}]})
        return httpx.Response(200, json={"status": "ok"})

    with httpx.Client(transport=httpx.MockTransport(ok_http)) as client:
        agent = AutonomousRepairAgent(
            db_path=db_path,
            cmd_runner=lambda *a, **kw: (0, "active\n", ""),
            http_client=client,
        )
        history: dict[str, list[int]] = {}
        d_unfreeze = agent.evaluate_and_repair(
            fingerprint="worker_circuit_breaker_tripped",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="frozen_workers=1",
            repair_history=history,
            now=1_900_000_000,
        )
        assert d_unfreeze.outcome == "resolved"
        assert d_unfreeze.auto_fixed is True
        assert ledger.get_summary()["active_workers"] == 1
        assert ledger.get_summary()["frozen_workers"] == 0

        # Now mark worker bankrupt -> MUST NEVER auto-unfreeze; MUST escalate L3!
        conn = sqlite3.connect(str(db_path))
        conn.execute("UPDATE workers SET status = 'bankrupt' WHERE worker_id = 'tier1-ollama-primary'")
        conn.commit()
        conn.close()

        d_bankrupt = agent.evaluate_and_repair(
            fingerprint="worker_circuit_breaker_tripped",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="bankrupt_workers=1",
            repair_history=history,
            now=1_900_000_600,
        )
        assert d_bankrupt.outcome == "escalated_l3"
        assert d_bankrupt.escalation_level == "L3_ANTIGRAVITY"
        assert ledger.get_summary()["bankrupt_workers"] == 1


def test_repair_agent_suppresses_benign_scanner_4xx_and_escalates_http_500_in_sentinel(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "sentinel_repair.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    def mock_http(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5:3b"}]})
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok", "solana_enabled": True, "audit_receipt_enabled": True})
        if request.url.path.endswith("/discovery/resources"):
            return httpx.Response(200, json={"items": [], "pagination": {"total": 0}})
        if request.url.path.endswith("/discovery/listing-status"):
            return httpx.Response(200, json={"items": []})
        return httpx.Response(200, json={})

    caddy_lines = [
        # Benign external scanner POST / 404 (2x) -> auto-suppressed by L1 playbook!
        json.dumps({"status": 404, "duration": 0.002, "request": {"method": "POST", "uri": "/", "headers": {"User-Agent": ["AgentServiceRanking-Monitor/1.0"]}}}),
        json.dumps({"status": 404, "duration": 0.002, "request": {"method": "POST", "uri": "/", "headers": {"User-Agent": ["AgentServiceRanking-Monitor/1.0"]}}}),
        # Real application HTTP 500 -> NEVER suppressed; escalated to L3_ANTIGRAVITY with diagnostic_bundle!
        json.dumps({"status": 500, "duration": 0.15, "request": {"method": "POST", "uri": "/api/v1/extract_structured_json", "headers": {"User-Agent": ["RealBuyerSDK/2.0"]}}}),
    ]

    cfg = X402Config(
        network="eip155:8453",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        facilitator_url="https://facilitator.payai.network",
        public_base_url="https://ai-agentz.com",
    )
    sentinel = Sentinel24x7(db_path=db_path, x402_config=cfg)
    with httpx.Client(transport=httpx.MockTransport(mock_http)) as client:
        repair_agent = AutonomousRepairAgent(
            db_path=db_path,
            cmd_runner=lambda *a, **kw: (0, "Traceback: ValueError in extractor\n", ""),
            http_client=client,
        )
        res = sentinel.run_scan(
            now=1_900_000_000,
            caddy_log_lines=caddy_lines,
            http_client=client,
            send_email_alerts=False,
            repair_agent=repair_agent,
        )

    snap = res["queue_snapshot"]
    # Benign POST / 404 was auto-suppressed (NOT in open_problems)
    open_fps = {e["fingerprint"] for e in snap["open_problems"]}
    assert "caddy_http_error:POST /:404" not in open_fps
    assert any(e["fingerprint"] == "caddy_http_error:POST /:404" for e in snap["recent_auto_repairs"])

    # Real HTTP 500 was escalated to L3_ANTIGRAVITY with diagnostic_bundle!
    assert "caddy_http_error:POST /api/v1/*:500" in open_fps
    l3_list = snap["l3_escalations"]
    assert len(l3_list) == 1
    assert l3_list[0]["repair_playbook"] == "kb_l3_code_or_500_bug"
    assert l3_list[0]["diagnostic_bundle"]["recent_error_lines"] == ["Traceback: ValueError in extractor"]
    assert res["scan_summary"]["auto_repaired_count"] == 1
    assert res["scan_summary"]["l3_escalated_count"] == 1


def test_repair_agent_auto_triages_low_volume_unpaid_404_but_escalates_paid_or_spike_404(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "repair_404.db"
    SwarmLedger(db_path)

    def ok_http(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok", "solana_enabled": True, "audit_receipt_enabled": True})
        return httpx.Response(200, json={})

    with httpx.Client(transport=httpx.MockTransport(ok_http)) as client:
        agent = AutonomousRepairAgent(
            db_path=db_path,
            cmd_runner=lambda *a, **kw: (0, "active\n", ""),
            http_client=client,
        )
        history: dict[str, list[int]] = {}

        # Low-volume (2x) unpaid 404 while /health is 200 OK -> L1 auto-suppressed
        d_benign = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:GET /api/v1/*:404",
            kind="PROBLEM",
            severity="HIGH",
            evidence="Caddy access log recorded 2 response(s) with HTTP 404 on `GET /api/v1/*` (paid_attempt=False, sample User-Agent='Mozilla/5.0').",
            repair_history=history,
            now=1_900_000_000,
        )
        assert d_benign.outcome == "suppressed_benign"
        assert d_benign.auto_fixed is True
        assert d_benign.escalation_level == "NONE"

        # Paid 404 -> MUST escalate L3_ANTIGRAVITY!
        d_paid = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:POST /api/v1/*:404",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="Caddy access log recorded 1 response(s) with HTTP 404 on `POST /api/v1/*` (paid_attempt=True, sample User-Agent='BuyerSDK/1.0').",
            repair_history=history,
            now=1_900_000_010,
        )
        assert d_paid.outcome == "escalated_l3"
        assert d_paid.escalation_level == "L3_ANTIGRAVITY"

        # High-volume (>=5x) unpaid 404 spike -> MUST escalate L3_ANTIGRAVITY!
        d_spike = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:GET /api/v1/*:404",
            kind="PROBLEM",
            severity="HIGH",
            evidence="Caddy access log recorded 6 response(s) with HTTP 404 on `GET /api/v1/*` (paid_attempt=False, sample User-Agent='BuyerSDK/1.0').",
            repair_history=history,
            now=1_900_000_020,
        )
        assert d_spike.outcome == "escalated_l3"
        assert d_spike.escalation_level == "L3_ANTIGRAVITY"

