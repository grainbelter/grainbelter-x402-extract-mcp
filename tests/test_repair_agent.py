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

        # High-volume (>=5x) unpaid 404 spike from SDK/API client -> MUST escalate L3_ANTIGRAVITY!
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

        # High-volume (>=5x) unpaid browser-UA GET /api/v1/* 404 directory scanner -> L1 auto-suppressed
        d_browser_scan = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:GET /api/v1/*:404",
            kind="PROBLEM",
            severity="HIGH",
            evidence="Caddy access log recorded 14 response(s) with HTTP 404 on `GET /api/v1/*` (paid_attempt=False, sample User-Agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0').",
            repair_history=history,
            now=1_900_000_030,
        )
        assert d_browser_scan.outcome == "suppressed_benign"
        assert d_browser_scan.auto_fixed is True
        assert d_browser_scan.escalation_level == "NONE"


def test_repair_agent_redacts_api_keys_and_client_secrets() -> None:
    raw = (
        "gemini=AIzaSyDummyKey1234567890abcdef "
        "stripe=rk_live_AbCdEfGhIjKlMnOpQrStUv "
        "pypi=pypi-AgEIcHlwaS5vcmcTestToken1234 "
        "npm=npm_AbCdEfGhIjKlMnOpQrStUv "
        '{"client_secret": "super_secret_oauth_val"}'
    )
    redacted = redact_secrets(raw)
    assert "AIzaSyDummyKey" not in redacted
    assert "rk_live_AbCd" not in redacted
    assert "pypi-AgEI" not in redacted
    assert "npm_AbCd" not in redacted
    assert "super_secret_oauth_val" not in redacted


def test_repair_agent_bridge_service_and_db_maintenance_playbooks(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.db"
    SwarmLedger(db_path)
    bridge_db = tmp_path / "bridge.db"
    conn = sqlite3.connect(str(bridge_db))
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("CREATE TABLE oauth_pending_auth (txn_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)")
    conn.execute("CREATE TABLE oauth_codes (code TEXT PRIMARY KEY, expires_at REAL NOT NULL)")
    conn.execute("CREATE TABLE oauth_access_tokens (token TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)")
    conn.execute("CREATE TABLE oauth_refresh_tokens (token TEXT PRIMARY KEY, expires_at INTEGER)")
    conn.execute("INSERT INTO oauth_pending_auth VALUES ('old_txn', 100)")
    conn.execute("INSERT INTO oauth_pending_auth VALUES ('live_txn', 2000000000)")
    conn.execute("INSERT INTO oauth_codes VALUES ('old_code', 100.0)")
    conn.execute("INSERT INTO oauth_access_tokens VALUES ('old_tok', 100)")
    conn.execute("INSERT INTO oauth_access_tokens VALUES ('live_tok', 2000000000)")
    conn.execute("INSERT INTO oauth_refresh_tokens VALUES ('forever_ref', NULL)")
    conn.commit()
    conn.close()

    state = {"bridge_ok": False, "restarted": []}

    def fake_cmd(args: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
        if args[:2] == ["systemctl", "restart"]:
            state["restarted"].append(args[2])
            if args[2] == "agy-bridge-mcp.service":
                state["bridge_ok"] = True
            return 0, "", ""
        if args[:2] == ["systemctl", "is-active"]:
            return 0, "active\n", ""
        return 0, "", ""

    def fake_http(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if u == "http://127.0.0.1:8005/health" or u == "https://mcpmultitool.com/bridge/health":
            if state["bridge_ok"]:
                return httpx.Response(200, json={"status": "ok", "service": "agy-bridge-mcp", "journal_mode": "wal"})
            return httpx.Response(503, json={"status": "down"})
        if u.endswith("/.well-known/oauth-authorization-server"):
            return httpx.Response(200, json={"authorization_endpoint": "https://mcpmultitool.com/authorize"})
        return httpx.Response(200, json={"status": "ok"})

    with httpx.Client(transport=httpx.MockTransport(fake_http)) as client:
        agent = AutonomousRepairAgent(
            db_path=db_path,
            bridge_db_path=bridge_db,
            cmd_runner=fake_cmd,
            http_client=client,
        )
        history: dict[str, list[int]] = {}

        # 1. Bridge service unhealthy -> restarts agy-bridge-mcp.service and verifies 200 OK
        d_svc = agent.evaluate_and_repair(
            fingerprint="bridge_service_unhealthy",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="127.0.0.1:8005/health failed",
            repair_history=history,
            now=1_900_000_000,
        )
        assert d_svc.outcome == "resolved"
        assert d_svc.auto_fixed is True
        assert state["restarted"] == ["agy-bridge-mcp.service"]

        # 2. Bridge DB expired OAuth pruning + WAL checkpoint preserves live tokens & refresh tokens!
        d_db = agent.evaluate_and_repair(
            fingerprint="bridge_oauth_expired_bloat",
            kind="ISSUE",
            severity="INFO",
            evidence="Expired OAuth rows accumulated",
            repair_history=history,
            now=1_900_000_010,
        )
        assert d_db.outcome == "resolved"
        assert d_db.auto_fixed is True

    conn = sqlite3.connect(str(bridge_db))
    assert conn.execute("SELECT txn_id FROM oauth_pending_auth").fetchall() == [("live_txn",)]
    assert conn.execute("SELECT code FROM oauth_codes").fetchall() == []
    assert conn.execute("SELECT token FROM oauth_access_tokens").fetchall() == [("live_tok",)]
    assert conn.execute("SELECT token FROM oauth_refresh_tokens").fetchall() == [("forever_ref",)]
    conn.close()


def test_repair_agent_ollama_recovery_unblocks_worker_unfreeze_and_disk_systemd_playbooks(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ollama_disk.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE workers SET status = 'frozen', consecutive_error_count = 3 WHERE worker_id = 'tier1-ollama-primary'")
    conn.commit()
    conn.close()

    state = {"ollama_up": False, "disk_pct": 88.0, "caddy_valid": True, "unit_active": False, "cmds": []}

    def fake_cmd(args: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
        state["cmds"].append(args)
        if args[:3] == ["systemctl", "restart", "ollama.service"]:
            state["ollama_up"] = True
            return 0, "", ""
        if args[:2] == ["journalctl", "--vacuum-time=7d"]:
            state["disk_pct"] = 42.0
            return 0, "Vacuuming done, freed 500M\n", ""
        if args[:2] == ["caddy", "validate"]:
            return (0, "Valid configuration\n", "") if state["caddy_valid"] else (1, "", "bad config")
        if args[:3] == ["systemctl", "start", "x402-watchdog.timer"]:
            state["unit_active"] = True
            return 0, "", ""
        if args[:2] == ["systemctl", "is-active"]:
            if args[2] == "x402-watchdog.timer":
                return (0, "active\n", "") if state["unit_active"] else (3, "inactive\n", "")
            return 0, "active\n", ""
        return 0, "", ""

    def fake_http(req: httpx.Request) -> httpx.Response:
        if req.url.path in ("/api/tags", "/api/ps"):
            if state["ollama_up"]:
                return httpx.Response(200, json={"models": [{"name": "qwen2.5:3b"}]})
            return httpx.Response(503)
        if req.url.path == "/api/generate":
            return httpx.Response(200, json={"response": "ok"})
        return httpx.Response(200, json={"status": "ok"})

    with httpx.Client(transport=httpx.MockTransport(fake_http)) as client:
        agent = AutonomousRepairAgent(
            db_path=db_path,
            cmd_runner=fake_cmd,
            http_client=client,
            disk_pct_reader=lambda _p: state["disk_pct"],
        )
        history: dict[str, list[int]] = {}

        # 1. Worker frozen WHILE Ollama is down -> auto-restarts Ollama, re-warms, AND unfreezes worker!
        d_wk = agent.evaluate_and_repair(
            fingerprint="worker_circuit_breaker_tripped",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="frozen_workers=1",
            repair_history=history,
            now=1_900_000_000,
        )
        assert d_wk.outcome == "resolved"
        assert d_wk.auto_fixed is True
        assert ledger.get_summary()["active_workers"] == 1

        # 2. Disk pressure -> runs journalctl vacuum + WAL checkpoint -> drops to 42% -> resolved!
        d_disk = agent.evaluate_and_repair(
            fingerprint="disk_pressure_high",
            kind="ISSUE",
            severity="HIGH",
            evidence="disk=88%",
            repair_history=history,
            now=1_900_000_010,
        )
        assert d_disk.outcome == "resolved"
        assert d_disk.auto_fixed is True
        assert state["disk_pct"] == 42.0

        # 3. Inactive whitelisted timer -> auto-started and verified active
        d_tmr = agent.evaluate_and_repair(
            fingerprint="systemd_timer_inactive:x402-watchdog.timer",
            kind="PROBLEM",
            severity="HIGH",
            evidence="inactive",
            repair_history=history,
            now=1_900_000_020,
        )
        assert d_tmr.outcome == "resolved"
        assert d_tmr.auto_fixed is True

        # 4. Non-whitelisted financial sweep unit -> NEVER auto-restarted; MUST escalate L3!
        d_sweep = agent.evaluate_and_repair(
            fingerprint="systemd_unit_inactive:x402-treasury-sweep.service",
            kind="PROBLEM",
            severity="HIGH",
            evidence="inactive",
            repair_history=history,
            now=1_900_000_030,
        )
        assert d_sweep.outcome == "escalated_l3"
        assert d_sweep.escalation_level == "L3_ANTIGRAVITY"


def test_triad_adversarial_fixes_no_false_green_per_unit_cap_dry_run_and_redaction(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "triad_fixes.db"
    SwarmLedger(db_path)

    # 1. Extended redaction covers Resend keys, OAuth access/refresh tokens, and ?code= query params
    raw_secret = (
        "resend=re_AbCdEfGhIjKlMnOpQrSt "
        '{"access_token": "tok_live_secret_123", "refresh_token": "ref_live_secret_456"} '
        "GET /authorize?code=authcode_9999&state=xyz"
    )
    cleaned = redact_secrets(raw_secret)
    assert "re_AbCdEfGh" not in cleaned
    assert "tok_live_secret_123" not in cleaned
    assert "ref_live_secret_456" not in cleaned
    assert "authcode_9999" not in cleaned

    restarts: list[str] = []

    def fake_cmd(args: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
        if args[:2] == ["systemctl", "restart"]:
            restarts.append(args[2])
        return 0, "active\n", ""

    def all_ok_http(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/health" or req.url.path == "/bridge/health":
            return httpx.Response(200, json={"status": "ok", "service": "agy-bridge-mcp", "journal_mode": "wal"})
        if req.url.path == "/.well-known/oauth-authorization-server":
            return httpx.Response(200, json={"authorization_endpoint": "https://mcpmultitool.com/authorize"})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(all_ok_http)) as client:
        agent = AutonomousRepairAgent(
            db_path=db_path,
            cmd_runner=fake_cmd,
            http_client=client,
            max_repairs_per_window=2,
        )
        history: dict[str, list[int]] = {}

        # 2. Protocol/contract external E2E failure MUST escalate L3 even when /health is 200 OK!
        d_contract = agent.evaluate_and_repair(
            fingerprint="colab_e2e_probe_failed:mcp,rest_402",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="mcp_tools_list_http_403",
            repair_history=history,
            now=1_900_000_000,
        )
        assert d_contract.outcome == "escalated_l3"
        assert d_contract.auto_fixed is False
        assert d_contract.escalation_level == "L3_ANTIGRAVITY"

        # 3. Potential auth bypass on mcpmultitool.com MUST escalate L3 immediately without restart!
        d_bypass = agent.evaluate_and_repair(
            fingerprint="bridge_external_probe_failed:auth_bypass",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="bridge_mcp_slash_expected_401_got_200",
            repair_history=history,
            now=1_900_000_010,
        )
        assert d_bypass.outcome == "escalated_l3"
        assert d_bypass.escalation_level == "L3_ANTIGRAVITY"
        assert restarts == []

        # 4. Per-unit flap cap stops 3rd restart even across 3 DIFFERENT fingerprints for the same unit!
        def down_http(req: httpx.Request) -> httpx.Response:
            return httpx.Response(503)

    with httpx.Client(transport=httpx.MockTransport(down_http)) as down_client:
        agent_down = AutonomousRepairAgent(
            db_path=db_path,
            cmd_runner=fake_cmd,
            http_client=down_client,
            max_repairs_per_window=2,
        )
        h_unit: dict[str, list[int]] = {}
        agent_down.evaluate_and_repair(
            fingerprint="caddy_http_error:POST /mcp:502",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="502",
            repair_history=h_unit,
            now=1_900_000_100,
        )
        agent_down.evaluate_and_repair(
            fingerprint="caddy_http_error:POST /api/v1/*:502",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="502",
            repair_history=h_unit,
            now=1_900_000_110,
        )
        d3 = agent_down.evaluate_and_repair(
            fingerprint="caddy_http_error:POST /a2a:502",
            kind="PROBLEM",
            severity="CRITICAL",
            evidence="502",
            repair_history=h_unit,
            now=1_900_000_120,
        )
        assert d3.outcome == "escalated_l3"
        assert restarts.count("x402-extract-mcp.service") == 2

        # 5. dry_run=True NEVER mutates WAL or claims auto_fixed=True
        dry_agent = AutonomousRepairAgent(
            db_path=db_path,
            cmd_runner=fake_cmd,
            http_client=down_client,
            dry_run=True,
        )
        d_wal = dry_agent.evaluate_and_repair(
            fingerprint="wal_or_disk_pressure",
            kind="ISSUE",
            severity="MEDIUM",
            evidence="wal=70MB",
            repair_history={},
            now=1_900_000_200,
        )
        assert d_wal.auto_fixed is False
        assert d_wal.outcome == "not_applicable"

    # 6. Append-only redacted JSONL audit trail was recorded
    audit_file = tmp_path / "repair_audit.jsonl"
    assert audit_file.is_file()
    lines = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) >= 3
    assert any(r["fingerprint"] == "bridge_external_probe_failed:auth_bypass" for r in lines)


def test_unpaid_root_post_404_scanner_auto_triages_l1(tmp_path: Path) -> None:
    """Cycle #8: unpaid POST /:404 scanner bursts (unknown/browser UA) auto-triage L1; paid/SDK still escalate L3."""
    db_path = tmp_path / "ledger.db"
    db_path.write_bytes(b"")

    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "ok"})

    def fake_cmd(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        return 0, "active\n", ""

    with httpx.Client(transport=httpx.MockTransport(ok_handler)) as ok_client:
        agent = AutonomousRepairAgent(db_path=db_path, cmd_runner=fake_cmd, http_client=ok_client)

        d_unknown = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:POST /:404",
            kind="PROBLEM",
            severity="HIGH",
            evidence="Caddy access log recorded 5 response(s) with HTTP 404 on `POST /` (paid_attempt=False, sample User-Agent='unknown').",
            repair_history={},
            now=1_900_000_300,
        )
        assert d_unknown.tier == "L1_AUTO"
        assert d_unknown.auto_fixed is True
        assert d_unknown.escalation_level == "NONE"

        d_sdk = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:POST /:404",
            kind="PROBLEM",
            severity="HIGH",
            evidence="Caddy access log recorded 5 response(s) with HTTP 404 on `POST /` (paid_attempt=False, sample User-Agent='x402-BuyerSDK/2.0').",
            repair_history={},
            now=1_900_000_305,
        )
        assert d_sdk.tier == "L3_ESCALATE"
        assert d_sdk.escalation_level == "L3_ANTIGRAVITY"

        d_paid = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:POST /:404",
            kind="PROBLEM",
            severity="HIGH",
            evidence="Caddy access log recorded 5 response(s) with HTTP 404 on `POST /` (paid_attempt=True, sample User-Agent='unknown').",
            repair_history={},
            now=1_900_000_310,
        )
        assert d_paid.tier == "L3_ESCALATE"
        assert d_paid.escalation_level == "L3_ANTIGRAVITY"

        # Low-volume (<5x) unpaid HTTP 499 client-closed-request probe -> L1 auto-triage
        d_499_low = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:POST /api/v1/*:499",
            kind="PROBLEM",
            severity="HIGH",
            evidence="Caddy access log recorded 4 response(s) with HTTP 499 on `POST /api/v1/*` (paid_attempt=False, sample User-Agent='SettledProbe/0.1').",
            repair_history={},
            now=1_900_000_320,
        )
        assert d_499_low.tier == "L1_AUTO"
        assert d_499_low.auto_fixed is True

        # High-volume (>=5x) HTTP 499 spike still escalates to L3 (could signal latency/timeout)
        d_499_spike = agent.evaluate_and_repair(
            fingerprint="caddy_http_error:POST /api/v1/*:499",
            kind="PROBLEM",
            severity="HIGH",
            evidence="Caddy access log recorded 6 response(s) with HTTP 499 on `POST /api/v1/*` (paid_attempt=False, sample User-Agent='SettledProbe/0.1').",
            repair_history={},
            now=1_900_000_325,
        )
        assert d_499_spike.tier == "L3_ESCALATE"
        assert d_499_spike.escalation_level == "L3_ANTIGRAVITY"

