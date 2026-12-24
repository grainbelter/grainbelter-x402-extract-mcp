"""Unit tests for zero-token VPS 8:00 AM CST Morning Briefing email builder and transports."""

from __future__ import annotations

import configparser
import json
from email.message import EmailMessage
from pathlib import Path

import httpx

from finance.ledger import SwarmLedger
from scripts.send_morning_briefing_email import (
    build_morning_briefing_email,
    detect_email_provider,
    dispatch_briefing_email,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_morning_briefing_email_renders_live_sections_and_supports_smtp_and_resend(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "email_brief.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    (tmp_path / "watchdog_state.json").write_text(
        json.dumps(
            {
                "healthy": True,
                "latest_snapshot": {
                    "healthy": True,
                    "services_healthy": True,
                    "auto_restarts_24h": 0,
                    "resources": {
                        "hot_wallet_eth": 0.003404,
                        "disk_used_pct": 4.94,
                        "mem_available_mb": 6780,
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "horizon_report_latest.json").write_text(
        json.dumps(
            {
                "generated_at": 1_900_000_000,
                "horizon_readiness_score": 93.0,
                "auto_fixes_applied": [],
                "findings": [
                    {
                        "finding_id": "h1-tool-canaries-green",
                        "severity": "INFO",
                        "status": "guarded",
                        "title": "All 12 Bazaar Schemas Green",
                        "preemptive_remedy": "Guarded every 30m.",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "market_intel_latest.json").write_text(
        json.dumps(
            {
                "generated_at": 1_900_000_000,
                "competitive_position_score": 100.0,
                "ecosystem_pulse": {"settlements_24h": 30017, "ecosystem_uptime_24h_pct": 72.05},
                "base_mainnet_mcp_landscape": {
                    "our_indexed_tools_count": 12,
                    "our_target_tools_count": 12,
                    "total_base_mainnet_mcp_entries": 192,
                },
                "strategic_plays": [
                    {
                        "priority": "P0",
                        "title": "Exploit 28% Downtime Gap",
                        "strategic_move": "Maintain 99.9%+ uptime on ai-agentz.com.",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    from server.billing import generate_api_key

    _raw_k, key_hash, key_pref = generate_api_key()
    ledger.provision_api_credit_key(
        key_hash=key_hash,
        key_prefix=key_pref,
        plan_id="agency_monthly",
        monthly_allowance=125_000,
        stripe_checkout_session_id="cs_live_brief_test_1",
        stripe_customer_id="cus_brief_1",
        stripe_subscription_id="sub_brief_1",
        now=1_900_000_000,
    )
    ledger.debit_api_credit_key(
        key_hash=key_hash,
        tool_name="evaluate_agent_deliverable",
        credits=5,
        now=1_900_000_050,
    )

    built = build_morning_briefing_email(
        db_path, public_base_url="https://ai-agentz.com", now=1_900_000_100
    )
    assert "[x402 Daily Briefing]" in built["subject"]
    assert "MRR: $349.00 (1 keys)" in built["subject"]
    assert "Watchdog: HEALTHY" in built["subject"]
    assert "Horizon: 93/100" in built["subject"]
    assert "12/12 tools indexed" in built["text"]
    assert "A2. MCPMULTITOOL.COM B2B SUBSCRIPTIONS" in built["text"]
    assert "#27 Escrow: 1 API (5 cr)" in built["text"]
    assert "30,017 settlements" in built["html"]
    assert "$349.00/mo" in built["html"]
    assert built["summary"]["b2b_mrr_usd_cents"] == 34900
    assert built["summary"]["active_b2b_keys"] == 1

    # 1. Provider auto-detection + Gmail App Password whitespace normalization
    assert detect_email_provider("re_live_12345") == "resend"
    assert detect_email_provider("abcd efgh ijkl mnop") == "smtp"

    captured_smtp: dict[str, object] = {}

    def _fake_smtp(
        msg: EmailMessage, host: str, port: int, user: str, pw: str
    ) -> None:
        captured_smtp["subject"] = msg["Subject"]
        captured_smtp["to"] = msg["To"]
        captured_smtp["host"] = host
        captured_smtp["port"] = port
        captured_smtp["user"] = user
        captured_smtp["pw"] = pw

    res_smtp = dispatch_briefing_email(
        subject=built["subject"],
        text_body=built["text"],
        html_body=built["html"],
        to_addrs=["owner@example.com"],
        secret="abcd efgh ijkl mnop",
        smtp_sender=_fake_smtp,
    )
    assert res_smtp["provider"] == "smtp"
    assert captured_smtp["pw"] == "abcdefghijklmnop"
    assert captured_smtp["user"] == "owner@example.com"

    # 2. Resend HTTPS API transport
    def _fake_resend(request: httpx.Request) -> httpx.Response:
        assert request.url == httpx.URL("https://api.resend.com/emails")
        assert request.headers["authorization"] == "Bearer re_test_key_999"
        payload = json.loads(request.content.decode("utf-8"))
        assert payload["to"] == ["owner@example.com"]
        return httpx.Response(200, json={"id": "email_123"})

    with httpx.Client(transport=httpx.MockTransport(_fake_resend)) as client:
        res_api = dispatch_briefing_email(
            subject=built["subject"],
            text_body=built["text"],
            html_body=built["html"],
            to_addrs=["owner@example.com"],
            secret="re_test_key_999",
            from_addr="briefing@ai-agentz.com",
            http_client=client,
        )
    assert res_api["provider"] == "resend"
    assert res_api["id"] == "email_123"


def test_morning_email_systemd_units_enforce_isolation_and_8am_cst() -> None:
    systemd_dir = REPO_ROOT / "deploy" / "systemd"
    svc = systemd_dir / "x402-morning-email.service"
    tmr = systemd_dir / "x402-morning-email.timer"
    assert svc.is_file() and tmr.is_file()

    sp = configparser.ConfigParser(interpolation=None)
    sp.read_string(svc.read_text(encoding="utf-8"))
    assert sp["Service"]["User"] == "x402swarm"
    assert sp["Service"]["ProtectSystem"] == "strict"
    assert sp["Service"]["NoNewPrivileges"] == "true"
    assert "-/etc/x402-treasury.env" in sp["Service"]["InaccessiblePaths"]

    tp = configparser.ConfigParser(interpolation=None)
    tp.read_string(tmr.read_text(encoding="utf-8"))
    assert tp["Timer"]["OnCalendar"] == "*-*-* 08:00:00 America/Chicago"
    assert tp["Timer"]["Persistent"] == "true"
