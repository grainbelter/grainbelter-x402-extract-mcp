"""Tests for HorizonScout (`swarm/horizon_scout.py`) and MarketIntelligenceAgent (`swarm/market_strategist.py`)
and their automated integration into the 8:00 AM CST Daily Briefing (`swarm/growth_strategist.py`).
"""

from __future__ import annotations

import configparser
import json
from pathlib import Path

import httpx

from finance.ledger import SwarmLedger
from server.x402_middleware import X402Config
from swarm.growth_strategist import GrowthStrategist
from swarm.horizon_scout import HorizonScout
from swarm.market_strategist import MarketIntelligenceAgent

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_horizon_scout_anticipates_4_step_risks_and_autofixes_server_json_drift(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "horizon.db"
    SwarmLedger(db_path)

    # Create a drifted server.json still pointing to sslip.io while PUBLIC_BASE_URL switched to a custom domain
    srv_json = tmp_path / "server.json"
    srv_json.write_text(
        json.dumps(
            {
                "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
                "name": "io.github.demo/x402-extract-mcp",
                "description": "12 deterministic x402 USDC MCP tools.",
                "version": "1.0.0",
                "remotes": [{"type": "streamable-http", "url": "https://203-0-113-10.sslip.io/mcp"}],
            }
        ),
        encoding="utf-8",
    )

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/api/tags"):
            return httpx.Response(200, json={"models": [{"name": "qwen2.5:3b"}]})
        if "/free-credits" in url:
            return httpx.Response(200, json={"status": "low", "exhausted": False})
        if "mainnet.base.org" in url:
            # 0.00015 ETH -> 10 sweep runs (< 30 warning threshold)
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": hex(150_000_000_000_000)})
        return httpx.Response(404)

    # Case A: Ephemeral sslip.io host triggers Step +3 gatekeeper foresight
    cfg_sslip = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        facilitator_url="https://facilitator.payai.network",
        base_rpc_url="https://mainnet.base.org",
        public_base_url="https://203-0-113-10.sslip.io",
    )
    scout_sslip = HorizonScout(
        db_path=db_path,
        server_json_path=srv_json,
        x402_config=cfg_sslip,
    )
    with httpx.Client(transport=httpx.MockTransport(_mock_handler)) as client:
        rep_a = scout_sslip.evaluate(
            auto_fix=False,
            now=1_900_000_000,
            http_client=client,
            tls_expiry_probe=lambda _h: 5.5,
        )
    fids_a = {f["finding_id"] for f in rep_a["findings"]}
    assert "h1-tool-canaries-green" in fids_a
    assert "h2-payai-credits-cliff" in fids_a
    assert "h2-sweep-gas-runway-low" in fids_a
    assert "h3-ephemeral-host-policy-gatekeeper" in fids_a
    assert "h3-tls-cert-expiry-soon" in fids_a

    # Case B: Operator switches to custom domain https://mcp.x402guard.ai with --auto-fix
    # -> HorizonScout pre-emptively syncs server.json remote URL!
    cfg_custom = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        facilitator_url="https://facilitator.payai.network",
        facilitator_fallback_urls=("https://api.cdp.coinbase.com/platform/v2/x402",),
        base_rpc_url="https://mainnet.base.org",
        public_base_url="https://mcp.x402guard.ai",
    )
    scout_custom = HorizonScout(
        db_path=db_path,
        server_json_path=srv_json,
        x402_config=cfg_custom,
    )
    with httpx.Client(transport=httpx.MockTransport(_mock_handler)) as client:
        rep_b = scout_custom.evaluate(
            auto_fix=True,
            persist_path=tmp_path / "horizon_report_latest.json",
            now=1_900_000_000,
            http_client=client,
            tls_expiry_probe=lambda _h: 75.0,
        )
    assert any("synced_server_json_remote:https://mcp.x402guard.ai/mcp" in fx for fx in rep_b["auto_fixes_applied"])
    updated_srv = json.loads(srv_json.read_text(encoding="utf-8"))
    assert updated_srv["remotes"][0]["url"] == "https://mcp.x402guard.ai/mcp"


def test_market_strategist_benchmarks_competitors_and_integrates_into_morning_brief(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "market_brief.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)
    ledger.record_demand_signal("mcp_unmet", "pdf_invoice_audit", now=1_900_000_000)

    def _market_mock(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/discovery/stats":
            return httpx.Response(
                200,
                json={
                    "merchants": {"hosts": 2487, "catalogEntries": 22614},
                    "settlements": {"last24h": 28513, "last30d": 620404},
                    "uptime": {"24h": 71.75, "avgResponseMs": 554},
                },
            )
        if path == "/discovery/resources":
            return httpx.Response(
                200,
                json={
                    "pagination": {"total": 4},
                    "items": [
                        {
                            "resource": "https://mythos.minia2a.uk/mcp",
                            "serviceName": "Mythos x402 Toolkit",
                            "toolName": "taskmarket_receipt",
                            "description": "TaskMarket payout receipt check",
                            "tags": ["receipt"],
                            "accepts": [
                                {
                                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                                    "amount": "2000",
                                    "payTo": "0x1111111111111111111111111111111111111111",
                                }
                            ],
                        },
                        {
                            "resource": "https://mcp.f1ow.com/x402",
                            "serviceName": "f1ow",
                            "toolName": "catalysts_etf_flows",
                            "description": "Crypto ETF flow scraper and html parser",
                            "tags": ["extract"],
                            "accepts": [
                                {
                                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                                    "amount": "10000",
                                    "payTo": "0x2222222222222222222222222222222222222222",
                                }
                            ],
                        },
                        {
                            "resource": "https://signals.example.com/mcp",
                            "serviceName": "Alpha Signals",
                            "toolName": "market_news",
                            "description": "Crypto headlines",
                            "tags": ["news"],
                            "accepts": [
                                {
                                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                                    "amount": "5000",
                                    "payTo": "0x3333333333333333333333333333333333333333",
                                }
                            ],
                        },
                    ],
                },
            )
        if path == "/v0.1/servers":
            return httpx.Response(
                200,
                json={
                    "servers": [
                        {"server": {"name": "ai.firmbrain/x402-services"}},
                        {"server": {"name": "ai.tensorfeed/x402-base-mcp"}},
                    ]
                },
            )
        return httpx.Response(404)

    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        facilitator_url="https://facilitator.payai.network",
        public_base_url="https://203-0-113-10.sslip.io",
    )

    # Save both HorizonScout and MarketIntelligenceAgent reports into tmp_path (same dir as db_path)
    with httpx.Client(transport=httpx.MockTransport(_market_mock)) as client:
        mkt = MarketIntelligenceAgent(db_path=db_path, x402_config=cfg).analyze_market(
            persist_path=tmp_path / "market_intel_latest.json",
            now=1_900_000_000,
            http_client=client,
        )
        HorizonScout(db_path=db_path, x402_config=cfg).evaluate(
            auto_fix=False,
            persist_path=tmp_path / "horizon_report_latest.json",
            now=1_900_000_000,
            http_client=client,
            tls_expiry_probe=lambda _h: 80.0,
        )

    assert mkt["ecosystem_pulse"]["settlements_24h"] == 28513
    assert mkt["base_mainnet_mcp_landscape"]["distinct_competitor_hosts"] == 3
    assert mkt["base_mainnet_mcp_landscape"]["pricing_benchmark"]["competitor_median_atomic"] == 5000
    assert "financial_checkout_guardrail" in mkt["base_mainnet_mcp_landscape"]["lowest_competition_whitespace"]

    # Verify GrowthStrategist automatically ingests both reports into the Morning Briefing!
    brief = GrowthStrategist(db_path=db_path, use_llm_note=False).generate_brief(
        persist=True,
        now=1_900_000_100,
    )
    payload = brief.as_dict()
    assert payload["horizon_scout_report"] is not None
    assert payload["market_intelligence_report"] is not None
    assert "## HorizonScout: 3–4 Steps Ahead & Pre-Emptive Fixes" in brief.summary_markdown
    assert "## Market & Competitive Strategy Brief" in brief.summary_markdown
    assert "28,513" in brief.summary_markdown


def test_horizon_and_market_systemd_units_are_valid() -> None:
    systemd_dir = REPO_ROOT / "deploy" / "systemd"
    for base in ("x402-horizon-scout", "x402-market-intel", "x402-watchdog"):
        svc_p = systemd_dir / f"{base}.service"
        tmr_p = systemd_dir / f"{base}.timer"
        assert svc_p.is_file() and tmr_p.is_file()

        sp = configparser.ConfigParser(interpolation=None)
        sp.read_string(svc_p.read_text(encoding="utf-8"))
        assert sp["Service"]["ProtectHome"] == "true"
        if base in ("x402-horizon-scout", "x402-watchdog"):
            assert sp["Service"]["NoNewPrivileges"] == "true"
            inacc = sp["Service"]["InaccessiblePaths"]
            assert "-/etc/x402-treasury.env" in inacc
            assert "-/etc/x402-mcp-registry.pem" in inacc

        tp = configparser.ConfigParser(interpolation=None)
        tp.read_string(tmr_p.read_text(encoding="utf-8"))
        assert tp["Timer"]["Persistent"] == "true"
        if base != "x402-watchdog":
            assert "America/Chicago" in tp["Timer"]["OnCalendar"]


def test_market_strategist_paginates_multi_page_bazaar_and_renders_dashboard_ops_card(
    tmp_path: Path, monkeypatch: object
) -> None:
    from starlette.testclient import TestClient
    from server.main import create_app
    from server.x402_middleware import build_full_pricing_registry

    monkeypatch.setenv("METRICS_AUTH_TOKEN", "ops-secret-token")  # type: ignore[attr-defined]
    db_path = tmp_path / "paginated_market.db"
    ledger = SwarmLedger(db_path)
    our_pay_to = "0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E"
    our_tools = [s.tool_name for s in build_full_pricing_registry().list_active()]

    # Build 200 competitor items on page 0 (including a $999,999 malformed outlier) + 12 of our tools on page 1
    page0_items = [
        {
            "resource": f"https://comp-{i % 5}.example.com/mcp",
            "serviceName": f"CompService{i % 5}",
            "toolName": f"extract_item_{i}",
            "description": "Generic html scraper",
            "tags": ["extract"],
            "accepts": [
                {
                    "network": "eip155:8453",
                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "amount": "999999000000" if i == 0 else "4000",
                    "payTo": "0x1111111111111111111111111111111111111111",
                }
            ],
        }
        for i in range(200)
    ]
    page1_items = [
        {
            "resource": "https://ai-agentz.com/mcp",
            "serviceName": "x402-extract-mcp",
            "toolName": tname,
            "description": "Verified deterministic x402 tool",
            "tags": ["x402"],
            # Multi-chain accepts where Base Mainnet is accepts[1]
            "accepts": [
                {
                    "network": "solana:mainnet",
                    "asset": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
                    "amount": "2000",
                    "payTo": "So11111111111111111111111111111111111111112",
                },
                {
                    "network": "eip155:8453",
                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "amount": "2000",
                    "payTo": our_pay_to,
                },
            ],
        }
        for tname in our_tools
    ]
    http_our_items = [
        {
            "type": "http",
            "resource": f"https://ai-agentz.com/api/v1/{tname}",
            "accepts": [
                {
                    "network": "eip155:8453",
                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "amount": "5000",
                    "payTo": our_pay_to,
                }
            ],
        }
        for tname in our_tools
    ]
    offsets_seen: list[int] = []

    def _paged_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/discovery/stats":
            return httpx.Response(
                200,
                json={
                    "merchants": {"hosts": 2500, "catalogEntries": 23000},
                    "settlements": {"last24h": 30100, "last30d": 650000},
                    "uptime": {"24h": 72.1, "avgResponseMs": 540},
                },
            )
        if request.url.path == "/discovery/resources":
            if request.url.params.get("payTo"):
                return httpx.Response(200, json={"items": page1_items + http_our_items})
            if request.url.params.get("type") == "http":
                return httpx.Response(
                    200,
                    json={"pagination": {"total": len(http_our_items)}, "items": http_our_items},
                )
            offset = int(request.url.params.get("offset", "0"))
            offsets_seen.append(offset)
            items = page0_items if offset == 0 else (page1_items if offset == 200 else [])
            return httpx.Response(
                200,
                json={"pagination": {"total": 216}, "items": items},
            )
        if request.url.path == "/v0.1/servers":
            return httpx.Response(
                200,
                json={"servers": [{"server": {"name": "com.ai-agentz/x402-extract-mcp"}}]},
            )
        return httpx.Response(404)

    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=our_pay_to,
        facilitator_url="https://facilitator.payai.network",
        public_base_url="https://ai-agentz.com",
    )
    with httpx.Client(transport=httpx.MockTransport(_paged_handler)) as client:
        rep = MarketIntelligenceAgent(db_path=db_path, x402_config=cfg).analyze_market(
            persist_path=tmp_path / "market_intel_latest.json",
            now=1_900_000_000,
            http_client=client,
        )
        HorizonScout(db_path=db_path, x402_config=cfg).evaluate(
            auto_fix=False,
            persist_path=tmp_path / "horizon_report_latest.json",
            now=1_900_000_000,
            http_client=client,
            tls_expiry_probe=lambda _h: 89.5,
        )

    assert offsets_seen == [0, 200]
    expected_tools = len(our_tools)
    assert rep["base_mainnet_mcp_landscape"]["our_indexed_tools_count"] == expected_tools
    assert rep["competitive_position_score"] == 100.0
    # Outlier $999,999 filtered out -> median is 4000 atomic
    assert rep["base_mainnet_mcp_landscape"]["pricing_benchmark"]["competitor_median_atomic"] == 4000
    # Post-cutover strategic play acknowledges live tools on ai-agentz.com
    p1_move = rep["strategic_plays"][0]["strategic_move"]
    assert "ai-agentz.com" in p1_move
    assert "Complete custom domain attachment" not in p1_move

    # Verify /dashboard and /api/operator/pulse expose Autonomous Ops telemetry
    app = create_app(ledger=ledger, x402_config=cfg)
    with TestClient(app) as tc:
        r_dash = tc.get("/dashboard", headers={"Authorization": "Bearer ops-secret-token"})
        assert r_dash.status_code == 200
        assert "5. Autonomous Ops: Watchdog, HorizonScout &amp; Market Intel" in r_dash.text
        assert f"{expected_tools}/{expected_tools} tools in PayAI Bazaar" in r_dash.text

