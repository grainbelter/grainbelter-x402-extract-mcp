"""Tests for the 3-Layer 24/7 Sentinel, Alerting & Opportunity System:
  - Layer 1: `swarm/sentinel_24x7.py` (empirical Caddy log forensics, Ollama warm-RAM auto-heal,
    Coinbase CDP + PayAI Bazaar checks, organic revenue & unmet demand opportunity alerts,
    and deduplicated email dispatch)
  - Layer 2: `scripts/colab_24x7_sentinel.py`, `colab/x402_24x7_colab_sentinel.ipynb`, and
    `/api/operator/sentinel` + `/ingest` + `/ack` routes in `server/main.py`.
"""

from __future__ import annotations

import configparser
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from eth_account import Account

from finance.ledger import SwarmLedger
from scripts.colab_24x7_sentinel import (
    CDP_DISCOVERY_URL,
    PAYAI_DISCOVERY_URL,
    run_sentinel_cycle,
)
from server.main import create_app
from server.x402_middleware import X402Config, build_full_pricing_registry
from swarm.extractor import ExtractorConfig, StructuredExtractor
from swarm.sentinel_24x7 import Sentinel24x7

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_sentinel_24x7_detects_caddy_errors_slow_latency_auto_warms_ollama_and_dedups_email(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BRIEFING_EMAIL_TO", "operator@example.com")
    monkeypatch.setenv("VPS_BRIEFING_EMAIL_SECRET", "re_test_mock_key")

    db_path = tmp_path / "sentinel.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    # Baseline scan #0 initializes organic_settled_transactions = 0
    warm_calls = {"count": 0}

    def _ollama_and_mkt_mock(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/api/ps"):
            # First check: model evicted from RAM; after generate: warm in RAM
            models = [{"name": "qwen2.5:3b"}] if warm_calls["count"] > 0 else []
            return httpx.Response(200, json={"models": models})
        if url.endswith("/api/generate"):
            warm_calls["count"] += 1
            return httpx.Response(200, json={"response": "ok"})
        if "/discovery/resources" in url:
            return httpx.Response(200, json={"pagination": {"total": 0}, "items": []})
        if "/discovery/listing-status" in url:
            return httpx.Response(200, json={"listed": True})
        return httpx.Response(404)

    emailed: list[dict[str, Any]] = []

    def _fake_email(**kwargs: Any) -> dict[str, Any]:
        emailed.append(kwargs)
        return {"provider": "mock", "to": kwargs["to_addrs"]}

    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        facilitator_url="https://facilitator.payai.network",
        public_base_url="https://ai-agentz.com",
    )
    sentinel = Sentinel24x7(db_path=db_path, x402_config=cfg)

    with httpx.Client(transport=httpx.MockTransport(_ollama_and_mkt_mock)) as client:
        r0 = sentinel.run_scan(
            now=1_900_000_000,
            caddy_log_lines=[],
            http_client=client,
            email_dispatcher=_fake_email,
        )
        assert warm_calls["count"] == 1
        assert r0["scan_summary"]["ollama_warm_in_ram"] is True

        # Record 1 organic third-party settlement + 1 unmet tool demand signal
        ledger.record_settlement(
            tx_id="0x" + "11" * 32,
            tool_name="base_onchain_intel",
            worker_id="tier1-ollama-primary",
            payer="0x2222222222222222222222222222222222222222",
            amount_atomic=8000,
            compute_cost_atomic=0,
        )
        ledger.record_demand_signal("mcp_unmet", "solana_whale_tracker", now=1_900_000_100)

        caddy_lines = [
            # Random internet scanner noise -> must be ignored
            json.dumps({"status": 404, "duration": 0.001, "request": {"method": "GET", "uri": "/wp-login.php", "headers": {"User-Agent": ["scanner"]}}}),
            # Expected unauthenticated 401 probes on API-key-gated billing endpoints -> must be ignored
            json.dumps({"status": 401, "duration": 0.005, "request": {"method": "GET", "uri": "/api/v1/billing/usage", "headers": {"User-Agent": ["Python-urllib/3.12"]}}}),
            json.dumps({"status": 401, "duration": 0.005, "request": {"method": "POST", "uri": "/api/v1/billing/portal", "headers": {"User-Agent": ["curl/8.5"]}}}),
            # Unknown self-declared unpaid directory crawler hitting 402 5x -> must be auto-ignored!
            *[
                json.dumps({"status": 402, "duration": 0.003, "request": {"method": "POST", "uri": "/api/v1/x402_cleanroom_pii_firewall", "headers": {"User-Agent": ["BrandNewDirectory/1.0 (unpaid crawler; never pays)"]}}})
                for _ in range(5)
            ],
            # Real MCP client 403 error -> PROBLEM (HIGH)
            json.dumps({"status": 403, "duration": 0.012, "request": {"method": "POST", "uri": "/mcp", "headers": {"User-Agent": ["CustomAgent/1.0"]}}}),
            # Slow 28.5s LLM call -> PROBLEM (HIGH)
            json.dumps({"status": 200, "duration": 28.5, "request": {"method": "POST", "uri": "/api/v1/summarize_structured_json", "headers": {"User-Agent": ["Settled/1.0"], "Payment-Signature": ["abc"]}}}),
            # 4 external 402 quotes without paid conversion when tested alone
        ]

        r1 = sentinel.run_scan(
            now=1_900_000_600,
            caddy_log_lines=caddy_lines,
            http_client=client,
            email_dispatcher=_fake_email,
        )
        snap = r1["queue_snapshot"]
        problem_fps = {p["fingerprint"] for p in snap["open_problems"]}
        opp_fps = {o["fingerprint"] for o in snap["open_opportunities"]}

        assert "caddy_http_error:GET /api/v1/*:401" not in problem_fps
        assert "caddy_http_error:POST /api/v1/*:401" not in problem_fps
        assert "funnel_unconverted_quotes:/api/v1/x402_cleanroom_pii_firewall" not in opp_fps
        assert "caddy_http_error:POST /mcp:403" in problem_fps
        assert "caddy_slow_latency:/api/v1/summarize_structured_json" in problem_fps
        assert "new_organic_revenue_milestone:1" in opp_fps
        assert "unmet_demand:mcp_unmet:solana_whale_tracker" in opp_fps
        assert len(emailed) == 1

        # Immediate repeat scan within 4h cooldown must NOT send duplicate spam email!
        sentinel.run_scan(
            now=1_900_000_900,
            caddy_log_lines=caddy_lines,
            http_client=client,
            email_dispatcher=_fake_email,
        )
        assert len(emailed) == 1


@pytest.mark.mcp_jsonrpc_signaling
@pytest.mark.anyio
async def test_operator_sentinel_endpoints_and_colab_24x7_cycle_integration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "test-operator-secret-token"
    monkeypatch.setenv("METRICS_AUTH_TOKEN", token)
    monkeypatch.setenv("BRIEFING_EMAIL_TO", "")

    seller = Account.create()
    ledger = SwarmLedger(tmp_path / "colab_int.db")
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=seller.address,
        facilitator_url="https://facilitator.payai.network",
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
    )

    async with app.app.state.mcp.session_manager.run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://ai-agentz.com",
        ) as async_app_client:
            # 1. Unauthenticated /api/operator/sentinel returns 401
            r_unauth = await async_app_client.get("/api/operator/sentinel")
            assert r_unauth.status_code == 401

            # Bridge sync httpx.Client used by colab_24x7_sentinel into our ASGI app + mocked CDP/PayAI/Ollama
            # Prepare deterministic sync responses by pre-fetching from async_app_client where needed,
            # or testing ingest + dashboard + ack directly and testing run_sentinel_cycle with MockTransport!
            r_health = await async_app_client.get("/health")
            r_mcp_list = await async_app_client.post(
                "/mcp",
                headers={
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                    "Origin": "https://colab.research.google.com",
                },
                json={"jsonrpc": "2.0", "id": "1", "method": "tools/list", "params": {}},
            )
            assert r_mcp_list.status_code == 200
            r_mcp_quote = await async_app_client.post(
                "/mcp",
                headers={
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                    "Origin": "https://colab.research.google.com",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": "2",
                    "method": "tools/call",
                    "params": {
                        "name": "validate_json_schema",
                        "arguments": {"payload": {"ok": True}, "json_schema": {"type": "object"}},
                    },
                },
            )
            r_rest_402 = await async_app_client.post(
                "/api/v1/validate_json_schema",
                json={"payload": {"ok": True}, "json_schema": {"type": "object"}},
            )
            r_shield = await async_app_client.get("/shield")
            r_verify = await async_app_client.get("/verify")
            r_jwks = await async_app_client.get("/.well-known/receipt-jwks.json")
            r_plans = await async_app_client.get("/api/v1/billing/plans")

            captured_ingest_payload: dict[str, Any] = {}

            def _colab_world_mock(req: httpx.Request) -> httpx.Response:
                u = str(req.url)
                if u == "http://127.0.0.1:11434/api/tags":
                    return httpx.Response(200, json={"models": [{"name": "qwen2.5:7b"}]})
                if u == "http://127.0.0.1:11434/api/generate":
                    idea = {
                        "title": "DeFi Token Rug-Risk & Liquidity Depth Check",
                        "evidence": "Top trending CDP endpoints are token safety & liquidity checks at $0.01 USDC.",
                        "recommended_action": "Add zero-cost DexScreener + Base bytecode rug-risk endpoint at $0.009.",
                    }
                    return httpx.Response(200, json={"response": json.dumps(idea)})
                if u.startswith(CDP_DISCOVERY_URL):
                    items = [
                        {"type": "http", "resource": f"https://ai-agentz.com/api/v1/tool_{i}", "accepts": [{"payTo": seller.address}]}
                        for i in range(16)
                    ] + [
                        {"type": "mcp", "resource": f"https://ai-agentz.com/mcp#tool_{i}", "accepts": [{"payTo": seller.address}]}
                        for i in range(16)
                    ] + [
                        {"type": "http", "resource": "https://peer.example/api/token_rug_check", "accepts": [{"network": "eip155:8453", "amount": "10000"}]}
                    ]
                    return httpx.Response(200, json={"pagination": {"total": len(items)}, "items": items})
                if u.startswith(PAYAI_DISCOVERY_URL):
                    items = [{"resource": f"https://ai-agentz.com/api/v1/t_{i}"} for i in range(32)]
                    return httpx.Response(200, json={"items": items})
                if req.url.path == "/health":
                    return httpx.Response(r_health.status_code, content=r_health.content, headers=r_health.headers)
                if req.url.path == "/mcp":
                    body = json.loads(req.content.decode("utf-8"))
                    src = r_mcp_list if body.get("method") == "tools/list" else r_mcp_quote
                    return httpx.Response(src.status_code, content=src.content, headers=src.headers)
                if req.url.path == "/api/v1/validate_json_schema":
                    return httpx.Response(r_rest_402.status_code, content=r_rest_402.content, headers=r_rest_402.headers)
                if req.url.path == "/shield":
                    return httpx.Response(r_shield.status_code, content=r_shield.content, headers=r_shield.headers)
                if req.url.path == "/verify":
                    return httpx.Response(r_verify.status_code, content=r_verify.content, headers=r_verify.headers)
                if req.url.path == "/.well-known/receipt-jwks.json":
                    return httpx.Response(r_jwks.status_code, content=r_jwks.content, headers=r_jwks.headers)
                if req.url.path == "/api/v1/billing/plans":
                    return httpx.Response(r_plans.status_code, content=r_plans.content, headers=r_plans.headers)
                if req.url.path.startswith("/.well-known/"):
                    return httpx.Response(200, json={"ok": True})
                if req.url.path == "/api/operator/sentinel/ingest":
                    assert req.headers.get("authorization") == f"Bearer {token}"
                    captured_ingest_payload.update(json.loads(req.content.decode("utf-8")))
                    return httpx.Response(201, json={"accepted": True})
                return httpx.Response(404)

            with httpx.Client(transport=httpx.MockTransport(_colab_world_mock)) as sync_mock:
                cycle_out = run_sentinel_cycle(
                    base_url="https://ai-agentz.com",
                    operator_token=token,
                    run_market_scan=True,
                    checks_completed=7,
                    runtime_tier="gpu:Tesla T4",
                    client=sync_mock,
                )
            assert cycle_out["probe"]["ok"] is True
            assert cycle_out["ingest_ok"] is True
            assert cycle_out["market_scan"]["cdp_our_count"] == 32
            assert cycle_out["market_scan"]["payai_our_count"] == 32
            assert len(captured_ingest_payload["events"]) == 1

            # Replay captured Colab payload into the real ASGI /api/operator/sentinel/ingest endpoint
            auth_hdr = {"Authorization": f"Bearer {token}"}
            r_ing = await async_app_client.post(
                "/api/operator/sentinel/ingest",
                headers=auth_hdr,
                json=captured_ingest_payload,
            )
            assert r_ing.status_code == 201
            assert r_ing.json()["ingested_events"] == 1

            # Verify /api/operator/sentinel and /dashboard reflect live Colab heartbeat + LLM opportunity
            r_snap = await async_app_client.get("/api/operator/sentinel", headers=auth_hdr)
            assert r_snap.status_code == 200
            snap_json = r_snap.json()
            assert snap_json["open_count"] == 1
            assert snap_json["colab_heartbeat"]["runtime_tier"] == "gpu:Tesla T4"
            assert "DeFi Token Rug-Risk" in snap_json["open_opportunities"][0]["title"]

            r_dash = await async_app_client.get("/dashboard", headers=auth_hdr)
            assert r_dash.status_code == 200
            assert "ONLINE (gpu:Tesla T4" in r_dash.text
            assert "DeFi Token Rug-Risk" in r_dash.text

            # Acknowledge event via /api/operator/sentinel/ack
            fp = snap_json["open_opportunities"][0]["fingerprint"]
            r_ack = await async_app_client.post(
                "/api/operator/sentinel/ack",
                headers=auth_hdr,
                json={"fingerprints": [fp], "note": "Queued for sprint evaluation by Antigravity"},
            )
            assert r_ack.status_code == 200
            assert r_ack.json()["acknowledged_count"] == 1

            r_snap2 = await async_app_client.get("/api/operator/sentinel", headers=auth_hdr)
            assert r_snap2.json()["open_count"] == 0


def test_sentinel_systemd_units_and_colab_notebook_json_valid() -> None:
    svc_path = REPO_ROOT / "deploy" / "systemd" / "x402-sentinel.service"
    tmr_path = REPO_ROOT / "deploy" / "systemd" / "x402-sentinel.timer"
    nb_path = REPO_ROOT / "colab" / "x402_24x7_colab_sentinel.ipynb"

    for unit in (svc_path, tmr_path):
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.read(unit, encoding="utf-8")
        assert "Unit" in cp

    nb = json.loads(nb_path.read_text(encoding="utf-8"))
    assert nb["nbformat"] == 4
    assert len(nb["cells"]) >= 3
    raw_nb = nb_path.read_text(encoding="utf-8")
    assert "PRIVATE KEY" not in raw_nb


@pytest.mark.mcp_jsonrpc_signaling
@pytest.mark.anyio
async def test_coinbase_bazaar_discovery_2026_protocol_and_trailing_backtick_rest_url(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "bazaar_compat.db")
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=Account.create().address,
        facilitator_url="https://facilitator.payai.network",
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
    )

    async with app.app.state.mcp.session_manager.run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://ai-agentz.com",
        ) as client:
            # 1. CoinbaseBazaarDiscovery/1.0 MCP 2026-07-28 server/discover returns 200 OK with all 16 tools
            r_disc = await client.post(
                "/mcp",
                headers={
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                    "Mcp-Protocol-Version": "2026-07-28",
                    "Mcp-Method": "server/discover",
                    "User-Agent": "CoinbaseBazaarDiscovery/1.0 (+https://docs.cdp.coinbase.com/x402)",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
            )
            assert r_disc.status_code == 200
            disc_tools = r_disc.json()["result"]["tools"]
            assert len(disc_tools) == 32

            # 2. Future Mcp-Protocol-Version on tools/list also succeeds (no HTTP 400)
            r_list = await client.post(
                "/mcp",
                headers={
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                    "Mcp-Protocol-Version": "2026-07-28",
                },
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert r_list.status_code == 200
            assert len(r_list.json()["result"]["tools"]) == 32

            # 3. Trailing backtick (%60) on GET /api/v1/<tool> returns 200 OK instead of 404
            r_tick = await client.get("/api/v1/extract_structured_json%60")
            assert r_tick.status_code == 200
            assert r_tick.json()["tool"] == "extract_structured_json"

            # 4. /llms.txt does not wrap bare REST endpoint URLs in backticks
            r_llms = await client.get("/llms.txt")
            assert r_llms.status_code == 200
            assert "`POST https://ai-agentz.com/api/v1/" not in r_llms.text
            assert "POST https://ai-agentz.com/api/v1/extract_structured_json " in r_llms.text


def test_sentinel_filters_x402station_uptime_probe_quotes() -> None:
    from swarm.sentinel_24x7 import analyze_caddy_json_logs

    lines = [
        json.dumps(
            {
                "status": 402,
                "duration": 0.012,
                "request": {
                    "method": "POST",
                    "uri": "/api/v1/validate_json_schema",
                    "headers": {
                        "User-Agent": [
                            "x402station/0.1 (+https://x402station.io) uptime-probe"
                        ]
                    },
                },
            }
        )
        for _ in range(25)
    ]
    summary = analyze_caddy_json_logs(lines)
    assert summary["monitored_requests"] == 25
    assert summary["quotes_402_by_ua"] == {}
    assert summary["quotes_402_by_uri"] == {}


def test_sentinel_filters_paidbybots_and_x402apis_probes_but_keeps_real_buyers() -> None:
    from swarm.sentinel_24x7 import _is_synthetic_or_unpaid_scanner_ua

    assert _is_synthetic_or_unpaid_scanner_ua("PaidByBotsProbe/1.0 (+https://paidbybots.com/contact)") is True
    assert _is_synthetic_or_unpaid_scanner_ua("x402apis-probe/0.1 (+https://x402apis.com)") is True
    assert _is_synthetic_or_unpaid_scanner_ua("python-requests/2.32.3") is False


def test_repair_agent_auto_triages_unpaid_root_404_burst_but_escalates_api_404_burst(tmp_path: Path) -> None:
    import time
    from swarm.repair_agent import AutonomousRepairAgent

    def _health_mock(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(404)

    agent = AutonomousRepairAgent(db_path=tmp_path / "ledger.db")
    with httpx.Client(transport=httpx.MockTransport(_health_mock)) as client:
        # 45x unpaid GET /:404 root web scanner burst -> L1 auto-triage
        dec_root = agent._handle_caddy_error(
            fingerprint="caddy_http_error:GET /:404",
            evidence="Caddy access log recorded 45 response(s) with HTTP 404 on `GET /` (paid_attempt=False, sample User-Agent='Mozilla/5.0').",
            repair_history={},
            client=client,
            now=int(time.time()),
        )
        assert dec_root.auto_fixed is True
        assert dec_root.escalation_level == "NONE"
        assert dec_root.tier == "L1_AUTO"

        # 45x unpaid POST /api/v1/*:404 API burst -> STILL escalates to L3_ANTIGRAVITY
        dec_api = agent._handle_caddy_error(
            fingerprint="caddy_http_error:POST /api/v1/*:404",
            evidence="Caddy access log recorded 45 response(s) with HTTP 404 on `POST /api/v1/*` (paid_attempt=False, sample User-Agent='python-requests/2.32.3').",
            repair_history={},
            client=client,
            now=int(time.time()),
        )
        assert dec_api.auto_fixed is False
        assert dec_api.escalation_level == "L3_ANTIGRAVITY"


        # 5x unpaid POST /api/v1/*:400 from PaidByBotsProbe directory crawler -> L1 auto-triage
        dec_crawler = agent._handle_caddy_error(
            fingerprint="caddy_http_error:POST /api/v1/*:400",
            evidence="Caddy access log recorded 5 response(s) with HTTP 400 on `POST /api/v1/*` (paid_attempt=False, sample User-Agent='PaidByBotsProbe/1.0 (+https://paidbybots.com/contact)').",
            repair_history={},
            client=client,
            now=int(time.time()),
        )
        assert dec_crawler.auto_fixed is True
        assert dec_crawler.escalation_level == "NONE"
        assert dec_crawler.tier == "L1_AUTO"


def test_sentinel_gha_heartbeat_uses_8h_stale_threshold(tmp_path: Path) -> None:
    from swarm.sentinel_24x7 import (
        DEFAULT_BRIDGE_SLOW_REQUEST_SECONDS,
        DEFAULT_COLAB_STALE_SECONDS,
        DEFAULT_GHA_STALE_SECONDS,
        _is_synthetic_or_unpaid_scanner_ua,
    )

    assert DEFAULT_GHA_STALE_SECONDS == 43_200
    assert DEFAULT_COLAB_STALE_SECONDS == 2_700
    assert DEFAULT_BRIDGE_SLOW_REQUEST_SECONDS == 300.0
    assert _is_synthetic_or_unpaid_scanner_ua("x402-census/0.1 (+https://goodmeta.co)") is True
    assert _is_synthetic_or_unpaid_scanner_ua("Mozilla/5.0 (x402 census)") is True
    assert _is_synthetic_or_unpaid_scanner_ua("FideRail-LivenessProbe/2.0") is True
    assert _is_synthetic_or_unpaid_scanner_ua("phoenix402-radar/1.0") is True
    assert _is_synthetic_or_unpaid_scanner_ua("solana-endpoint-record/0.5") is True
    assert _is_synthetic_or_unpaid_scanner_ua("OCEAN_OBSERVER-002.1 (read-only public research)") is True


def test_sentinel_dual_domain_mcpmultitool_forensics_and_external_bridge_probe(tmp_path: Path) -> None:
    from scripts.colab_24x7_sentinel import run_bridge_e2e_probe
    from swarm.sentinel_24x7 import analyze_caddy_json_logs

    # 1. Host-aware Caddy JSON log forensics on mcpmultitool.com
    lines = [
        # Expected 401 unauth OAuth challenge on /bridge/mcp/ -> must be ignored
        json.dumps({"status": 401, "duration": 0.005, "request": {"host": "mcpmultitool.com", "method": "POST", "uri": "/bridge/mcp/", "headers": {"User-Agent": ["Gemini-Client/1.0"]}}}),
        # Expected 405 GET probe on /bridge/mcp/ -> must be ignored
        json.dumps({"status": 405, "duration": 0.004, "request": {"host": "mcpmultitool.com", "method": "GET", "uri": "/bridge/mcp/", "headers": {"User-Agent": ["MCP-Probe/1.0"]}}}),
        # Expected 302 redirect on /authorize -> must be ignored
        json.dumps({"status": 302, "duration": 0.01, "request": {"host": "mcpmultitool.com", "method": "GET", "uri": "/authorize?client_id=abc", "headers": {"User-Agent": ["Mozilla/5.0"]}}}),
        # Expected 80s synchronous /bridge/mcp/ handoff turn -> must NOT trip 20s x402 slow_requests alert (300s bridge limit)
        json.dumps({"status": 200, "duration": 80.5, "request": {"host": "mcpmultitool.com", "method": "POST", "uri": "/bridge/mcp/", "headers": {"User-Agent": ["Python-urllib/3.12"]}}}),
        # Slow 25s request on ai-agentz.com /api/v1/* -> MUST still be flagged by 20s threshold
        json.dumps({"status": 200, "duration": 25.0, "request": {"host": "ai-agentz.com", "method": "POST", "uri": "/api/v1/extract_structured_json", "headers": {"User-Agent": ["httpx/0.28"]}}}),
        # Genuine 502 on mcpmultitool.com -> MUST be captured with mcpmultitool.com: route prefix!
        json.dumps({"status": 502, "duration": 0.02, "request": {"host": "mcpmultitool.com", "method": "POST", "uri": "/bridge/mcp/", "headers": {"User-Agent": ["Antigravity/1.0"]}}}),
    ]
    forensics = analyze_caddy_json_logs(lines)
    assert forensics["bridge_requests"] == 5
    assert len(forensics["slow_requests"]) == 1
    assert forensics["slow_requests"][0]["path"] == "/api/v1/extract_structured_json"
    assert len(forensics["error_clusters"]) == 1
    assert forensics["error_clusters"][0]["route"] == "mcpmultitool.com:POST /bridge/mcp/"
    assert forensics["error_clusters"][0]["status"] == 502

    # 2. External black-box probe against mcpmultitool.com verifies health, OAuth metadata & zero-301 401
    def _bridge_ok_mock(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p == "/bridge/health":
            return httpx.Response(200, json={"status": "ok", "service": "agy-bridge-mcp", "journal_mode": "wal"})
        if p == "/.well-known/oauth-authorization-server":
            return httpx.Response(200, json={"authorization_endpoint": "https://mcpmultitool.com/authorize", "token_endpoint": "https://mcpmultitool.com/token"})
        if p == "/.well-known/oauth-protected-resource/bridge/mcp":
            return httpx.Response(200, json={"authorization_servers": ["https://mcpmultitool.com"]})
        if p in ("/bridge/mcp", "/bridge/mcp/"):
            return httpx.Response(401, headers={"WWW-Authenticate": 'Bearer resource_metadata="https://mcpmultitool.com/.well-known/oauth-protected-resource/bridge/mcp"'})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_bridge_ok_mock)) as client:
        res_ok = run_bridge_e2e_probe("https://mcpmultitool.com", client=client)
        assert res_ok["ok"] is True
        assert res_ok["failures"] == []
        assert res_ok["journal_mode"] == "wal"

    # 3. Verify 301 redirect on /bridge/mcp fails the external probe immediately
    def _bridge_301_mock(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/bridge/mcp":
            return httpx.Response(301, headers={"Location": "/bridge/mcp/"})
        return _bridge_ok_mock(req)

    with httpx.Client(transport=httpx.MockTransport(_bridge_301_mock)) as client:
        res_bad = run_bridge_e2e_probe("https://mcpmultitool.com", client=client)
        assert res_bad["ok"] is False
        assert any("bridge_mcp_noslash_expected_401_got_301" in f for f in res_bad["failures"])


def test_triad_sentinel_hardening_public_log_sanitization_and_race_free_queue_commit(
    tmp_path: Path,
) -> None:
    from scripts.colab_24x7_sentinel import (
        _bucket_bridge_probe_fingerprint,
        _bucket_x402_probe_fingerprint,
        _sanitize_public_output,
    )
    from swarm.sentinel_24x7 import SentinelQueueStore

    # 1. x402-sentinel.service enforces strict secret & Caddyfile isolation
    svc_text = (REPO_ROOT / "deploy" / "systemd" / "x402-sentinel.service").read_text(encoding="utf-8")
    assert "/etc/x402-treasury.env" in svc_text
    assert "/etc/agy-bridge.env" in svc_text
    assert "NoNewPrivileges=true" in svc_text
    assert "ReadOnlyPaths=/opt/x402-extract-mcp/benchmarks /etc/caddy/Caddyfile" in svc_text

    # 2. Public GHA stdout strips operator email recipients & SMTP host from ingest_result
    sanitized = _sanitize_public_output(
        {
            "probe": {"ok": True},
            "ingest_result": {
                "accepted": True,
                "ingested_events": 1,
                "email_delivery": {"sent": True, "delivery": {"to": ["private@example.com"], "host": "smtp.gmail.com"}},
            },
        }
    )
    assert "private@example.com" not in json.dumps(sanitized)
    assert sanitized["ingest_result"]["email_sent"] is True

    # 3. Coarse fingerprints stay stable across error-string variations
    assert _bucket_x402_probe_fingerprint(["health_http_502", "mcp_tools_list_http_502"]) == "colab_e2e_probe_failed:health"
    assert _bucket_x402_probe_fingerprint(["mcp_tools_list_http_403"]) == "colab_e2e_probe_failed:mcp"
    assert _bucket_bridge_probe_fingerprint(["bridge_mcp_slash_expected_401_got_200"]) == "bridge_external_probe_failed:auth_bypass"

    # 4. commit_scan_results reloads fresh queue under flock & preserves concurrent heartbeat + bridge fields!
    store = SentinelQueueStore(tmp_path / "sentinel_queue.json")
    store.ingest_external_report(
        {
            "heartbeat": {
                "runtime_tier": "github-actions",
                "external_e2e_ok": True,
                "external_latency_ms": 150.0,
                "bridge_e2e_ok": True,
                "bridge_latency_ms": 120.5,
                "checks_completed": 10,
            },
            "events": [],
        },
        now=1_900_000_000,
    )
    q_after, _ = store.commit_scan_results(
        [],
        ext_updates={},
        scan_summary={"scanned_at": 1_900_000_010},
        now=1_900_000_010,
    )
    assert q_after["colab_heartbeat"]["bridge_e2e_ok"] is True
    assert q_after["colab_heartbeat"]["bridge_latency_ms"] == 120.5
    assert q_after["colab_heartbeat"]["checks_completed"] == 10


def test_market402_probe_filtered_as_unpaid_scanner() -> None:
    from swarm.sentinel_24x7 import _is_synthetic_or_unpaid_scanner_ua

    assert (
        _is_synthetic_or_unpaid_scanner_ua(
            "Market402Probe/0.1 (+https://market402.com; verification probe; no payment attached)"
        )
        is True
    )
    assert _is_synthetic_or_unpaid_scanner_ua("CustomVerifier/1.0 (no payment attached)") is True
    assert _is_synthetic_or_unpaid_scanner_ua("ElectraFinanceBot/1.0") is False
    assert _is_synthetic_or_unpaid_scanner_ua("httpx/0.28.1") is False


def test_cycle2_http_499_triage_compact_prompt_and_32_tool_horizon_canaries(tmp_path: Path) -> None:
    from swarm.extractor import _build_messages
    from swarm.horizon_scout import _run_deterministic_canary_suite
    from swarm.repair_agent import AutonomousRepairAgent

    # 1. HorizonScout deterministic canary suite passes all 32 schemas + 15 dry-runs (incl. Tools #27-#32)
    assert _run_deterministic_canary_suite() == []

    # 2. Compact schema hint replaces verbose Draft 2020-12 JSON blob in user prompt
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "headline": {"type": "string", "minLength": 1},
            "bullet_points": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["headline", "bullet_points"],
        "additionalProperties": False,
    }
    msgs = _build_messages("Acme Q4 summary", schema, "Summarize concisely.")
    assert "headline*:string" in msgs[1]["content"]
    assert "additionalProperties" not in msgs[1]["content"]

    # 3. RepairAgent triages isolated 1x HTTP 499 as L1 while escalating >=2x bursts to L3
    def _ok_health(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "ok", "solana_enabled": True, "audit_receipt_enabled": True})

    agent = AutonomousRepairAgent(
        db_path=tmp_path / "ledger.db",
        local_base_url="http://127.0.0.1:8000",
        cmd_runner=lambda _cmd, timeout=5.0: (0, "active\n", ""),
    )
    with httpx.Client(transport=httpx.MockTransport(_ok_health)) as client:
        dec_1x = agent._handle_caddy_error(
            fingerprint="caddy_http_error:POST /api/v1/*:499",
            evidence="Caddy access log recorded 1 response(s) with HTTP 499 on `POST /api/v1/*` (paid_attempt=True, sample User-Agent='agentic-router/0.1').",
            repair_history={},
            client=client,
            now=1_900_000_000,
        )
        assert dec_1x.tier == "L1_AUTO"
        assert dec_1x.escalation_level == "NONE"

        dec_burst = agent._handle_caddy_error(
            fingerprint="caddy_http_error:POST /api/v1/*:499",
            evidence="Caddy access log recorded 3 response(s) with HTTP 499 on `POST /api/v1/*` (paid_attempt=True, sample User-Agent='agentic-router/0.1').",
            repair_history={},
            client=client,
            now=1_900_000_000,
        )
        assert dec_burst.tier == "L3_ESCALATE"
        assert dec_burst.escalation_level == "L3_ANTIGRAVITY"



