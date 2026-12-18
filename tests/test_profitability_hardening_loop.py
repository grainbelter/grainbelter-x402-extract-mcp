"""Tests for Items 1, 3, and 4 from the Dec 18 Morning Briefing Action Loop:
  1. Synthetic directory crawler probe separation + profitability-before-recruiting priority gate.
  3. Primary-only facilitator API-key isolation + HorizonScout active fallback /supported verification.
  4. Domain-specialist challenger variant Shadow Benchmark enrollment into the Worker Arena.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from finance.ledger import SwarmLedger
from scripts.swarm_status import collect_swarm_status
from server.x402_middleware import (
    X402Config,
    X402PaymentMiddleware,
    build_full_pricing_registry,
)
from swarm.extractor import ExtractorConfig, StructuredExtractor
from swarm.growth_strategist import GrowthStrategist, is_synthetic_crawler_probe
from swarm.horizon_scout import HorizonScout
from swarm.market_strategist import MarketIntelligenceAgent
from swarm.optimizer import (
    FINANCIAL_TABLE_SPECIALIST_PROMPT,
    OptimizerConfig,
    SwarmOptimizer,
)


def test_crawler_probes_filtered_from_unmet_demand_and_recruiting_staged_until_profitable(
    tmp_path: Path,
) -> None:
    assert is_synthetic_crawler_probe("__mcp_index_nonexistent__") is True
    assert is_synthetic_crawler_probe("__verifymcp_auth_probe_01b13136d474e69e__") is True
    assert is_synthetic_crawler_probe("parse_invoice_pdf") is False

    db_path = tmp_path / "crawler_filter.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    now_ts = 1_900_000_000
    # Record synthetic directory probes ONLY (no real buyer unmet tool requests)
    ledger.record_demand_signal("mcp_unmet", "__mcp_index_nonexistent__", now=now_ts - 10)
    ledger.record_demand_signal("mcp_unmet", "__verifymcp_auth_probe_01b13136d474e69e__", now=now_ts - 5)

    # Small early canary revenue ($0.043 < $1.00 daily recruiting trigger)
    ledger.record_settlement(
        tx_id="0xearly-canary-1",
        tool_name="validate_json_schema",
        worker_id="tier1-ollama-primary",
        payer="0x1111111111111111111111111111111111111111",
        amount_atomic=43_000,
        timestamp=now_ts - 60,
    )

    brief = GrowthStrategist(
        db_path=db_path,
        public_base_url="https://ai-agentz.com",
        use_llm_note=False,
    ).generate_brief(persist=False, now=now_ts)

    # 1. Synthetic probes never trigger "Build New Verified Tool for '__mcp_index_nonexistent__'"
    assert brief.metrics_snapshot["unmet_demand"]["mcp"] == []
    assert len(brief.metrics_snapshot["crawler_probes"]["mcp"]) == 2
    leadership_ids = {s.suggestion_id for s in brief.market_leadership_suggestions}
    assert "leadership-unmet-mcp-tool-demand" not in leadership_ids

    # 2. Partner recruiting is staged at P2 until 24h gross crosses $1.00 (1,000,000 atomic)
    partner_by_id = {s.suggestion_id: s for s in brief.partner_suggestions}
    assert partner_by_id["partners-human-and-agent-referral-flywheel"].priority == "P2"
    assert partner_by_id["partners-a2a-alliance-bootstrap"].priority == "P2"

    # 3. swarm_status and MarketIntelligenceAgent also exclude synthetic probes from unmet_demand
    snap = collect_swarm_status(db_path, public_base_url="https://ai-agentz.com")
    assert snap["unmet_demand"]["mcp"] == []
    assert len(snap["crawler_probes"]["mcp"]) == 2

    def _mkt_mock(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/discovery/stats":
            return httpx.Response(200, json={"merchants": {"hosts": 10}, "settlements": {"last24h": 100}})
        if req.url.path == "/discovery/resources":
            return httpx.Response(200, json={"pagination": {"total": 0}, "items": []})
        return httpx.Response(200, json={"servers": []})

    with httpx.Client(transport=httpx.MockTransport(_mkt_mock)) as client:
        mkt = MarketIntelligenceAgent(
            db_path=db_path,
            x402_config=X402Config(public_base_url="https://ai-agentz.com"),
        ).analyze_market(now=now_ts, http_client=client)
    assert mkt["unmet_demand_signals"]["mcp_unmet"] == []

    # 4. Once daily gross crosses $1.00, partner recruiting unlocks to P0 automatically
    ledger.record_settlement(
        tx_id="0xprofitable-day-1",
        tool_name="verify_checkout_guardrail",
        worker_id="tier1-ollama-primary",
        payer="0x2222222222222222222222222222222222222222",
        amount_atomic=1_200_000,
        timestamp=now_ts - 30,
    )
    profitable_brief = GrowthStrategist(
        db_path=db_path,
        public_base_url="https://ai-agentz.com",
        use_llm_note=False,
    ).generate_brief(persist=False, now=now_ts)
    prof_partner = {s.suggestion_id: s for s in profitable_brief.partner_suggestions}
    assert prof_partner["partners-human-and-agent-referral-flywheel"].priority == "P0"


@pytest.mark.asyncio
async def test_facilitator_failover_isolates_primary_api_key_and_horizon_verifies_fallback(
    tmp_path: Path,
) -> None:
    seen_auth_headers: dict[str, str | None] = {}

    def _fac_handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        seen_auth_headers[host] = request.headers.get("authorization")
        if host == "facilitator.payai.network" and request.url.path == "/settle":
            # Simulate HTTP 403 free_tier_exhausted on primary
            return httpx.Response(403, json={"error": "free_tier_exhausted"})
        if host == "x402.roundhouse.md" and request.url.path == "/settle":
            return httpx.Response(
                200,
                json={"success": True, "transaction": "0xfailover_tx_01", "network": "eip155:8453"},
            )
        if host == "x402.roundhouse.md" and request.url.path == "/supported":
            return httpx.Response(
                200,
                json={"kinds": [{"x402Version": 2, "scheme": "exact", "network": "eip155:8453"}]},
            )
        if request.url.path.endswith("/api/tags"):
            return httpx.Response(200, json={"models": [{"name": "qwen2.5:3b"}]})
        if "/free-credits" in str(request.url):
            return httpx.Response(200, json={"status": "available", "exhausted": False})
        if "mainnet.base.org" in str(request.url):
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": hex(3_000_000_000_000_000)})
        return httpx.Response(404)

    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        facilitator_url="https://facilitator.payai.network",
        facilitator_fallback_urls=("https://x402.roundhouse.md",),
        facilitator_api_key="primary-secret-bearer-key",
        base_rpc_url="https://mainnet.base.org",
        public_base_url="https://ai-agentz.com",
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(_fac_handler)) as aclient:
        mw = X402PaymentMiddleware(
            app=lambda s, r, sd: None,  # type: ignore[arg-type]
            registry=build_full_pricing_registry(),
            ledger=SwarmLedger(tmp_path / "failover.db"),
            config=cfg,
            facilitator_client=aclient,
        )
        res = await mw._post_facilitator("/settle", {"x402Version": 2})
        assert res["success"] is True
        assert res["transaction"] == "0xfailover_tx_01"
        assert seen_auth_headers["facilitator.payai.network"] == "Bearer primary-secret-bearer-key"
        # Primary API key MUST NEVER leak to third-party fallback facilitator host!
        assert seen_auth_headers["x402.roundhouse.md"] is None

    # Verify HorizonScout reaches 100.0/100 when fallback facilitator advertises eip155:8453
    srv_json = tmp_path / "server.json"
    srv_json.write_text(
        json.dumps(
            {
                "name": "com.ai-agentz/x402-extract-mcp",
                "version": "1.0.0",
                "remotes": [{"type": "streamable-http", "url": "https://ai-agentz.com/mcp"}],
            }
        ),
        encoding="utf-8",
    )
    with httpx.Client(transport=httpx.MockTransport(_fac_handler)) as sclient:
        hz = HorizonScout(
            db_path=tmp_path / "failover.db",
            server_json_path=srv_json,
            x402_config=cfg,
        ).evaluate(http_client=sclient, tls_expiry_probe=lambda _h: 89.5)
    assert hz["horizon_readiness_score"] == 100.0
    fids = {f["finding_id"] for f in hz["findings"]}
    assert "h2-dual-facilitator-failover-ready" in fids
    assert "h2-single-facilitator-dependency" not in fids


@pytest.mark.asyncio
async def test_specialist_challenger_benchmark_enrollment_and_idempotency(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "arena.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    # Fund swarm_reserve via a 10,000 atomic settlement -> 3,000 atomic in swarm_reserve
    ledger.record_settlement(
        tx_id="0xseed-reserve-1",
        tool_name="extract_structured_json",
        worker_id="tier1-ollama-primary",
        payer="0x3333333333333333333333333333333333333333",
        amount_atomic=10_000,
    )
    assert ledger.get_treasury_balances()["swarm_reserve"] == 3_000

    bench_file = tmp_path / "mini_shadow.json"
    bench_file.write_text(
        json.dumps(
            [
                {
                    "id": "fin_01",
                    "domain": "finance",
                    "instruction": "Extract ticker and price_usd.",
                    "html": "<html><body><h1>USDC</h1><p>Price: $1.00</p></body></html>",
                    "json_schema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "required": ["ticker", "price_usd"],
                        "properties": {
                            "ticker": {"type": "string"},
                            "price_usd": {"type": "number"},
                        },
                        "additionalProperties": False,
                    },
                    "expected_fields": {"ticker": "USDC", "price_usd": 1.0},
                }
            ]
        ),
        encoding="utf-8",
    )

    def _ollama_mock(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["messages"][0]["content"] == FINANCIAL_TABLE_SPECIALIST_PROMPT
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps({"ticker": "USDC", "price_usd": 1.0})}},
        )

    opt = SwarmOptimizer(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        config=OptimizerConfig(benchmark_path=bench_file, eval_cost_atomic=500, seed_balance_atomic=1_000),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(_ollama_mock)) as client:
        res1 = await opt.benchmark_and_enroll_specialist(
            shadow_benchmark_path=bench_file,
            verify_sha256=False,
            http_client=client,
        )
        assert res1["action"] == "enrolled"
        assert res1["schema_pass_rate"] == 1.0
        assert res1["reserve_spent_atomic"] == 1_500
        assert ledger.get_treasury_balances()["swarm_reserve"] == 1_500

        # Idempotent second call does NOT double-charge swarm_reserve
        res2 = await opt.benchmark_and_enroll_specialist(
            shadow_benchmark_path=bench_file,
            verify_sha256=False,
            http_client=client,
        )
        assert res2["action"] == "already_enrolled"
        assert res2["reserve_spent_atomic"] == 0
        assert ledger.get_treasury_balances()["swarm_reserve"] == 1_500

    # GrowthStrategist recognizes the active 2-variant arena
    brief = GrowthStrategist(db_path=db_path, public_base_url="https://ai-agentz.com", use_llm_note=False).generate_brief()
    ai_sugg = brief.ai_team_suggestions[0]
    assert "2 Active Variants Competing" in ai_sugg.title
    assert ai_sugg.priority == "P2"
