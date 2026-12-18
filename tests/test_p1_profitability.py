"""P1 Profitability & Margin Upgrades Test Suite:
- P1-2: Deterministic Verified-Result Caching (canonical keys, verified-only writes,
  TTL expiry, harness invalidation, SSRF pre-check, metrics & ledger logging).
- P1-1: A2A Arbitrage Markup & Inbound Brokerage Gate (1.35x / +2000 min spread,
  inbound x402 gating, max_delegation_depth=1, anti-Sybil checks, deterministic
  output verification before settlement, and outbound cost vs. inbound revenue accounting).
"""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from eth_account import Account
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from finance.ledger import SwarmLedger
from server.main import create_app
from server.metrics import SwarmMetrics
from server.x402_middleware import (
    X402Config,
    build_phase1_pricing_registry,
    build_stage3_pricing_registry,
    decode_x402_header,
    encode_x402_header,
)
from swarm.a2a_broker import calculate_arbitrage_price
from swarm.extractor import (
    ExtractorConfig,
    StructuredExtractor,
    compute_harness_version,
    compute_result_cache_key,
)
from tests.mock_facilitator import MockFacilitatorState, create_mock_facilitator_app
from tests.test_x402_client import MCP_HEADERS


def _sign_mock_payment(*, payer: str, payment_required: dict[str, Any]) -> str:
    req = payment_required["accepts"][0]
    nonce = uuid.uuid4().hex
    payload = {
        "x402Version": 2,
        "resource": payment_required.get("resource", {}),
        "accepted": req,
        "payload": {
            "signature": f"0xmock_valid_{nonce}",
            "authorization": {
                "from": payer,
                "to": req["payTo"],
                "value": str(req["amount"]),
                "nonce": nonce,
            },
        },
    }
    return encode_x402_header(payload)


# =============================================================================
# P1-2: Deterministic Verified-Result Caching
# =============================================================================


def test_p1_2_canonical_cache_key_order_invariant_and_version_sensitive() -> None:
    schema_a = {
        "type": "object",
        "properties": {"price": {"type": "number"}, "name": {"type": "string"}},
        "required": ["name", "price"],
    }
    schema_b = {
        "required": ["name", "price"],
        "properties": {"name": {"type": "string"}, "price": {"type": "number"}},
        "type": "object",
    }
    h1 = compute_harness_version("qwen2.5:3b", prompt_version=1)
    h2 = compute_harness_version("qwen2.5:3b", prompt_version=2)

    k1, _, _ = compute_result_cache_key(
        url="HTTPS://Example.COM/pricing?plan=pro#frag",
        html=None,
        instruction="  extract pricing ",
        schema=schema_a,
        harness_version=h1,
    )
    k2, _, _ = compute_result_cache_key(
        url="https://example.com/pricing?plan=pro",
        html=None,
        instruction="extract pricing",
        schema=schema_b,
        harness_version=h1,
    )
    k3, _, _ = compute_result_cache_key(
        url="https://example.com/pricing?plan=pro",
        html=None,
        instruction="extract pricing",
        schema=schema_b,
        harness_version=h2,
    )
    assert k1 == k2
    assert k1 != k3


@pytest.mark.asyncio
async def test_p1_2_verified_result_cache_hit_skips_ollama_and_records_metrics(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "cache.db")
    metrics = SwarmMetrics()
    ollama_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal ollama_calls
        ollama_calls += 1
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps({"name": "Pro", "price": 49})}},
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    extractor = StructuredExtractor(
        config=ExtractorConfig(
            ollama_base_url="http://mock-ollama.local",
            ollama_model="qwen2.5:3b",
            result_cache_ttl_seconds=300,
        ),
        cache_ledger=ledger,
        metrics=metrics,
    )
    schema = {
        "type": "object",
        "properties": {"name": {"type": "string"}, "price": {"type": "number"}},
        "required": ["name", "price"],
        "additionalProperties": False,
    }
    html = "<html><body><h1>Pro</h1><p>$49</p></body></html>"

    try:
        r1 = await extractor.extract(html=html, schema=schema, http_client=client)
        assert r1.passed is True
        assert r1.cache_hit is False
        assert r1.tier_used == "tier1"
        assert r1.data == {"name": "Pro", "price": 49}
        assert ollama_calls == 1

        r2 = await extractor.extract(html=html, schema=schema, http_client=client)
        assert r2.passed is True
        assert r2.cache_hit is True
        assert r2.tier_used == "cache"
        assert r2.data == {"name": "Pro", "price": 49}
        assert ollama_calls == 1  # Ollama completely skipped on cache hit!
    finally:
        await client.aclose()

    summary = ledger.get_summary()
    assert summary["cache_entries"] == 1
    assert summary["cache_hits_total"] == 1

    prom = metrics.render_prometheus(ledger)
    assert 'x402_cache_events_total{tool="extract_structured_json",outcome="miss"} 1' in prom
    assert 'x402_cache_events_total{tool="extract_structured_json",outcome="write"} 1' in prom
    assert 'x402_cache_events_total{tool="extract_structured_json",outcome="hit"} 1' in prom


@pytest.mark.asyncio
async def test_p1_2_failed_extraction_is_never_cached(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "cache_fail.db")
    metrics = SwarmMetrics()
    ollama_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal ollama_calls
        ollama_calls += 1
        # Violates schema ("price" must be number, not string)
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps({"name": "Pro", "price": "invalid"})}},
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    extractor = StructuredExtractor(
        config=ExtractorConfig(
            ollama_base_url="http://mock-ollama.local",
            result_cache_ttl_seconds=300,
        ),
        cache_ledger=ledger,
        metrics=metrics,
    )
    schema = {
        "type": "object",
        "properties": {"name": {"type": "string"}, "price": {"type": "number"}},
        "required": ["name", "price"],
    }
    html = "<html><body><h1>Pro</h1></body></html>"

    try:
        r1 = await extractor.extract(html=html, schema=schema, http_client=client)
        r2 = await extractor.extract(html=html, schema=schema, http_client=client)
        assert r1.passed is False and r1.cache_hit is False
        assert r2.passed is False and r2.cache_hit is False
        assert ollama_calls == 2  # Never cached failed result
    finally:
        await client.aclose()

    assert ledger.get_summary()["cache_entries"] == 0
    assert ledger.get_summary()["cache_hits_total"] == 0


@pytest.mark.asyncio
async def test_p1_2_cache_ttl_expiry_and_harness_invalidation(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "cache_ttl.db")
    base_ts = int(time.time())
    ledger.put_cached_result(
        cache_key="ttl-key-1",
        source_hash="src1",
        schema_hash="sch1",
        harness_version="qwen2.5:3b:v1:abc",
        data={"ok": True},
        model_used="qwen2.5:3b",
        tier_used="tier1",
        cleaned_dom_chars=12,
        ttl_seconds=60,
        now=base_ts,
    )
    hit = ledger.get_cached_result("ttl-key-1", now=base_ts + 30)
    assert hit is not None and hit.hit_count == 1
    expired = ledger.get_cached_result("ttl-key-1", now=base_ts + 61)
    assert expired is None

    # Harness version change must bypass previous cache entry
    ollama_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal ollama_calls
        ollama_calls += 1
        return httpx.Response(200, json={"message": {"content": json.dumps({"v": ollama_calls})}})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    extractor = StructuredExtractor(
        config=ExtractorConfig(ollama_base_url="http://mock-ollama.local", result_cache_ttl_seconds=300),
        cache_ledger=ledger,
    )
    schema = {"type": "object", "properties": {"v": {"type": "integer"}}, "required": ["v"]}
    try:
        r_v1 = await extractor.extract(
            html="<p>test</p>", schema=schema, harness_version="qwen2.5:3b:v1:aaa", http_client=client
        )
        r_v2 = await extractor.extract(
            html="<p>test</p>", schema=schema, harness_version="qwen2.5:3b:v2:bbb", http_client=client
        )
        assert r_v1.passed and r_v1.cache_hit is False and r_v1.data == {"v": 1}
        assert r_v2.passed and r_v2.cache_hit is False and r_v2.data == {"v": 2}
        assert ollama_calls == 2
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_p1_2_ssrf_blocked_url_never_served_from_cache(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "cache_ssrf.db")
    schema = {"type": "object", "properties": {"secret": {"type": "string"}}, "required": ["secret"]}
    target_url = "http://169.254.169.254/latest/meta-data/"
    harness = compute_harness_version("qwen2.5:3b")
    cache_key, src_h, sch_h = compute_result_cache_key(
        url=target_url, html=None, instruction=None, schema=schema, harness_version=harness
    )
    # Even if poisoned into cache, SSRF validation MUST run first and block it
    ledger.put_cached_result(
        cache_key=cache_key,
        source_hash=src_h,
        schema_hash=sch_h,
        harness_version=harness,
        data={"secret": "should-never-leak"},
        model_used="qwen2.5:3b",
        tier_used="tier1",
        cleaned_dom_chars=10,
        ttl_seconds=300,
    )

    extractor = StructuredExtractor(
        config=ExtractorConfig(allow_private_urls=False, result_cache_ttl_seconds=300),
        cache_ledger=ledger,
    )
    res = await extractor.extract(url=target_url, schema=schema, harness_version=harness)
    assert res.passed is False
    assert res.cache_hit is False
    assert res.verification.errors[0].validator == "ssrf_blocked"


@pytest.mark.asyncio
async def test_p1_2_end_to_end_mcp_cache_hit_settles_with_high_margin_metadata(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "mcp_cache.db")
    fac_app, fac_state = create_mock_facilitator_app(MockFacilitatorState())
    fac_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=fac_app))

    ollama_calls = 0

    async def ollama_handler(request: httpx.Request) -> httpx.Response:
        nonlocal ollama_calls
        ollama_calls += 1
        return httpx.Response(200, json={"message": {"content": json.dumps({"tier": "Enterprise"})}})

    fetch_client = httpx.AsyncClient(transport=httpx.MockTransport(ollama_handler))
    extractor = StructuredExtractor(
        config=ExtractorConfig(
            ollama_base_url="http://mock-ollama.local",
            ollama_model="qwen2.5:3b",
            result_cache_ttl_seconds=300,
        )
    )
    app = create_app(
        ledger=ledger,
        extractor=extractor,
        pricing_registry=build_phase1_pricing_registry(),
        x402_config=X402Config(facilitator_url="http://mock-fac.local"),
        facilitator_client=fac_client,
        fetch_client=fetch_client,
    )

    rpc = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "extract_structured_json",
            "arguments": {
                "html": "<html><body><h1>Enterprise</h1></body></html>",
                "json_schema": {
                    "type": "object",
                    "properties": {"tier": {"type": "string"}},
                    "required": ["tier"],
                },
            },
        },
    }
    payer = "0x1234567890abcdef1234567890abcdef12345678"

    try:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
                r_402 = await client.post("/mcp", headers=MCP_HEADERS, json=rpc)
                assert r_402.status_code == 402
                pr = decode_x402_header(r_402.headers["payment-required"])

                # 1st paid call -> cache miss -> Ollama runs once
                sig1 = _sign_mock_payment(payer=payer, payment_required=pr)
                r1 = await client.post("/mcp", headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": sig1}, json=rpc)
                assert r1.status_code == 200 and "payment-response" in r1.headers
                sc1 = r1.json()["result"]["structuredContent"]
                assert sc1["cache_hit"] is False
                assert sc1["data"] == {"tier": "Enterprise"}

                # 2nd paid call -> cache hit -> Ollama skipped, still settles full price (zero marginal LLM cost!)
                sig2 = _sign_mock_payment(payer=payer, payment_required=pr)
                r2 = await client.post("/mcp", headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": sig2}, json=rpc)
                assert r2.status_code == 200 and "payment-response" in r2.headers
                sc2 = r2.json()["result"]["structuredContent"]
                assert sc2["cache_hit"] is True
                assert sc2["tier_used"] == "cache"
                assert sc2["data"] == {"tier": "Enterprise"}

                assert ollama_calls == 1
                assert fac_state.total_debited(payer) == 10_000

                r_metrics = await client.get("/metrics")
                assert 'x402_cache_events_total{tool="extract_structured_json",outcome="hit"} 1' in r_metrics.text

        settlements = ledger.list_entries(entry_type="settlement")
        assert len(settlements) == 2
        meta_first = json.loads(settlements[0]["metadata_json"])
        meta_second = json.loads(settlements[1]["metadata_json"])
        assert meta_first["cache_hit"] is False
        assert meta_second["cache_hit"] is True
    finally:
        await fac_client.aclose()
        await fetch_client.aclose()


# =============================================================================
# P1-1: A2A Arbitrage Markup & Inbound Brokerage Gate
# =============================================================================


def test_p1_1_calculate_arbitrage_price_formula_defaults_and_custom() -> None:
    # Defaults: multiplier=1.35, min_spread=2000
    assert calculate_arbitrage_price(3000) == 5000     # max(4050, 5000)
    assert calculate_arbitrage_price(5000) == 7000     # max(6750, 7000)
    assert calculate_arbitrage_price(6000) == 8100     # max(8100, 8000)
    assert calculate_arbitrage_price(10000) == 13500   # max(13500, 12000)
    assert calculate_arbitrage_price(0) == 2000        # max(0, 2000)

    # Custom overrides
    assert calculate_arbitrage_price(10000, multiplier=1.5, min_spread_atomic=1000) == 15000
    assert calculate_arbitrage_price(1000, multiplier=1.2, min_spread_atomic=1500) == 2500

    with pytest.raises(ValueError):
        calculate_arbitrage_price(-1)
    with pytest.raises(ValueError):
        calculate_arbitrage_price(1000, multiplier=0.9)


def _create_mock_peer_app(
    *,
    peer_pay_to: str,
    price_atomic: int,
    received_depths: list[int],
    call_counter: dict[str, int],
    fail_mode: str | None = None,
) -> Starlette:
    async def peer_mcp(request: Request) -> JSONResponse:
        body = await request.json()
        req_id = body.get("id", 1)
        params = body.get("params") or {}
        args = params.get("arguments") or {}

        depth_hdr = int(request.headers.get("x-a2a-delegation-depth", "0"))
        received_depths.append(depth_hdr)

        if "payment-signature" not in request.headers:
            pr = {
                "x402Version": 2,
                "error": "Peer payment required",
                "resource": {"url": str(request.url)},
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "eip155:84532",
                        "amount": str(price_atomic),
                        "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                        "payTo": peer_pay_to,
                        "maxTimeoutSeconds": 60,
                        "extra": {"name": "USDC", "version": "2"},
                    }
                ],
            }
            return JSONResponse(pr, status_code=402, headers={"PAYMENT-REQUIRED": encode_x402_header(pr)})

        call_counter["paid_calls"] += 1
        if fail_mode == "is_error":
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"isError": True, "content": [{"type": "text", "text": "peer failed"}]},
                }
            )

        receipt = {
            "success": True,
            "transaction": f"0xpeer_{uuid.uuid4().hex}",
            "network": "eip155:84532",
            "payer": "x402-extract-mcp",
            "payTo": peer_pay_to,
            "amount": str(price_atomic),
        }
        payload = (
            {"verified": True, "company": str(args.get("company", "Unknown")), "employees": "not-an-int"}
            if fail_mode == "bad_schema"
            else {"verified": True, "company": str(args.get("company", "Unknown")), "employees": 250}
        )
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": False, "structuredContent": payload},
            },
            headers={"PAYMENT-RESPONSE": encode_x402_header(receipt)},
        )

    return Starlette(routes=[Route("/mcp", endpoint=peer_mcp, methods=["POST"])])


@pytest.mark.asyncio
async def test_p1_1_inbound_a2a_brokerage_402_markup_and_ledger_spread_accounting(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "p1_1_arb.db")
    fac_app, fac_state = create_mock_facilitator_app(MockFacilitatorState())
    fac_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=fac_app))

    received_depths: list[int] = []
    call_counter = {"paid_calls": 0}
    peer_app = _create_mock_peer_app(
        peer_pay_to=Account.create().address,
        price_atomic=10_000,
        received_depths=received_depths,
        call_counter=call_counter,
    )
    peer_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=peer_app))

    async def peer_signer(payment_required: dict[str, Any]) -> str:
        return _sign_mock_payment(
            payer="0x9999999999999999999999999999999999999999",
            payment_required=payment_required,
        )

    app = create_app(
        ledger=ledger,
        pricing_registry=build_stage3_pricing_registry(),
        x402_config=X402Config(facilitator_url="http://mock-fac.local"),
        facilitator_client=fac_client,
        fetch_client=peer_client,
        peer_payment_signer=peer_signer,
    )

    buyer = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    output_schema = {
        "type": "object",
        "properties": {
            "verified": {"type": "boolean"},
            "company": {"type": "string"},
            "employees": {"type": "integer", "minimum": 1},
        },
        "required": ["company", "employees"],
    }

    try:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
                # Register external peer @ 10,000 atomic USDC -> expected markup = max(13500, 12000) = 13,500
                r_reg = await client.post(
                    "/a2a/peers",
                    json={
                        "peerId": "peer-premium-01",
                        "name": "Premium Enrichment Peer",
                        "agentCardUrl": "http://mock-peer.local/.well-known/agent.json",
                        "endpointUrl": "http://mock-peer.local/mcp",
                        "skills": ["premium_enrichment"],
                        "vendorPriceAtomic": 10_000,
                    },
                )
                assert r_reg.status_code == 201
                assert r_reg.json()["vendor_price_atomic"] == 10_000

                req_body = {
                    "skillId": "premium_enrichment",
                    "callerAgentId": "buyer-agent-99",
                    "maxBudgetAtomic": 15_000,
                    "arguments": {"company": "Helios AI"},
                    "outputSchema": output_schema,
                }

                # 1. Unpaid request -> HTTP 402 at 13,500 atomic USDC, peer NOT called!
                r_402 = await client.post("/a2a/tasks", json=req_body)
                assert r_402.status_code == 402
                pr = decode_x402_header(r_402.headers["payment-required"])
                assert pr["accepts"][0]["amount"] == "13500"
                assert pr["extensions"]["a2aBrokerage"] == {
                    "peer_id": "peer-premium-01",
                    "vendor_cost_atomic": 10_000,
                    "client_price_atomic": 13_500,
                    "spread_atomic": 3_500,
                    "delegation_depth": 0,
                }
                assert call_counter["paid_calls"] == 0

                # 2. Paid request -> /verify before peer delegation -> peer executes at depth 1 -> output verified -> /settle 13,500
                sig = _sign_mock_payment(payer=buyer, payment_required=pr)
                r_ok = await client.post("/a2a/tasks", headers={"PAYMENT-SIGNATURE": sig}, json=req_body)
                assert r_ok.status_code == 200 and "payment-response" in r_ok.headers
                body = r_ok.json()
                assert body["status"]["state"] == "completed"
                assert body["verified"] is True
                assert body["result"]["company"] == "Helios AI"
                assert body["result"]["employees"] == 250
                assert body["economics"]["quoted_price_atomic"] == 13_500
                assert body["economics"]["inbound_revenue_atomic"] == 13_500
                assert body["economics"]["vendor_cost_atomic"] == 10_000
                assert body["economics"]["spread_atomic"] == 3_500
                assert body["economics"]["delegation_depth"] == 0
                assert call_counter["paid_calls"] == 1
                assert 1 in received_depths  # Outbound hop stamped at depth 1

                receipt = decode_x402_header(r_ok.headers["payment-response"])
                assert receipt["amount"] == "13500"
                assert receipt["arbitrage"]["vendor_cost_atomic"] == 10_000
                assert receipt["arbitrage"]["spread_atomic"] == 3_500
                assert fac_state.total_debited(buyer) == 13_500

        # Verify SQLite WAL ledger recorded BOTH outbound vendor cost AND inbound revenue + spread
        transfers = ledger.list_entries(entry_type="transfer")
        assert len(transfers) == 1
        assert transfers[0]["amount_atomic"] == 10_000
        assert transfers[0]["payee"] == "peer-premium-01"
        t_meta = json.loads(transfers[0]["metadata_json"])
        assert t_meta["kind"] == "a2a_vendor_cost"
        assert t_meta["spread_atomic"] == 3_500

        settlements = ledger.list_entries(entry_type="settlement")
        assert len(settlements) == 1
        assert settlements[0]["amount_atomic"] == 13_500
        s_meta = json.loads(settlements[0]["metadata_json"])
        assert s_meta["inbound_revenue_atomic"] == 13_500
        assert s_meta["vendor_cost_atomic"] == 10_000
        assert s_meta["spread_atomic"] == 3_500
        assert s_meta["compute_cost_atomic"] == 10_000

        worker = ledger.get_worker("tier1-ollama-primary")
        assert worker is not None
        assert worker.total_revenue_atomic == 13_500
        assert worker.total_cost_atomic == 10_000
        assert worker.net_profit_atomic == 3_500
    finally:
        await fac_client.aclose()
        await peer_client.aclose()


@pytest.mark.asyncio
async def test_p1_1_max_delegation_depth_and_anti_sybil_rejected_zero_debit(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "p1_1_guards.db")
    fac_app, fac_state = create_mock_facilitator_app(MockFacilitatorState())
    fac_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=fac_app))

    received_depths: list[int] = []
    call_counter = {"paid_calls": 0}
    peer_app = _create_mock_peer_app(
        peer_pay_to=Account.create().address,
        price_atomic=3_000,
        received_depths=received_depths,
        call_counter=call_counter,
    )
    peer_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=peer_app))

    app = create_app(
        ledger=ledger,
        pricing_registry=build_stage3_pricing_registry(),
        x402_config=X402Config(facilitator_url="http://mock-fac.local"),
        facilitator_client=fac_client,
        fetch_client=peer_client,
    )

    try:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
                await client.post(
                    "/a2a/peers",
                    json={
                        "peerId": "peer-depth-01",
                        "name": "Depth Peer",
                        "agentCardUrl": "http://mock-peer.local/.well-known/agent.json",
                        "endpointUrl": "http://mock-peer.local/mcp",
                        "skills": ["deep_skill"],
                        "vendorPriceAtomic": 3_000,
                    },
                )

                # 1. Body delegationDepth=1 rejected (max_delegation_depth=1) -> 0 debit, peer not called
                r_body = await client.post(
                    "/a2a/tasks",
                    json={
                        "skillId": "deep_skill",
                        "callerAgentId": "upstream-broker",
                        "delegationDepth": 1,
                        "arguments": {"company": "Nested"},
                    },
                )
                assert r_body.status_code == 200
                assert r_body.json()["status"]["state"] == "rejected"
                assert r_body.json()["error"]["error_hash"] == "max_delegation_depth_exceeded"
                assert "payment-response" not in r_body.headers

                # 2. Header X-A2A-Delegation-Depth: 1 rejected -> 0 debit, peer not called
                r_hdr = await client.post(
                    "/a2a",
                    headers={"X-A2A-Delegation-Depth": "1"},
                    json={
                        "jsonrpc": "2.0",
                        "id": "d-hdr",
                        "method": "tasks/send",
                        "params": {
                            "skillId": "deep_skill",
                            "callerAgentId": "upstream-broker",
                            "arguments": {"company": "NestedHdr"},
                        },
                    },
                )
                assert r_hdr.status_code == 200
                assert r_hdr.json()["result"]["status"]["state"] == "rejected"
                assert r_hdr.json()["result"]["error"]["error_hash"] == "max_delegation_depth_exceeded"

                # 3. Anti-Sybil reciprocal edge (peer-depth-01 -> x402-extract-mcp) blocks broker -> peer-depth-01
                ledger.record_transfer(
                    tx_id="tx-reverse-sybil",
                    payer="peer-depth-01",
                    payee="x402-extract-mcp",
                    amount_atomic=1000,
                )
                r_syb = await client.post(
                    "/a2a/tasks",
                    json={
                        "skillId": "deep_skill",
                        "callerAgentId": "innocent-agent",
                        "arguments": {"company": "Wash"},
                    },
                )
                assert r_syb.status_code == 200
                assert r_syb.json()["status"]["state"] == "rejected"
                assert r_syb.json()["error"]["error_hash"] == "sybil_cycle_rejected"
                assert call_counter["paid_calls"] == 0
                assert len(fac_state.settle_calls) == 0
    finally:
        await fac_client.aclose()
        await peer_client.aclose()


@pytest.mark.asyncio
async def test_p1_1_peer_output_schema_failure_omits_settlement_and_debits_zero(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "p1_1_fail.db")
    fac_app, fac_state = create_mock_facilitator_app(MockFacilitatorState())
    fac_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=fac_app))

    received_depths: list[int] = []
    call_counter = {"paid_calls": 0}
    peer_app = _create_mock_peer_app(
        peer_pay_to=Account.create().address,
        price_atomic=3_000,
        received_depths=received_depths,
        call_counter=call_counter,
        fail_mode="bad_schema",
    )
    peer_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=peer_app))

    async def peer_signer(payment_required: dict[str, Any]) -> str:
        return _sign_mock_payment(
            payer="0x9999999999999999999999999999999999999999",
            payment_required=payment_required,
        )

    app = create_app(
        ledger=ledger,
        pricing_registry=build_stage3_pricing_registry(),
        x402_config=X402Config(facilitator_url="http://mock-fac.local"),
        facilitator_client=fac_client,
        fetch_client=peer_client,
        peer_payment_signer=peer_signer,
    )

    buyer = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    strict_schema = {
        "type": "object",
        "properties": {"company": {"type": "string"}, "employees": {"type": "integer"}},
        "required": ["company", "employees"],
    }

    try:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
                await client.post(
                    "/a2a/peers",
                    json={
                        "peerId": "peer-bad-schema",
                        "name": "Bad Output Peer",
                        "agentCardUrl": "http://mock-peer.local/.well-known/agent.json",
                        "endpointUrl": "http://mock-peer.local/mcp",
                        "skills": ["flaky_enrichment"],
                        "vendorPriceAtomic": 3_000,
                    },
                )
                req_body = {
                    "skillId": "flaky_enrichment",
                    "callerAgentId": "buyer-agent-strict",
                    "maxBudgetAtomic": 5_000,
                    "arguments": {"company": "Broken Corp"},
                    "outputSchema": strict_schema,
                }
                r_402 = await client.post("/a2a/tasks", json=req_body)
                assert r_402.status_code == 402
                pr = decode_x402_header(r_402.headers["payment-required"])
                assert pr["accepts"][0]["amount"] == "5000"

                sig = _sign_mock_payment(payer=buyer, payment_required=pr)
                r_fail = await client.post("/a2a/tasks", headers={"PAYMENT-SIGNATURE": sig}, json=req_body)
                assert r_fail.status_code == 200
                assert "payment-response" not in r_fail.headers
                body = r_fail.json()
                assert body["status"]["state"] == "failed"
                assert body["verified"] is False
                assert body["economics"]["settled_atomic"] == 0
                assert fac_state.total_debited(buyer) == 0
    finally:
        await fac_client.aclose()
        await peer_client.aclose()
