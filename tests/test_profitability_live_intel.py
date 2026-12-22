"""Tests for Live External Intelligence Tools (#13-#16) and Profitability Funnel Upgrades.

Covers:
1. Tools #13-#16 unit & E2E x402 settlement + Zero-Debit-on-Failure + SSRF blocklist:
   - base_onchain_intel
   - crypto_market_brief
   - audit_x402_endpoint
   - web_research_search
2. Cross-origin browser/web MCP compatibility (Origin header accepted on public HTTPS PUBLIC_BASE_URL,
   localhost DNS-rebinding protection preserved when PUBLIC_BASE_URL is local/unset).
3. MCP 2025-03-26 JSON-RPC batch array execution, empty-body {} HTTP 402 quote probe on POST /mcp,
   and misconfigured base-URL JSON-RPC POST / auto-routing.
4. Trust & discovery routes: /.well-known/paycheck.json, /.well-known/mcp.json,
   /.well-known/mcp/server-card.json, /.well-known/x402-trust.txt, /sitemap.xml, /favicon.svg,
   /.well-known/x402 resourceDetails, and /openapi.json x-payment-info.
5. Synthetic crawler User-Agent filtering in demand_signals.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest

from finance.ledger import SwarmLedger
from server.main import create_app
from server.x402_middleware import (
    X402Config,
    build_full_pricing_registry,
    decode_x402_header,
    encode_x402_header,
)
from swarm.extractor import ExtractorConfig, StructuredExtractor
from swarm.live_intel_tools import (
    CANONICAL_BASE_MAINNET_USDC,
    run_audit_x402_endpoint,
    run_base_onchain_intel,
    run_crypto_market_brief,
    run_web_research_search,
)
from tests.mock_facilitator import MockFacilitatorState, create_mock_facilitator_app
from tests.test_x402_client import MCP_HEADERS

pytestmark = [pytest.mark.asyncio, pytest.mark.mcp_jsonrpc_signaling]

PAYER = "0x9999999999999999999999999999999999999999"


def _sign_mock_header(payment_required: dict[str, Any], *, payer: str = PAYER) -> str:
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
                "value": req["amount"],
                "validAfter": "0",
                "validBefore": "9999999999",
                "nonce": nonce,
            },
        },
    }
    return encode_x402_header(payload)


def _build_mock_upstream_client() -> httpx.AsyncClient:
    def _handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host or ""
        path = request.url.path

        # 1. Base RPC failover test: primary 503 -> fallback 200
        if host == "base-rpc.publicnode.com":
            return httpx.Response(503, text="temporary maintenance")
        if host == "mainnet.base.org":
            batch = json.loads(request.content.decode("utf-8"))
            assert isinstance(batch, list) and len(batch) >= 6
            return httpx.Response(
                200,
                json=[
                    {"jsonrpc": "2.0", "id": 1, "result": hex(73_200_000)},
                    {"jsonrpc": "2.0", "id": 2, "result": hex(5_000_000)},  # 0.005 gwei
                    {"jsonrpc": "2.0", "id": 3, "result": hex(250_000_000_000_000_000)},  # 0.25 ETH
                    {"jsonrpc": "2.0", "id": 4, "result": "0x6080604052"},  # 5 bytes bytecode
                    {"jsonrpc": "2.0", "id": 5, "result": hex(42)},
                    {"jsonrpc": "2.0", "id": 6, "result": hex(125_500_000)},  # 125.50 USDC
                    {"jsonrpc": "2.0", "id": 7, "result": hex(999_000)},
                ],
            )

        # 2. DefiLlama + Coinbase market feeds
        if host == "coins.llama.fi" and path.startswith("/prices/current/"):
            return httpx.Response(
                200,
                json={
                    "coins": {
                        "coingecko:bitcoin": {"price": 50000.0, "symbol": "BTC", "confidence": 0.999},
                        "coingecko:ethereum": {"price": 2500.0, "symbol": "ETH", "confidence": 0.998},
                    }
                },
            )
        if host == "api.coinbase.com" and path == "/v2/exchange-rates":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "currency": "USD",
                        "rates": {
                            "BTC": str(1.0 / 50010.0),
                            "ETH": str(1.0 / 2500.0),
                        },
                    }
                },
            )
        if host == "api.llama.fi" and path == "/v2/chains":
            return httpx.Response(
                200,
                json=[
                    {"name": "Base", "tvl": 3_500_000_000.0},
                    {"name": "Ethereum", "tvl": 59_000_000_000.0},
                ],
            )

        # 3. Target x402 endpoint audited by audit_x402_endpoint
        if host == "merchant.example.com" and path == "/api/paid":
            quote = {
                "x402Version": 2,
                "error": "Payment required",
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "amount": "2000",
                        "asset": CANONICAL_BASE_MAINNET_USDC,
                        "payTo": "0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
                        "maxTimeoutSeconds": 300,
                    }
                ],
            }
            return httpx.Response(402, json=quote, headers={"PAYMENT-REQUIRED": encode_x402_header(quote)})

        # 4. Multi-source research search
        if host == "en.wikipedia.org":
            return httpx.Response(
                200,
                json={
                    "query": {
                        "search": [
                            {
                                "title": "JSON Schema",
                                "snippet": "<span>Declarative validation standard</span>",
                                "timestamp": "2026-12-01T00:00:00Z",
                            }
                        ]
                    }
                },
            )
        if host == "api.github.com":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "full_name": "coinbase/x402",
                            "html_url": "https://github.com/coinbase/x402",
                            "description": "HTTP 402 internet-native payments protocol",
                            "stargazers_count": 5200,
                            "language": "TypeScript",
                            "updated_at": "2026-12-20T00:00:00Z",
                        }
                    ]
                },
            )
        if host == "hn.algolia.com":
            return httpx.Response(
                200,
                json={
                    "hits": [
                        {
                            "title": "Show HN: Deterministic x402 MCP Guardrails",
                            "url": "https://news.ycombinator.com/item?id=999999",
                            "points": 142,
                            "num_comments": 37,
                            "created_at": "2026-12-19T12:00:00Z",
                        }
                    ]
                },
            )
        if host == "export.arxiv.org":
            xml = """<?xml version="1.0" encoding="UTF-8"?>
            <feed xmlns="http://www.w3.org/2005/Atom">
              <entry>
                <id>http://arxiv.org/abs/2612.00402v1</id>
                <published>2026-12-10T00:00:00Z</published>
                <title>Autonomous Micropayments for AI Agents</title>
                <summary>Formal verification of zero-debit payment protocols.</summary>
              </entry>
            </feed>"""
            return httpx.Response(200, text=xml)

        return httpx.Response(404)

    return httpx.AsyncClient(transport=httpx.MockTransport(_handler))


async def test_unit_all_4_live_intel_tools_pass_fail_and_ssrf_guard() -> None:
    mock_http = _build_mock_upstream_client()
    safe_ext = StructuredExtractor(
        config=ExtractorConfig(allow_private_urls=False),
        dns_resolver=lambda host, _port: ["93.184.216.34"] if host == "merchant.example.com" else ["127.0.0.1"],
    )
    async with mock_http:
        # 13. base_onchain_intel PASS (with automatic RPC failover!) & invalid address FAIL
        r_onchain = await run_base_onchain_intel(
            address=CANONICAL_BASE_MAINNET_USDC,
            http_client=mock_http,
        )
        assert r_onchain.passed and r_onchain.data is not None
        assert r_onchain.data["is_contract"] is True
        assert r_onchain.data["usdc_balance"] == 125.5
        assert r_onchain.data["rpc_source"] == "mainnet.base.org"

        r_bad_addr = await run_base_onchain_intel(address="not-an-address", http_client=mock_http)
        assert not r_bad_addr.passed

        # 14. crypto_market_brief PASS & unsupported symbol FAIL
        r_mkt = await run_crypto_market_brief(
            symbols=["BTC", "ETH"],
            include_chain_tvl=True,
            http_client=mock_http,
        )
        assert r_mkt.passed and r_mkt.data is not None
        assert r_mkt.data["asset_count"] == 2
        assert r_mkt.data["quotes"][0]["sources_checked"] == 2
        assert r_mkt.data["chain_tvl_usd"]["Base"] == 3_500_000_000.0

        r_bad_sym = await run_crypto_market_brief(symbols=["UNKNOWN_MEME_999"], http_client=mock_http)
        assert not r_bad_sym.passed

        # 15. audit_x402_endpoint PASS, price-cap flag, and strict SSRF block!
        r_audit = await run_audit_x402_endpoint(
            url="https://merchant.example.com/api/paid",
            max_price_usd=0.01,
            extractor=safe_ext,
            http_client=mock_http,
        )
        assert r_audit.passed and r_audit.data is not None
        assert r_audit.data["is_x402"] is True
        assert r_audit.data["canonical_base_usdc"] is True
        assert r_audit.data["can_pay"] is True

        r_expensive = await run_audit_x402_endpoint(
            url="https://merchant.example.com/api/paid",
            max_price_usd=0.0005,
            extractor=safe_ext,
            http_client=mock_http,
        )
        assert r_expensive.passed and r_expensive.data is not None
        assert r_expensive.data["can_pay"] is False
        assert "exceeds_max_price" in r_expensive.data["risk_flags"]

        for ssrf_url in ("http://127.0.0.1:8000/dashboard", "http://169.254.169.254/latest/meta-data/"):
            r_ssrf = await run_audit_x402_endpoint(url=ssrf_url, extractor=safe_ext, http_client=mock_http)
            assert not r_ssrf.passed
            assert r_ssrf.verification.errors[0].constraint == "ssrf_blocked"

        # 16. web_research_search PASS across all 4 sources
        r_search = await run_web_research_search(
            query="x402 JSON Schema",
            max_results=6,
            sources=["wikipedia", "github", "hackernews", "arxiv"],
            http_client=mock_http,
        )
        assert r_search.passed and r_search.data is not None
        assert r_search.data["result_count"] == 4
        assert set(r_search.data["sources_succeeded"]) == {"wikipedia", "github", "hackernews", "arxiv"}


async def test_e2e_rest_settlement_zero_debit_origin_batch_and_discovery_routes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://ai-agentz.com")
    ledger = SwarmLedger(tmp_path / "profitability_e2e.db")
    fac_app, fac_state = create_mock_facilitator_app(MockFacilitatorState())
    fac_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=fac_app))
    mock_http = _build_mock_upstream_client()
    safe_ext = StructuredExtractor(
        config=ExtractorConfig(allow_private_urls=False),
        dns_resolver=lambda host, _port: ["93.184.216.34"] if host == "merchant.example.com" else ["127.0.0.1"],
    )

    app = create_app(
        ledger=ledger,
        extractor=safe_ext,
        pricing_registry=build_full_pricing_registry(),
        x402_config=X402Config(
            network="eip155:8453",
            asset=CANONICAL_BASE_MAINNET_USDC,
            pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
            facilitator_url="http://mock-fac.local",
            public_base_url="https://ai-agentz.com",
        ),
        facilitator_client=fac_client,
        fetch_client=mock_http,
    )

    async with fac_client, mock_http:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                # 1. Cross-origin browser MCP call (Origin: https://kitscout.dev) succeeds with 200 (not 403!)
                r_origin = await client.post(
                    "/mcp",
                    headers={**MCP_HEADERS, "Origin": "https://kitscout.dev"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                )
                assert r_origin.status_code == 200
                assert len(r_origin.json()["result"]["tools"]) == 23

                # 2. MCP 2025-03-26 JSON-RPC batch array succeeds with 200 list
                r_batch = await client.post(
                    "/mcp",
                    headers=MCP_HEADERS,
                    json=[
                        {"jsonrpc": "2.0", "id": 10, "method": "ping"},
                        {"jsonrpc": "2.0", "method": "notifications/initialized"},
                        {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
                    ],
                )
                assert r_batch.status_code == 200
                batch_data = r_batch.json()
                assert isinstance(batch_data, list) and len(batch_data) == 2
                assert len(batch_data[1]["result"]["tools"]) == 23

                # 3. Empty-body {} HTTP x402 quote probe on POST /mcp returns HTTP 402 + PAYMENT-REQUIRED
                r_empty_mcp = await client.post("/mcp", headers={"Content-Type": "application/json"}, json={})
                assert r_empty_mcp.status_code == 402
                assert "payment-required" in r_empty_mcp.headers

                # 4. Misconfigured base-URL JSON-RPC POST / routes cleanly to /mcp
                r_root_rpc = await client.post(
                    "/",
                    headers=MCP_HEADERS,
                    json={"jsonrpc": "2.0", "id": 99, "method": "tools/list"},
                )
                assert r_root_rpc.status_code == 200
                assert len(r_root_rpc.json()["result"]["tools"]) == 23

                # 5. Synthetic monitor User-Agents do not pollute demand_signals
                await client.post(
                    "/api/v1/base_onchain_intel",
                    headers={"User-Agent": "lumiere-paycheck-prober/1.0 (+https://lumierepaycheck.org)"},
                    json={},
                )
                assert ledger.list_demand_signals(channel="mcp_402_challenge") == []

                # 6. Paid REST call on base_onchain_intel settles 8000 atomic USDC on PASS
                r_q = await client.post("/api/v1/base_onchain_intel", json={"address": CANONICAL_BASE_MAINNET_USDC})
                assert r_q.status_code == 402
                pr = decode_x402_header(r_q.headers["payment-required"])
                assert pr["accepts"][0]["amount"] == "8000"

                sig = _sign_mock_header(pr)
                r_paid = await client.post(
                    "/api/v1/base_onchain_intel",
                    headers={"PAYMENT-SIGNATURE": sig},
                    json={"address": CANONICAL_BASE_MAINNET_USDC},
                )
                assert r_paid.status_code == 200
                assert "payment-response" in r_paid.headers
                assert r_paid.json()["data"]["usdc_balance"] == 125.5
                assert fac_state.total_debited(PAYER) == 8000

                # 7. Paid REST call with SSRF URL on audit_x402_endpoint fails with 422 and 0 additional USDC debited
                r_q_aud = await client.post("/api/v1/audit_x402_endpoint", json={"url": "http://127.0.0.1:8000"})
                pr_aud = decode_x402_header(r_q_aud.headers["payment-required"])
                r_fail_aud = await client.post(
                    "/api/v1/audit_x402_endpoint",
                    headers={"PAYMENT-SIGNATURE": _sign_mock_header(pr_aud)},
                    json={"url": "http://127.0.0.1:8000/dashboard"},
                )
                assert r_fail_aud.status_code == 422
                assert "payment-response" not in r_fail_aud.headers
                assert r_fail_aud.json()["debited_atomic_usdc"] == 0
                assert fac_state.total_debited(PAYER) == 8000

                # 8. New trust & discovery endpoints
                r_pc = await client.get("/.well-known/paycheck.json")
                assert r_pc.status_code == 200
                pc = r_pc.json()
                assert pc["payTo"] == ["0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E"]
                assert "/api/v1/base_onchain_intel" in pc["requests"]
                assert "/api/v1/validate_json_schema" in pc["tests"]

                for card_path in ("/.well-known/mcp.json", "/.well-known/mcp/server-card.json", "/mcp/server-card"):
                    rc = await client.get(card_path)
                    assert rc.status_code == 200
                    assert len(rc.json()["tools"]) == 23

                r_trust = await client.get("/.well-known/x402-trust.txt")
                assert r_trust.status_code == 200 and len(r_trust.text.strip()) > 40

                r_map = await client.get("/sitemap.xml")
                assert r_map.status_code == 200 and "/api/v1/crypto_market_brief" in r_map.text

                r_fav = await client.get("/favicon.ico")
                assert r_fav.status_code == 200 and "<svg" in r_fav.text

                r_disc = await client.get("/.well-known/x402")
                assert len(r_disc.json()["resourceDetails"]) == 23

                r_oa = await client.get("/.well-known/openapi.json")
                assert r_oa.status_code == 200
                post_op = r_oa.json()["paths"]["/api/v1/crypto_market_brief"]["post"]
                assert post_op["x-payment-info"]["price"]["amount"] == "0.008000"
