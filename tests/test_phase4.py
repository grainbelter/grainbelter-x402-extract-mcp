"""Phase 4 verification suite: Base Mainnet (eip155:8453) preflight & EIP-712 domain,
Prometheus /metrics + auth guard, /.well-known/x402.json Bazaar manifest,
facilitator Bearer auth, and HTTP 429 rate limiting.
"""

from __future__ import annotations

import json
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from eth_account import Account
from jsonschema import Draft202012Validator

from finance.ledger import SwarmLedger
from scripts.bazaar_manifest import build_bazaar_manifest
from server.main import create_app
from server.mainnet_preflight import (
    NETWORK_PROFILES,
    evaluate_static_preflight,
    resolve_eip712_domain,
    run_live_network_preflight,
)
from server.x402_middleware import (
    X402Config,
    build_stage3_pricing_registry,
    decode_x402_header,
    encode_x402_header,
)
from swarm.extractor import ExtractorConfig, StructuredExtractor
from tests.mock_facilitator import MockFacilitatorState, create_mock_facilitator_app
from tests.test_x402_client import MCP_HEADERS


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _BackgroundServer:
    def __init__(self, app: Any, port: int) -> None:
        self.port = port
        self.base_url = f"http://127.0.0.1:{port}"
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self.thread.start()
        deadline = time.time() + 15.0
        while not self.server.started:
            if time.time() > deadline:
                raise RuntimeError(f"Server on port {self.port} failed to start")
            time.sleep(0.05)

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10.0)


def _sign_mock(payer: str, payment_required: dict[str, Any]) -> str:
    req = payment_required["accepts"][0]
    nonce = uuid.uuid4().hex
    return encode_x402_header(
        {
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
    )


# ---------------------------------------------------------------------------
# 1. Base Mainnet (eip155:8453) Preflight & Canonical EIP-712 Domain
# ---------------------------------------------------------------------------


def test_network_profiles_and_eip712_domain_names() -> None:
    assert NETWORK_PROFILES["eip155:84532"].usdc_contract == "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
    assert NETWORK_PROFILES["eip155:84532"].eip712_name == "USDC"
    assert NETWORK_PROFILES["eip155:8453"].usdc_contract == "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    assert NETWORK_PROFILES["eip155:8453"].eip712_name == "USD Coin"
    assert resolve_eip712_domain("eip155:8453") == ("USD Coin", "2")
    assert resolve_eip712_domain("eip155:84532") == ("USDC", "2")


def test_mainnet_preflight_blocks_misconfigurations_and_passes_valid_mainnet() -> None:
    pay_to = Account.create().address
    cold = Account.create().address

    # Misconfigured mainnet: testnet USDC contract, testnet facilitator, localhost URL, burn address
    bad_env = {
        "X402_NETWORK": "eip155:8453",
        "X402_USDC_CONTRACT": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        "X402_PAY_TO": "0x000000000000000000000000000000000000dEaD",
        "X402_FACILITATOR_URL": "https://x402.org/facilitator",
        "PUBLIC_BASE_URL": "http://127.0.0.1:8000",
    }
    bad_report = evaluate_static_preflight(bad_env)
    assert bad_report.passed is False
    failed_names = {c.name for c in bad_report.checks if not c.passed}
    assert {"usdc_contract", "pay_to_address", "facilitator_url", "public_base_url"}.issubset(failed_names)

    # Valid Base Mainnet configuration
    good_env = {
        "X402_NETWORK": "eip155:8453",
        "X402_USDC_CONTRACT": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "X402_PAY_TO": pay_to,
        "X402_FACILITATOR_URL": "https://facilitator.payai.network",
        "PUBLIC_BASE_URL": "https://extract.example.com",
        "TREASURY_COLD_WALLET_ADDRESS": cold,
    }
    good_report = evaluate_static_preflight(good_env)
    assert good_report.passed is True
    assert good_report.is_mainnet is True


@pytest.mark.asyncio
async def test_mainnet_live_preflight_verifies_rpc_chain_id_and_facilitator_supported() -> None:
    pay_to = Account.create().address
    cold = Account.create().address
    env = {
        "X402_NETWORK": "eip155:8453",
        "X402_USDC_CONTRACT": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "X402_PAY_TO": pay_to,
        "X402_FACILITATOR_URL": "https://cdp.example.com/v2/x402",
        "X402_FACILITATOR_API_KEY": "test-cdp-token",
        "BASE_RPC_URL": "https://mainnet.base.org",
        "PUBLIC_BASE_URL": "https://extract.example.com",
        "TREASURY_COLD_WALLET_ADDRESS": cold,
    }
    captured_auth: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "mainnet.base.org":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x2105"})  # 8453
        if request.url.path.endswith("/supported"):
            captured_auth.append(request.headers.get("authorization"))
            return httpx.Response(
                200,
                json={"kinds": [{"x402Version": 2, "scheme": "exact", "network": "eip155:8453"}]},
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        report = await run_live_network_preflight(env=env, http_client=client)

    assert report.passed is True
    assert captured_auth == ["Bearer test-cdp-token"]


# ---------------------------------------------------------------------------
# 2. Bazaar Manifest, Mainnet EIP-712 Header, Metrics, Auth & Rate Limiter
# ---------------------------------------------------------------------------


def test_bazaar_manifest_builder_validates_all_8_tools_for_base_mainnet() -> None:
    pay_to = Account.create().address
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=pay_to,
        facilitator_url="https://facilitator.payai.network",
        public_base_url="https://extract.example.com",
    )
    manifest = build_bazaar_manifest(registry=build_stage3_pricing_registry(), x402_config=cfg)
    assert manifest["x402Version"] == 2
    assert manifest["network"] == "eip155:8453"
    assert manifest["eip712Domain"] == {"name": "USD Coin", "version": "2"}
    assert manifest["resourceCount"] == 8
    for res in manifest["resources"]:
        assert res["accepts"][0]["extra"] == {"name": "USD Coin", "version": "2"}
        assert res["resource"]["url"] == "https://extract.example.com/mcp"
        assert res["resource"]["serviceName"] == "x402-extract-mcp"
        bazaar_ext = res["extensions"]["bazaar"]
        Draft202012Validator.check_schema(bazaar_ext["schema"])
        Draft202012Validator(bazaar_ext["schema"]).validate(bazaar_ext["info"])
        Draft202012Validator.check_schema(bazaar_ext["info"]["input"]["inputSchema"])


@pytest.mark.asyncio
async def test_phase4_endpoints_metrics_mainnet_402_facilitator_auth_and_rate_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db")
    fac_port = _find_free_port()
    mcp_port = _find_free_port()

    fac_app, fac_state = create_mock_facilitator_app(MockFacilitatorState())
    seen_fac_auth: list[str | None] = []

    async def auth_capturing_fac(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            hdrs = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
            seen_fac_auth.append(hdrs.get("authorization"))
        await fac_app(scope, receive, send)

    fac_server = _BackgroundServer(auth_capturing_fac, fac_port)
    pay_to = Account.create().address

    # Configure Base Mainnet profile + facilitator API key + strict rate limit (4 rpm)
    x402_cfg = X402Config(
        facilitator_url=fac_server.base_url,
        facilitator_api_key="secret-fac-key",
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=pay_to,
        public_base_url="https://extract.example.com",
        rate_limit_rpm=4,
    )
    app = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        pricing_registry=build_stage3_pricing_registry(),
        x402_config=x402_cfg,
    )
    mcp_server = _BackgroundServer(app, mcp_port)
    fac_server.start()
    mcp_server.start()

    try:
        async with httpx.AsyncClient(base_url=mcp_server.base_url, timeout=30.0) as client:
            # 1. /.well-known/x402.json publishes Base Mainnet "USD Coin" Bazaar catalog
            r_x402 = await client.get("/.well-known/x402.json")
            assert r_x402.status_code == 200
            x402_doc = r_x402.json()
            assert x402_doc["resourceCount"] == 8
            assert x402_doc["eip712Domain"] == {"name": "USD Coin", "version": "2"}

            # 2. Unpaid call returns HTTP 402 with Base Mainnet extra.name == "USD Coin"
            rpc_pass = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "diff_structured_json", "arguments": {"before": {"a": 1}, "after": {"a": 2}}},
            }
            r_402 = await client.post("/mcp", headers=MCP_HEADERS, json=rpc_pass)
            assert r_402.status_code == 402
            pr = decode_x402_header(r_402.headers["payment-required"])
            assert pr["accepts"][0]["network"] == "eip155:8453"
            assert pr["accepts"][0]["extra"] == {"name": "USD Coin", "version": "2"}

            # 3. Paid PASS call forwards Authorization Bearer token to facilitator /verify & /settle
            payer = "0x7777777777777777777777777777777777777777"
            sig = _sign_mock(payer, pr)
            r_ok = await client.post("/mcp", headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": sig}, json=rpc_pass)
            assert r_ok.status_code == 200 and "payment-response" in r_ok.headers
            assert seen_fac_auth == ["Bearer secret-fac-key", "Bearer secret-fac-key"]

            # 4. Paid deterministic FAIL call increments deterministic_fail metric & debits 0
            rpc_fail = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "validate_json_schema", "arguments": {"payload": {}, "json_schema": {"type": "bogus"}}},
            }
            r_402_f = await client.post("/mcp", headers=MCP_HEADERS, json=rpc_fail)
            pr_f = decode_x402_header(r_402_f.headers["payment-required"])
            sig_f = _sign_mock(payer, pr_f)
            r_fail = await client.post("/mcp", headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": sig_f}, json=rpc_fail)
            assert r_fail.status_code == 200 and r_fail.json()["result"]["isError"] is True
            assert "payment-response" not in r_fail.headers

            # 5. 5th paid request within 60s hits sliding-window rate limit (HTTP 429 + Retry-After)
            r_429 = await client.post("/mcp", headers=MCP_HEADERS, json=rpc_pass)
            assert r_429.status_code == 429
            assert int(r_429.headers["retry-after"]) >= 1

            # 6. GET /metrics exposes accurate Prometheus counters and WAL ledger gauges
            r_metrics = await client.get("/metrics")
            assert r_metrics.status_code == 200
            assert "text/plain" in r_metrics.headers["content-type"]
            body = r_metrics.text
            assert 'x402_requests_total{endpoint="mcp",tool="diff_structured_json",outcome="402_challenge"} 1' in body
            assert 'x402_requests_total{endpoint="mcp",tool="diff_structured_json",outcome="settled_pass"} 1' in body
            assert 'x402_requests_total{endpoint="mcp",tool="validate_json_schema",outcome="deterministic_fail"} 1' in body
            assert 'x402_requests_total{endpoint="mcp",tool="diff_structured_json",outcome="rate_limited"} 1' in body
            assert 'x402_settlement_atomic_usdc_total{tool="diff_structured_json",network="eip155:8453"} 2500' in body
            assert 'swarm_treasury_atomic_usdc{bucket="operating_reinvestment"} 1500' in body
            assert 'swarm_treasury_atomic_usdc{bucket="swarm_reserve"} 750' in body
            assert 'swarm_treasury_atomic_usdc{bucket="owner_sweep"} 250' in body

            # 7. Optional METRICS_AUTH_TOKEN enforces Bearer auth on /metrics
            monkeypatch.setenv("METRICS_AUTH_TOKEN", "prom-secret-123")
            r_unauth = await client.get("/metrics")
            assert r_unauth.status_code == 401
            r_auth = await client.get("/metrics", headers={"Authorization": "Bearer prom-secret-123"})
            assert r_auth.status_code == 200
    finally:
        mcp_server.stop()
        fac_server.stop()
