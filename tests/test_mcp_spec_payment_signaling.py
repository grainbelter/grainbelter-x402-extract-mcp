"""x402 v2 MCP transport-spec payment signaling (default mode).

Spec: https://github.com/coinbase/x402/blob/main/specs/transports-v2/mcp.md
Unpaid MCP ``tools/call`` MUST return a JSON-RPC tool result with ``isError: true``, the
``PaymentRequired`` object in ``structuredContent`` and JSON-encoded in ``content[0].text``.
Payment arrives in ``_meta["x402/payment"]``; settlement returns ``_meta["x402/payment-response"]``.
REST ``/api/v1/*`` keeps HTTP 402.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest

from examples.x402_agent_client_demo import extract_mcp_payment_required
from finance.ledger import SwarmLedger
from server.main import create_app
from server.x402_middleware import X402Config, build_full_pricing_registry, decode_x402_header
from tests.mock_facilitator import MockFacilitatorState, create_mock_facilitator_app
from tests.test_x402_client import MCP_HEADERS

pytestmark = [pytest.mark.asyncio, pytest.mark.mcp_jsonrpc_signaling]

PAYER = "0x7777777777777777777777777777777777777777"
GUARDRAIL_ARGS: dict[str, Any] = {
    "payload": {
        "currency": "USDC",
        "line_items": [{"sku": "A1", "quantity": 2, "unit_price": 25.0}],
        "total_amount": 50.0,
    },
    "expected_currency": "USDC",
    "available_balance": 100.0,
    "max_spend_cap": 75.0,
}


def _payment_payload(payment_required: dict[str, Any], *, signature_prefix: str = "0xmock_valid_") -> dict[str, Any]:
    req = payment_required["accepts"][0]
    nonce = uuid.uuid4().hex
    return {
        "x402Version": 2,
        "resource": payment_required.get("resource", {}),
        "accepted": req,
        "payload": {
            "signature": f"{signature_prefix}{nonce}",
            "authorization": {
                "from": PAYER,
                "to": req["payTo"],
                "value": req["amount"],
                "validAfter": "0",
                "validBefore": "9999999999",
                "nonce": nonce,
            },
        },
    }


def _rpc(tool: str, args: dict[str, Any], meta: dict[str, Any] | None = None) -> dict[str, Any]:
    params: dict[str, Any] = {"name": tool, "arguments": args}
    if meta:
        params["_meta"] = meta
    return {"jsonrpc": "2.0", "id": f"t-{uuid.uuid4().hex[:6]}", "method": "tools/call", "params": params}


async def _run(tmp_path: Path, scenario) -> None:  # type: ignore[no-untyped-def]
    ledger = SwarmLedger(tmp_path / "spec_signal.db")
    fac_app, _ = create_mock_facilitator_app(MockFacilitatorState())
    fac_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=fac_app))
    app = create_app(
        ledger=ledger,
        pricing_registry=build_full_pricing_registry(),
        x402_config=X402Config(facilitator_url="http://mock-fac.local"),
        facilitator_client=fac_client,
    )
    try:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
            ) as client:
                await scenario(client)
    finally:
        await fac_client.aclose()


async def test_unpaid_mcp_tools_call_returns_spec_jsonrpc_payment_required(tmp_path: Path) -> None:
    async def scenario(client: httpx.AsyncClient) -> None:
        body = _rpc("verify_checkout_guardrail", GUARDRAIL_ARGS)
        r = await client.post("/mcp", headers=MCP_HEADERS, json=body)
        assert r.status_code == 200
        msg = r.json()
        assert msg["jsonrpc"] == "2.0" and msg["id"] == body["id"]
        result = msg["result"]
        assert result["isError"] is True
        pr = result["structuredContent"]
        assert pr["x402Version"] == 2
        assert pr["accepts"][0]["amount"] == "3500"
        assert pr["accepts"][0]["scheme"] == "exact"
        # content[0].text MUST be the JSON encoding of the identical object
        assert json.loads(result["content"][0]["text"]) == pr
        # Bazaar discovery + header retained for HTTP-aware clients
        assert "bazaar" in pr["extensions"]
        assert decode_x402_header(r.headers["payment-required"]) == pr
        assert extract_mcp_payment_required(r) == pr

    await _run(tmp_path, scenario)


async def test_meta_payment_settles_and_returns_meta_payment_response(tmp_path: Path) -> None:
    async def scenario(client: httpx.AsyncClient) -> None:
        r1 = await client.post("/mcp", headers=MCP_HEADERS, json=_rpc("verify_checkout_guardrail", GUARDRAIL_ARGS))
        pr = r1.json()["result"]["structuredContent"]
        paid = _rpc("verify_checkout_guardrail", GUARDRAIL_ARGS, meta={"x402/payment": _payment_payload(pr)})
        r2 = await client.post("/mcp", headers=MCP_HEADERS, json=paid)
        assert r2.status_code == 200
        result = r2.json()["result"]
        assert result.get("isError") is not True
        assert result["structuredContent"]["data"]["approved"] is True
        receipt = result["_meta"]["x402/payment-response"]
        assert receipt["success"] is True and receipt["payer"] == PAYER
        assert "payment-response" in r2.headers

    await _run(tmp_path, scenario)


async def test_invalid_meta_payment_returns_jsonrpc_payment_required_with_reason(tmp_path: Path) -> None:
    async def scenario(client: httpx.AsyncClient) -> None:
        r1 = await client.post("/mcp", headers=MCP_HEADERS, json=_rpc("verify_checkout_guardrail", GUARDRAIL_ARGS))
        pr = r1.json()["result"]["structuredContent"]
        bad = _rpc(
            "verify_checkout_guardrail",
            GUARDRAIL_ARGS,
            meta={"x402/payment": _payment_payload(pr, signature_prefix="0xbad_")},
        )
        r2 = await client.post("/mcp", headers=MCP_HEADERS, json=bad)
        assert r2.status_code == 200
        result = r2.json()["result"]
        assert result["isError"] is True
        assert "invalid_signature" in result["structuredContent"]["error"]
        assert "payment-response" not in r2.headers

    await _run(tmp_path, scenario)


async def test_rest_endpoint_still_returns_http_402(tmp_path: Path) -> None:
    async def scenario(client: httpx.AsyncClient) -> None:
        r = await client.post("/api/v1/verify_checkout_guardrail", json=GUARDRAIL_ARGS)
        assert r.status_code == 402 and "payment-required" in r.headers

    await _run(tmp_path, scenario)


async def test_http402_env_restores_legacy_mcp_signaling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("X402_MCP_PAYMENT_SIGNALING", "http402")

    async def scenario(client: httpx.AsyncClient) -> None:
        r = await client.post("/mcp", headers=MCP_HEADERS, json=_rpc("verify_checkout_guardrail", GUARDRAIL_ARGS))
        assert r.status_code == 402 and r.json()["x402Version"] == 2
        assert extract_mcp_payment_required(r) is not None

    await _run(tmp_path, scenario)
