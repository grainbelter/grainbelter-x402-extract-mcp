"""P0 Hardening verification suite:
- P0-1: SSRF URL validation, DNS global-IP check, safe redirect validation, response byte cap.
- P0-2: Ollama concurrency semaphore and bounded queue wait timeout (zero double-charging).
- P0-3: Facilitator failover across X402_FACILITATOR_FALLBACK_URLS and SQLite WAL settlement idempotency.
"""

from __future__ import annotations

import asyncio
import json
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
from server.x402_middleware import (
    X402Config,
    build_phase1_pricing_registry,
    build_stage3_pricing_registry,
    decode_x402_header,
    encode_x402_header,
)
from swarm.extractor import (
    ExtractorConfig,
    ResponseTooLargeError,
    SSRFBlockedError,
    StructuredExtractor,
    fetch_html,
    validate_outbound_url,
)
from tests.mock_facilitator import MockFacilitatorState, create_mock_facilitator_app
from tests.test_x402_client import MCP_HEADERS

SIMPLE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {"title": {"type": "string", "minLength": 1}},
    "required": ["title"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# P0-1: SSRF Protection on URL Fetcher
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/admin",
        "http://127.0.0.1:11434/api/tags",
        "http://[::1]:8000/metrics",
        "http://0.0.0.0/",
        "http://10.0.0.5/internal",
        "http://172.16.10.1/secret",
        "http://192.168.1.1/router",
        "http://[fc00::1]/ula",
        "http://[fd12:3456::1]/ula",
        "http://169.254.169.254/latest/meta-data/",
        "http://[fe80::1]/link-local",
        "http://[::ffff:169.254.169.254]/mapped-meta",
        "http://[::ffff:127.0.0.1]/mapped-loopback",
        "http://224.0.0.1/multicast",
        "file:///etc/passwd",
        "ftp://example.com/file.txt",
        "gopher://127.0.0.1:6379/_INFO",
        "data:text/html,<h1>hi</h1>",
        "javascript:alert(1)",
    ],
)
def test_p0_1_ssrf_blocks_private_loopback_metadata_and_non_http_schemes(blocked_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(blocked_url)


def test_p0_1_ssrf_blocks_localhost_and_dns_resolving_to_private_or_metadata() -> None:
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url("http://localhost/metrics", dns_resolver=lambda h, p: ["127.0.0.1"])

    with pytest.raises(SSRFBlockedError):
        validate_outbound_url("https://rebind.evil.test/", dns_resolver=lambda h, p: ["93.184.216.34", "169.254.169.254"])

    # Globally routable public IP passes cleanly
    ok = validate_outbound_url("https://public.example.com/page", dns_resolver=lambda h, p: ["93.184.216.34"])
    assert ok == "https://public.example.com/page"


@pytest.mark.asyncio
async def test_p0_1_ssrf_blocks_redirect_to_private_ip_and_enforces_response_size_cap() -> None:
    def dns_stub(host: str, _port: int) -> list[str]:
        if host == "public.example.com":
            return ["93.184.216.34"]
        if host == "internal.corp":
            return ["10.20.30.40"]
        return ["127.0.0.1"]

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bounce":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        if request.url.path == "/bounce-dns":
            return httpx.Response(301, headers={"Location": "http://internal.corp/secret"})
        if request.url.path == "/huge":
            return httpx.Response(200, content=b"A" * 2048)
        if request.url.path == "/ok":
            return httpx.Response(200, text="<html><body><h1>Public Page</h1></body></html>")
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(redirect_handler)) as client:
        with pytest.raises(SSRFBlockedError):
            await fetch_html("https://public.example.com/bounce", client=client, dns_resolver=dns_stub)

        with pytest.raises(SSRFBlockedError):
            await fetch_html("https://public.example.com/bounce-dns", client=client, dns_resolver=dns_stub)

        with pytest.raises(ResponseTooLargeError):
            await fetch_html(
                "https://public.example.com/huge",
                client=client,
                max_response_bytes=512,
                dns_resolver=dns_stub,
            )

        body = await fetch_html(
            "https://public.example.com/ok",
            client=client,
            max_response_bytes=4096,
            dns_resolver=dns_stub,
        )
        assert "Public Page" in body


# ---------------------------------------------------------------------------
# P0-2: Ollama Concurrency Semaphore & Bounded Queue Wait
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p0_2_ollama_semaphore_bounds_concurrency_and_fails_fast_on_timeout() -> None:
    in_flight = 0
    max_in_flight = 0
    invocations = 0

    async def slow_ollama_handler(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, max_in_flight, invocations
        invocations += 1
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        try:
            await asyncio.sleep(0.35)
            return httpx.Response(
                200,
                json={"message": {"content": json.dumps({"title": "Bounded Success"})}},
            )
        finally:
            in_flight -= 1

    cfg = ExtractorConfig(
        ollama_base_url="http://ollama.local",
        ollama_model="qwen2.5:3b",
        ollama_max_concurrency=1,
        ollama_queue_timeout_seconds=0.10,
    )
    extractor = StructuredExtractor(config=cfg)

    async with httpx.AsyncClient(transport=httpx.MockTransport(slow_ollama_handler)) as client:
        r1, r2 = await asyncio.gather(
            extractor.extract(html="<h1>First</h1>", schema=SIMPLE_SCHEMA, http_client=client),
            extractor.extract(html="<h1>Second</h1>", schema=SIMPLE_SCHEMA, http_client=client),
        )

    assert max_in_flight == 1
    assert invocations == 1  # Second call failed fast before spawning a 2nd Ollama inference
    outcomes = sorted([r1, r2], key=lambda r: r.passed)
    failed_res, passed_res = outcomes[0], outcomes[1]
    assert passed_res.passed is True
    assert failed_res.passed is False
    assert failed_res.verification.errors[0].validator == "ollama_queue_timeout"


# ---------------------------------------------------------------------------
# P0-3: Facilitator Failover & Settlement Idempotency
# ---------------------------------------------------------------------------


def _sign_mock(payer: str, pr: dict[str, Any], nonce: str | None = None) -> str:
    req = pr["accepts"][0]
    chosen_nonce = nonce or uuid.uuid4().hex
    return encode_x402_header(
        {
            "x402Version": 2,
            "resource": pr.get("resource", {}),
            "accepted": req,
            "payload": {
                "signature": f"0xmock_valid_{chosen_nonce}",
                "authorization": {
                    "from": payer,
                    "to": req["payTo"],
                    "value": str(req["amount"]),
                    "nonce": chosen_nonce,
                },
            },
        }
    )


@pytest.mark.asyncio
async def test_p0_3_facilitator_failover_on_5xx_and_relayer_failure(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db")
    _, backup_state = create_mock_facilitator_app(MockFacilitatorState())
    backup_app, _ = create_mock_facilitator_app(backup_state)

    calls: list[tuple[str, str]] = []

    async def multi_facilitator_handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        calls.append((host, path))
        # Primary #1: returns 503 on /verify and relayer failure on /settle
        if host == "fac1.local":
            if path == "/verify":
                return httpx.Response(503, text="Service Unavailable")
            return httpx.Response(
                200,
                json={"success": False, "errorReason": "invalid_exact_evm_transaction_failed"},
            )
        # Primary #2: passes /verify, fails /settle as out-of-gas relayer
        if host == "fac2.local":
            if path == "/verify":
                body = json.loads(request.content.decode("utf-8"))
                payer = body["paymentPayload"]["payload"]["authorization"]["from"]
                return httpx.Response(200, json={"isValid": True, "payer": payer})
            return httpx.Response(
                200,
                json={"success": False, "errorReason": "invalid_exact_evm_transaction_failed"},
            )
        # Fallback #3: healthy mock facilitator settles cleanly!
        if host == "fac3.local":
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=backup_app), base_url="http://fac3.local") as c:
                return await c.post(path, content=request.content, headers={"content-type": "application/json"})
        return httpx.Response(404)

    fac_client = httpx.AsyncClient(transport=httpx.MockTransport(multi_facilitator_handler))
    x402_cfg = X402Config(
        facilitator_url="http://fac1.local",
        facilitator_fallback_urls=("http://fac2.local", "http://fac3.local"),
        public_base_url="http://127.0.0.1:8000",
        pay_to=Account.create().address,
    )
    app = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        pricing_registry=build_stage3_pricing_registry(),
        x402_config=x402_cfg,
        facilitator_client=fac_client,
    )

    try:
        async with app.app.state.mcp.session_manager.run():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
                rpc = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "diff_structured_json", "arguments": {"before": {"x": 1}, "after": {"x": 2}}},
                }
                r_402 = await client.post("/mcp", headers=MCP_HEADERS, json=rpc)
                assert r_402.status_code == 402
                pr = decode_x402_header(r_402.headers["payment-required"])

                payer = "0x8888888888888888888888888888888888888888"
                sig = _sign_mock(payer, pr)
                r_ok = await client.post("/mcp", headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": sig}, json=rpc)
                assert r_ok.status_code == 200
                assert "payment-response" in r_ok.headers
                assert backup_state.total_debited(payer) == 2500

                # Verify failover sequence hit fac1 -> fac2 on /verify and fac1 -> fac2 -> fac3 on /settle
                assert ("fac1.local", "/verify") in calls
                assert ("fac2.local", "/verify") in calls
                assert ("fac1.local", "/settle") in calls
                assert ("fac2.local", "/settle") in calls
                assert ("fac3.local", "/settle") in calls

                r_metrics = await client.get("/metrics")
                assert 'x402_facilitator_failovers_total{endpoint="/verify"} 1' in r_metrics.text
                assert 'x402_facilitator_failovers_total{endpoint="/settle"} 2' in r_metrics.text
    finally:
        await fac_client.aclose()


def test_p0_3_ledger_settlement_idempotency_prevents_double_credit(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db")
    ledger.register_worker("worker-idem", "qwen2.5:3b", initial_balance_atomic=10_000)

    auth_key = "eip155:84532:0xabc:nonce-1"
    state1, rec1 = ledger.begin_settlement_authorization(
        auth_key=auth_key,
        tool_name="extract_structured_json",
        worker_id="worker-idem",
        payer="0xabc",
        amount_atomic=5000,
    )
    assert state1 == "acquired" and rec1 is None

    # Concurrent duplicate while pending must see in_progress
    state_dup, _ = ledger.begin_settlement_authorization(
        auth_key=auth_key,
        tool_name="extract_structured_json",
        worker_id="worker-idem",
        payer="0xabc",
        amount_atomic=5000,
    )
    assert state_dup == "in_progress"

    receipt = {"success": True, "transaction": "0xtx_same_hash", "amount": "5000"}
    w1, split1 = ledger.record_settlement(
        tx_id="0xtx_same_hash",
        tool_name="extract_structured_json",
        worker_id="worker-idem",
        payer="0xabc",
        amount_atomic=5000,
        auth_key=auth_key,
        receipt=receipt,
    )
    assert w1.balance_atomic == 13_000
    assert ledger.get_treasury_balances() == {
        "operating_reinvestment": 3000,
        "swarm_reserve": 1500,
        "owner_sweep": 500,
    }

    # Calling record_settlement AGAIN with identical tx_id must NOT double-credit!
    w2, _ = ledger.record_settlement(
        tx_id="0xtx_same_hash",
        tool_name="extract_structured_json",
        worker_id="worker-idem",
        payer="0xabc",
        amount_atomic=5000,
        auth_key=auth_key,
        receipt=receipt,
    )
    assert w2.balance_atomic == 13_000
    assert w2.total_revenue_atomic == 5000
    assert w2.success_count == 1
    assert ledger.get_treasury_balances() == {
        "operating_reinvestment": 3000,
        "swarm_reserve": 1500,
        "owner_sweep": 500,
    }

    # Re-acquiring auth_key after settlement replays stored receipt
    state_after, rec_after = ledger.begin_settlement_authorization(
        auth_key=auth_key,
        tool_name="extract_structured_json",
        worker_id="worker-idem",
        payer="0xabc",
        amount_atomic=5000,
    )
    assert state_after == "already_settled"
    assert rec_after == receipt
