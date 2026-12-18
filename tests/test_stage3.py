"""Stage 3 End-to-End verification suite: Multi-Tool Micro-Service Swarm (Tools #1-#8)
and A2A Task Broker (inbound x402 gating, local dispatch, external peer x402 delegation,
budget enforcement, and anti-Sybil loop prevention).
"""

from __future__ import annotations

import json
import os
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
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from finance.ledger import SwarmLedger
from server.main import create_app
from server.x402_middleware import (
    X402Config,
    build_stage3_pricing_registry,
    decode_x402_header,
    encode_x402_header,
)
from swarm.extractor import ExtractorConfig, StructuredExtractor
from tests.mock_facilitator import MockFacilitatorState, create_mock_facilitator_app
from tests.test_x402_client import MCP_HEADERS, sign_eip3009_x402_payment

ALL_8_TOOLS = [
    "extract_structured_json",
    "extract_table_json",
    "validate_json_schema",
    "clean_html_markdown",
    "diff_structured_json",
    "classify_content_json",
    "summarize_structured_json",
    "verify_x402_receipt",
]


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


def _create_mock_peer_agent_app(peer_pay_to: str, price_atomic: int = 3000) -> Starlette:
    """Simulated external x402 peer agent hosting `enrich_company_profile` behind HTTP 402."""

    async def peer_mcp(request: Request) -> JSONResponse:
        body = await request.json()
        req_id = body.get("id", 1)
        params = body.get("params") or {}
        args = params.get("arguments") or {}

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

        company = str(args.get("company", "Unknown"))
        receipt = {
            "success": True,
            "transaction": f"0xpeer_{uuid.uuid4().hex}",
            "network": "eip155:84532",
            "payer": "x402-extract-mcp",
            "payTo": peer_pay_to,
            "amount": str(price_atomic),
        }
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": False,
                    "structuredContent": {
                        "verified": True,
                        "company": company,
                        "sector": "AI Infrastructure",
                        "hq": "San Francisco, CA",
                    },
                },
            },
            headers={"PAYMENT-RESPONSE": encode_x402_header(receipt)},
        )

    return Starlette(routes=[Route("/mcp", endpoint=peer_mcp, methods=["POST"])])


@pytest.fixture(scope="module")
def stage3_stack(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    db_dir = tmp_path_factory.mktemp("stage3_ledger")
    ledger = SwarmLedger(db_dir / "ledger.db")

    fac_port = _find_free_port()
    peer_port = _find_free_port()
    mcp_port = _find_free_port()

    fac_app, fac_state = create_mock_facilitator_app(MockFacilitatorState())
    fac_server = _BackgroundServer(fac_app, fac_port)

    peer_pay_to = Account.create().address
    peer_app = _create_mock_peer_agent_app(peer_pay_to, price_atomic=3000)
    peer_server = _BackgroundServer(peer_app, peer_port)

    async def peer_signer(payment_required: dict[str, Any]) -> str:
        return _sign_mock_payment(payer="0x9999999999999999999999999999999999999999", payment_required=payment_required)

    x402_cfg = X402Config(
        facilitator_url=fac_server.base_url,
        public_base_url=f"http://127.0.0.1:{mcp_port}",
        network="eip155:84532",
        asset="0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        pay_to="0x6D12Db0c334106C36E19Cd0a6144a82d10E5c675",
    )
    extractor = StructuredExtractor(
        config=ExtractorConfig(
            ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
            ollama_model=os.getenv("OLLAMA_MODEL", "qwen2.5:3b"),
            ollama_timeout_seconds=120.0,
        )
    )
    app = create_app(
        ledger=ledger,
        extractor=extractor,
        pricing_registry=build_stage3_pricing_registry(),
        x402_config=x402_cfg,
        peer_payment_signer=peer_signer,
    )
    mcp_server = _BackgroundServer(app, mcp_port)

    fac_server.start()
    peer_server.start()
    mcp_server.start()
    try:
        yield {
            "mcp_url": mcp_server.base_url,
            "peer_url": peer_server.base_url,
            "fac_state": fac_state,
            "ledger": ledger,
        }
    finally:
        mcp_server.stop()
        peer_server.stop()
        fac_server.stop()


async def _call_paid_mcp(
    client: httpx.AsyncClient,
    *,
    tool_name: str,
    arguments: dict[str, Any],
    payer: str,
    expected_price: int,
) -> httpx.Response:
    rpc = {
        "jsonrpc": "2.0",
        "id": uuid.uuid4().hex[:8],
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    r_402 = await client.post("/mcp", headers=MCP_HEADERS, json=rpc)
    assert r_402.status_code == 402
    pr = decode_x402_header(r_402.headers["payment-required"])
    assert int(pr["accepts"][0]["amount"]) == expected_price

    sig = _sign_mock_payment(payer=payer, payment_required=pr)
    return await client.post(
        "/mcp",
        headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": sig},
        json=rpc,
    )


@pytest.mark.asyncio
async def test_1_stage3_discovery_lists_all_8_tools_and_a2a_agent_card(
    stage3_stack: dict[str, Any],
) -> None:
    async with httpx.AsyncClient(base_url=stage3_stack["mcp_url"], timeout=30.0) as client:
        r_health = await client.get("/health")
        assert r_health.status_code == 200
        h = r_health.json()
        assert h["phase"] == "3"
        assert h["a2a_enabled"] is True
        assert h["active_tools"] == ALL_8_TOOLS

        r_card = await client.get("/.well-known/agent.json")
        assert r_card.status_code == 200
        card = r_card.json()
        assert [s["name"] for s in card["skills"]] == ALL_8_TOOLS
        assert card["protocol"]["a2a"]["endpoint"].endswith("/a2a")
        assert card["protocol"]["a2a"]["tasksEndpoint"].endswith("/a2a/tasks")
        assert card["authentication"]["schemes"] == ["x402"]

        r_list = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert r_list.status_code == 200
        names = [t["name"] for t in r_list.json()["result"]["tools"]]
        assert names == ALL_8_TOOLS


@pytest.mark.asyncio
async def test_2_deterministic_tools_2_3_4_5_8_settle_on_pass_and_zero_debit_on_fail(
    stage3_stack: dict[str, Any],
) -> None:
    fac: MockFacilitatorState = stage3_stack["fac_state"]
    payer = "0x4444444444444444444444444444444444444444"
    expected_debit = 0

    async with httpx.AsyncClient(base_url=stage3_stack["mcp_url"], timeout=60.0) as client:
        # Tool #2: extract_table_json PASS (4000) & FAIL (0)
        r_tbl = await _call_paid_mcp(
            client,
            tool_name="extract_table_json",
            arguments={
                "html": "<table><tr><th>Tier</th><th>USD</th><th>Active</th></tr><tr><td>Pro</td><td>49.5</td><td>true</td></tr></table>",
                "required_columns": ["Tier", "USD"],
            },
            payer=payer,
            expected_price=4000,
        )
        assert r_tbl.status_code == 200 and "payment-response" in r_tbl.headers
        tbl_data = r_tbl.json()["result"]["structuredContent"]["data"]
        assert tbl_data["rows"] == [{"Tier": "Pro", "USD": 49.5, "Active": True}]
        expected_debit += 4000

        r_tbl_fail = await _call_paid_mcp(
            client,
            tool_name="extract_table_json",
            arguments={"html": "<p>No table here</p>"},
            payer=payer,
            expected_price=4000,
        )
        assert r_tbl_fail.status_code == 200
        assert r_tbl_fail.json()["result"]["isError"] is True
        assert "payment-response" not in r_tbl_fail.headers

        # Tool #3: validate_json_schema PASS (1000) & FAIL on invalid schema (0)
        r_val = await _call_paid_mcp(
            client,
            tool_name="validate_json_schema",
            arguments={
                "payload": {"price": "bad"},
                "json_schema": {"type": "object", "properties": {"price": {"type": "number"}}, "required": ["price"]},
            },
            payer=payer,
            expected_price=1000,
        )
        assert r_val.status_code == 200 and "payment-response" in r_val.headers
        val_data = r_val.json()["result"]["structuredContent"]["data"]
        assert val_data["valid"] is False and len(val_data["error_hash"]) == 64
        expected_debit += 1000

        r_val_fail = await _call_paid_mcp(
            client,
            tool_name="validate_json_schema",
            arguments={"payload": {}, "json_schema": {"type": "invalid_schema_type"}},
            payer=payer,
            expected_price=1000,
        )
        assert r_val_fail.json()["result"]["isError"] is True
        assert "payment-response" not in r_val_fail.headers

        # Tool #4: clean_html_markdown PASS (2000)
        r_clean = await _call_paid_mcp(
            client,
            tool_name="clean_html_markdown",
            arguments={
                "html": "<html><head><title>Doc</title><script>bad()</script></head><body><h1>Intro</h1><a href='https://x402.org'>x402</a></body></html>"
            },
            payer=payer,
            expected_price=2000,
        )
        assert r_clean.status_code == 200 and "payment-response" in r_clean.headers
        clean_data = r_clean.json()["result"]["structuredContent"]["data"]
        assert clean_data["title"] == "Doc" and "Intro" in clean_data["headings"]
        assert clean_data["links"][0]["href"] == "https://x402.org"
        expected_debit += 2000

        # Tool #5: diff_structured_json PASS (2500)
        r_diff = await _call_paid_mcp(
            client,
            tool_name="diff_structured_json",
            arguments={"before": {"a": 1, "b": 2}, "after": {"a": 1, "b": 3, "c": 4}},
            payer=payer,
            expected_price=2500,
        )
        assert r_diff.status_code == 200 and "payment-response" in r_diff.headers
        diff_data = r_diff.json()["result"]["structuredContent"]["data"]
        assert diff_data["identical"] is False
        assert diff_data["change_count"] == 2
        assert len(diff_data["diff_hash"]) == 64
        expected_debit += 2500

        # Tool #8: verify_x402_receipt PASS (1500) with real EIP-3009 signature & FAIL (0)
        ephemeral = Account.create()
        receiver = Account.create().address
        pr_sample = {
            "x402Version": 2,
            "resource": {"url": "http://127.0.0.1:8000/mcp#extract_structured_json"},
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "eip155:84532",
                    "amount": "5000",
                    "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                    "payTo": receiver,
                    "maxTimeoutSeconds": 60,
                    "extra": {"name": "USDC", "version": "2"},
                }
            ],
        }
        sig_header, _ = sign_eip3009_x402_payment(
            private_key=ephemeral.key.hex(), payment_required=pr_sample
        )
        r_ver = await _call_paid_mcp(
            client,
            tool_name="verify_x402_receipt",
            arguments={
                "encoded_header": sig_header,
                "expected_pay_to": receiver,
                "min_amount_atomic": 5000,
            },
            payer=payer,
            expected_price=1500,
        )
        assert r_ver.status_code == 200 and "payment-response" in r_ver.headers
        ver_data = r_ver.json()["result"]["structuredContent"]["data"]
        assert ver_data["signature_verified"] is True
        assert ver_data["payer"].lower() == ephemeral.address.lower()
        expected_debit += 1500

        r_ver_fail = await _call_paid_mcp(
            client,
            tool_name="verify_x402_receipt",
            arguments={"encoded_header": "not-valid-base64!!!"},
            payer=payer,
            expected_price=1500,
        )
        assert r_ver_fail.json()["result"]["isError"] is True
        assert "payment-response" not in r_ver_fail.headers

    assert fac.total_debited(payer) == expected_debit


@pytest.mark.asyncio
async def test_3_ollama_tools_6_and_7_classify_and_summarize_live(
    stage3_stack: dict[str, Any],
) -> None:
    fac: MockFacilitatorState = stage3_stack["fac_state"]
    payer = "0x5555555555555555555555555555555555555555"

    async with httpx.AsyncClient(base_url=stage3_stack["mcp_url"], timeout=150.0) as client:
        # Tool #6: classify_content_json LIVE Ollama (5000)
        r_cls = await _call_paid_mcp(
            client,
            tool_name="classify_content_json",
            arguments={
                "categories": ["finance", "sports", "weather"],
                "text": "Base L2 settled 5,000 atomic USDC via EIP-3009 transferWithAuthorization.",
            },
            payer=payer,
            expected_price=5000,
        )
        assert r_cls.status_code == 200 and "payment-response" in r_cls.headers
        cls_data = r_cls.json()["result"]["structuredContent"]["data"]
        assert cls_data["category"] == "finance"
        assert 0.0 <= cls_data["confidence"] <= 1.0

        # Tool #7: summarize_structured_json LIVE Ollama (6000)
        r_sum = await _call_paid_mcp(
            client,
            tool_name="summarize_structured_json",
            arguments={
                "text": (
                    "The x402 protocol enables HTTP 402 micropayments using USDC on Base. "
                    "AI agents verify authorizations before compute and settle strictly on deterministic PASS."
                ),
                "min_bullets": 1,
                "max_bullets": 3,
            },
            payer=payer,
            expected_price=6000,
        )
        assert r_sum.status_code == 200 and "payment-response" in r_sum.headers
        sum_data = r_sum.json()["result"]["structuredContent"]["data"]
        assert sum_data["headline"]
        assert 1 <= len(sum_data["bullet_points"]) <= 3

        # Unsatisfiable bullet bounds (min_bullets=5, max_bullets=2) -> isError: true, 0 debit
        r_sum_fail = await _call_paid_mcp(
            client,
            tool_name="summarize_structured_json",
            arguments={"text": "Short text.", "min_bullets": 5, "max_bullets": 2},
            payer=payer,
            expected_price=6000,
        )
        assert r_sum_fail.status_code == 200
        assert r_sum_fail.json()["result"]["isError"] is True
        assert "payment-response" not in r_sum_fail.headers

    assert fac.total_debited(payer) == 11_000


@pytest.mark.asyncio
async def test_4_a2a_broker_inbound_x402_external_peer_delegation_and_anti_sybil(
    stage3_stack: dict[str, Any],
) -> None:
    fac: MockFacilitatorState = stage3_stack["fac_state"]
    ledger: SwarmLedger = stage3_stack["ledger"]
    payer = "0x6666666666666666666666666666666666666666"

    async with httpx.AsyncClient(base_url=stage3_stack["mcp_url"], timeout=60.0) as client:
        # 1. Inbound A2A JSON-RPC tasks/send for local skill requires HTTP 402
        a2a_req = {
            "jsonrpc": "2.0",
            "id": "req-a2a-1",
            "method": "tasks/send",
            "params": {
                "skillId": "diff_structured_json",
                "callerAgentId": "agent-buyer-01",
                "arguments": {"before": {"v": 1}, "after": {"v": 2}},
            },
        }
        r_402 = await client.post("/a2a", json=a2a_req)
        assert r_402.status_code == 402 and "payment-required" in r_402.headers
        pr = decode_x402_header(r_402.headers["payment-required"])
        assert pr["accepts"][0]["amount"] == "2500"

        # 2. Paid inbound A2A tasks/send -> 200 + PAYMENT-RESPONSE + _meta + SQLite persistence
        sig = _sign_mock_payment(payer=payer, payment_required=pr)
        r_ok = await client.post("/a2a", headers={"PAYMENT-SIGNATURE": sig}, json=a2a_req)
        assert r_ok.status_code == 200 and "payment-response" in r_ok.headers
        res = r_ok.json()["result"]
        assert res["status"]["state"] == "completed"
        assert res["verified"] is True
        assert "x402/payment-response" in res["_meta"]
        task_id = res["id"]

        # Free A2A task inspection via REST & JSON-RPC
        r_get = await client.get(f"/a2a/tasks/{task_id}")
        assert r_get.status_code == 200 and r_get.json()["status"]["state"] == "completed"
        assert fac.total_debited(payer) == 2500

        # 3. Register external peer agent hosting `enrich_company_profile` @ 3000 atomic USDC
        r_reg = await client.post(
            "/a2a/peers",
            json={
                "peerId": "peer-enrichment-01",
                "name": "Enrichment Peer",
                "agentCardUrl": f"{stage3_stack['peer_url']}/.well-known/agent.json",
                "endpointUrl": f"{stage3_stack['peer_url']}/mcp",
                "skills": ["enrich_company_profile"],
            },
        )
        assert r_reg.status_code == 201

        # 4. Budget guard rejects delegation if peer quotes > maxBudgetAtomic
        r_over = await client.post(
            "/a2a/tasks",
            json={
                "skillId": "enrich_company_profile",
                "callerAgentId": "agent-buyer-02",
                "maxBudgetAtomic": 1000,
                "arguments": {"company": "Helios Labs"},
            },
        )
        assert r_over.status_code == 200
        assert r_over.json()["status"]["state"] == "rejected"
        assert r_over.json()["error"]["error_hash"] == "peer_price_exceeds_budget"

        # 5. Delegation within budget requires inbound x402 payment at arbitrage markup (max(round(3000*1.35), 3000+2000)=5000)
        del_payload = {
            "skillId": "enrich_company_profile",
            "callerAgentId": "agent-buyer-02",
            "maxBudgetAtomic": 5000,
            "arguments": {"company": "Helios Labs"},
        }
        r_del_402 = await client.post("/a2a/tasks", json=del_payload)
        assert r_del_402.status_code == 402 and "payment-required" in r_del_402.headers
        del_pr = decode_x402_header(r_del_402.headers["payment-required"])
        assert del_pr["accepts"][0]["amount"] == "5000"
        assert del_pr["extensions"]["a2aBrokerage"]["vendor_cost_atomic"] == 3000
        assert del_pr["extensions"]["a2aBrokerage"]["spread_atomic"] == 2000

        del_sig = _sign_mock_payment(payer=payer, payment_required=del_pr)
        r_del = await client.post(
            "/a2a/tasks",
            headers={"PAYMENT-SIGNATURE": del_sig},
            json=del_payload,
        )
        assert r_del.status_code == 200 and "payment-response" in r_del.headers
        del_body = r_del.json()
        assert del_body["status"]["state"] == "completed"
        assert del_body["executor"] == {"type": "peer", "id": "peer-enrichment-01"}
        assert del_body["result"]["company"] == "Helios Labs"
        assert del_body["economics"]["quoted_price_atomic"] == 5000
        assert del_body["economics"]["inbound_revenue_atomic"] == 5000
        assert del_body["economics"]["vendor_cost_atomic"] == 3000
        assert del_body["economics"]["spread_atomic"] == 2000
        assert del_body["economics"]["tx_hash"].startswith("0xpeer_")
        assert fac.total_debited(payer) == 2500 + 5000

        peer_rec = ledger.get_a2a_peer("peer-enrichment-01")
        assert peer_rec is not None
        assert peer_rec.success_count == 1
        assert peer_rec.total_spent_atomic == 3000

        # 6. Anti-Sybil guard rejects reciprocal delegation loop (peer calling itself through broker)
        r_sybil = await client.post(
            "/a2a/tasks",
            json={
                "skillId": "enrich_company_profile",
                "callerAgentId": "peer-enrichment-01",
                "maxBudgetAtomic": 5000,
                "arguments": {"company": "Wash Trade Corp"},
            },
        )
        assert r_sybil.status_code == 200
        assert r_sybil.json()["status"]["state"] == "rejected"
        assert r_sybil.json()["error"]["error_hash"] == "sybil_cycle_rejected"
