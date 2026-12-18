"""Stage 1B End-to-End PoC verification client.

Supports two modes:
1. `pytest tests/test_x402_client.py -v`:
   Runs deterministic offline E2E verification against local mock_facilitator.py,
   a local fixture HTML site, live local Ollama (qwen2.5:3b), and SQLite WAL ledger.
2. `python tests/test_x402_client.py`:
   Runs the live Base Sepolia (eip155:84532) smoke check against MCP_SERVER_URL using
   TEST_BUYER_PRIVATE_KEY (EIP-3009 TransferWithAuthorization) and BASE_RPC_URL
   ERC-20 balanceOf verification.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from dotenv import load_dotenv
from eth_account import Account
from eth_account.messages import encode_typed_data
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse
from starlette.routing import Route

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from finance.ledger import SwarmLedger  # noqa: E402
from server.main import create_app  # noqa: E402
from server.x402_middleware import (  # noqa: E402
    X402Config,
    build_phase1_pricing_registry,
    decode_x402_header,
    encode_x402_header,
)
from swarm.extractor import ExtractorConfig, StructuredExtractor  # noqa: E402
from tests.mock_facilitator import MockFacilitatorState, create_mock_facilitator_app  # noqa: E402

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}

VALID_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "product_name": {"type": "string", "minLength": 1},
        "price_usd": {"type": "number", "minimum": 0},
        "in_stock": {"type": "boolean"},
    },
    "required": ["product_name", "price_usd", "in_stock"],
    "additionalProperties": False,
}

UNSATISFIABLE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "price_usd": {
            "type": "number",
            "minimum": 100,
            "maximum": 10,
        }
    },
    "required": ["price_usd"],
    "additionalProperties": False,
}

SAMPLE_PRODUCT_HTML = """
<!doctype html>
<html>
  <head>
    <title>Helios Micro-Router</title>
    <meta name="description" content="Edge AI micro-router with Base settlement" />
    <script>window.__noise = "ignore_me";</script>
  </head>
  <body>
    <nav>Home | Docs | Pricing</nav>
    <main>
      <h1>Helios Micro-Router</h1>
      <p>Unit Price: 129.95 USD</p>
      <p>Inventory Status: In stock and shipping today.</p>
    </main>
    <footer>© 2026 Helios Labs</footer>
  </body>
</html>
"""

EIP3009_TYPES: dict[str, list[dict[str, str]]] = {
    "TransferWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ]
}


def _parse_chain_id(network: str) -> int:
    if network.startswith("eip155:"):
        return int(network.split(":", 1)[1])
    if network == "base-sepolia":
        return 84532
    if network == "base":
        return 8453
    raise ValueError(f"Unsupported EVM network identifier: {network}")


def sign_eip3009_x402_payment(
    *,
    private_key: str,
    payment_required: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    """Sign an x402 v2 exact-EVM EIP-3009 TransferWithAuthorization payment payload."""
    account = Account.from_key(private_key)
    requirements = payment_required["accepts"][0]
    chain_id = _parse_chain_id(str(requirements["network"]))
    extra = requirements.get("extra") or {}
    amount_int = int(requirements.get("amount") or requirements.get("maxAmountRequired"))
    max_timeout = int(requirements.get("maxTimeoutSeconds") or 60)

    now = int(time.time())
    valid_after = max(0, now - 60)
    valid_before = now + max_timeout
    nonce_bytes = secrets.token_bytes(32)
    nonce_hex = "0x" + nonce_bytes.hex()

    domain_data = {
        "name": str(extra.get("name", "USDC")),
        "version": str(extra.get("version", "2")),
        "chainId": chain_id,
        "verifyingContract": str(requirements["asset"]),
    }
    message_data = {
        "from": account.address,
        "to": str(requirements["payTo"]),
        "value": amount_int,
        "validAfter": valid_after,
        "validBefore": valid_before,
        "nonce": nonce_bytes,
    }

    signed = Account.sign_typed_data(
        private_key,
        domain_data=domain_data,
        message_types=EIP3009_TYPES,
        message_data=message_data,
    )
    signature_hex = signed.signature.hex()
    if not signature_hex.startswith("0x"):
        signature_hex = "0x" + signature_hex

    payload: dict[str, Any] = {
        "x402Version": 2,
        "resource": payment_required.get("resource", {}),
        "accepted": requirements,
        "payload": {
            "signature": signature_hex,
            "authorization": {
                "from": account.address,
                "to": str(requirements["payTo"]),
                "value": str(amount_int),
                "validAfter": str(valid_after),
                "validBefore": str(valid_before),
                "nonce": nonce_hex,
            },
        },
    }
    return encode_x402_header(payload), payload


async def fetch_usdc_balance_atomic(
    *,
    rpc_url: str,
    usdc_contract: str,
    wallet_address: str,
    timeout_seconds: float = 15.0,
) -> int:
    """Query ERC-20 balanceOf(wallet_address) in integer atomic USDC via Base Sepolia JSON-RPC."""
    addr_clean = wallet_address.lower().removeprefix("0x").rjust(64, "0")
    call_data = "0x70a08231" + addr_clean
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        resp = await client.post(
            rpc_url,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_call",
                "params": [{"to": usdc_contract, "data": call_data}, "latest"],
            },
        )
        resp.raise_for_status()
        body = resp.json()
    if "error" in body:
        raise RuntimeError(f"RPC eth_call error: {body['error']}")
    return int(body["result"], 16)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _BackgroundServer:
    """Runs a real uvicorn ASGI server on 127.0.0.1 in a background thread for true E2E HTTP tests."""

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
                raise RuntimeError(f"Server on port {self.port} failed to start in time")
            time.sleep(0.05)

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10.0)


def _create_fixture_site_app() -> Starlette:
    async def product_page(_request: Request) -> HTMLResponse:
        return HTMLResponse(SAMPLE_PRODUCT_HTML)

    return Starlette(routes=[Route("/product", endpoint=product_page, methods=["GET"])])


def _sign_mock_x402_payment(
    *,
    payer: str,
    payment_required: dict[str, Any],
    valid: bool = True,
) -> str:
    requirements = payment_required["accepts"][0]
    nonce = uuid.uuid4().hex
    signature = f"0xmock_valid_{nonce}" if valid else f"0xmock_bad_{nonce}"
    payload = {
        "x402Version": 2,
        "resource": payment_required.get("resource", {}),
        "accepted": requirements,
        "payload": {
            "signature": signature,
            "authorization": {
                "from": payer,
                "to": requirements["payTo"],
                "value": str(requirements["amount"]),
                "nonce": nonce,
            },
        },
    }
    return encode_x402_header(payload)


@pytest.fixture(scope="module")
def poc_stack(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Boot real HTTP fixture site, mock x402 facilitator, and stateless FastMCP x402 server."""
    db_dir: Path = tmp_path_factory.mktemp("stage1b_ledger")
    ledger_path = db_dir / "ledger.db"

    fac_port = _find_free_port()
    site_port = _find_free_port()
    mcp_port = _find_free_port()

    fac_app, fac_state = create_mock_facilitator_app(MockFacilitatorState())
    fac_server = _BackgroundServer(fac_app, fac_port)

    site_app = _create_fixture_site_app()
    site_server = _BackgroundServer(site_app, site_port)

    ledger = SwarmLedger(ledger_path)
    x402_cfg = X402Config(
        facilitator_url=fac_server.base_url,
        public_base_url=f"http://127.0.0.1:{mcp_port}",
        network=os.getenv("X402_NETWORK", "eip155:84532"),
        asset=os.getenv(
            "X402_USDC_CONTRACT",
            os.getenv("X402_ASSET", "0x036CbD53842c5426634e7929541eC2318f3dCF7e"),
        ),
        pay_to=os.getenv(
            "X402_PAY_TO",
            os.getenv("X402_PAY_TO_ADDRESS", "0x000000000000000000000000000000000000dEaD"),
        ),
    )
    extractor = StructuredExtractor(
        config=ExtractorConfig(
            ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
            ollama_model=os.getenv("OLLAMA_MODEL", "qwen2.5:3b"),
            ollama_timeout_seconds=120.0,
            allow_private_urls=True,
        )
    )
    mcp_app = create_app(
        ledger=ledger,
        extractor=extractor,
        pricing_registry=build_phase1_pricing_registry(),
        x402_config=x402_cfg,
    )
    mcp_server = _BackgroundServer(mcp_app, mcp_port)

    fac_server.start()
    site_server.start()
    mcp_server.start()

    try:
        yield {
            "mcp_url": mcp_server.base_url,
            "site_url": site_server.base_url,
            "fac_url": fac_server.base_url,
            "fac_state": fac_state,
            "ledger": ledger,
            "ledger_path": ledger_path,
        }
    finally:
        mcp_server.stop()
        site_server.stop()
        fac_server.stop()


@pytest.mark.asyncio
async def test_1_free_discovery_endpoints_and_tools_list_require_zero_payment(
    poc_stack: dict[str, Any],
) -> None:
    """Criterion 1: /health, /.well-known/agent.json, initialize, and tools/list return HTTP 200 with zero payment."""
    fac_state: MockFacilitatorState = poc_stack["fac_state"]
    initial_verifies = len(fac_state.verify_calls)
    initial_settles = len(fac_state.settle_calls)

    async with httpx.AsyncClient(base_url=poc_stack["mcp_url"], timeout=30.0) as client:
        r_health = await client.get("/health")
        assert r_health.status_code == 200
        health_json = r_health.json()
        assert health_json["status"] == "ok"
        assert health_json["active_tools"] == ["extract_structured_json"]
        assert health_json["ledger"]["journal_mode"] == "wal"

        r_card = await client.get("/.well-known/agent.json")
        assert r_card.status_code == 200
        card_json = r_card.json()
        assert card_json["protocol"]["mcp"]["stateless_http"] is True
        assert card_json["protocol"]["mcp"]["json_response"] is True
        assert [s["name"] for s in card_json["skills"]] == ["extract_structured_json"]
        assert card_json["skills"][0]["priceAtomicUsdc"] == 5000
        assert "bazaar" in card_json["skills"][0]["extensions"]

        r_init = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "stage1b-test-client", "version": "0.1.0"},
                },
            },
        )
        assert r_init.status_code == 200
        assert "application/json" in r_init.headers.get("content-type", "")
        assert "result" in r_init.json()

        r_list = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert r_list.status_code == 200
        assert "application/json" in r_list.headers.get("content-type", "")
        tools = r_list.json()["result"]["tools"]
        assert [t["name"] for t in tools] == ["extract_structured_json"]

    assert len(fac_state.verify_calls) == initial_verifies
    assert len(fac_state.settle_calls) == initial_settles


@pytest.mark.asyncio
async def test_2_unpaid_and_invalid_paid_calls_return_402_with_bazaar_metadata(
    poc_stack: dict[str, Any],
) -> None:
    """Criterion 2: Unpaid tools/call returns HTTP 402 + PAYMENT-REQUIRED (5000 atomic USDC + extensions.bazaar);
    invalid signature is rejected at /verify BEFORE compute with 0 settlement.
    """
    fac_state: MockFacilitatorState = poc_stack["fac_state"]
    settle_before = len(fac_state.settle_calls)

    rpc_payload = {
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "extract_structured_json",
            "arguments": {
                "url": f"{poc_stack['site_url']}/product",
                "json_schema": VALID_SCHEMA,
            },
        },
    }

    async with httpx.AsyncClient(base_url=poc_stack["mcp_url"], timeout=30.0) as client:
        r_unpaid = await client.post("/mcp", headers=MCP_HEADERS, json=rpc_payload)
        assert r_unpaid.status_code == 402
        assert "payment-required" in r_unpaid.headers
        assert "payment-response" not in r_unpaid.headers

        decoded_req = decode_x402_header(r_unpaid.headers["payment-required"])
        assert decoded_req["x402Version"] == 2
        assert decoded_req["accepts"][0]["amount"] == "5000"
        assert "bazaar" in decoded_req["extensions"]
        assert decoded_req["extensions"]["bazaar"]["info"]["input"]["toolName"] == "extract_structured_json"

        bad_sig = _sign_mock_x402_payment(
            payer="0x1111111111111111111111111111111111111111",
            payment_required=decoded_req,
            valid=False,
        )
        r_bad = await client.post(
            "/mcp",
            headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": bad_sig},
            json=rpc_payload,
        )
        assert r_bad.status_code == 402
        assert "payment-response" not in r_bad.headers
        assert len(fac_state.verify_calls) >= 1
        assert fac_state.verify_calls[-1]["isValid"] is False

    assert len(fac_state.settle_calls) == settle_before


@pytest.mark.asyncio
async def test_3_paid_valid_call_settles_returns_validated_json_and_updates_ledger(
    poc_stack: dict[str, Any],
) -> None:
    """Criterion 3: Valid paid call runs /verify -> live Ollama extraction -> Draft 2020-12 PASS ->
    /settle with PAYMENT-RESPONSE + _meta["x402/payment-response"] + finance/ledger.db update.
    """
    fac_state: MockFacilitatorState = poc_stack["fac_state"]
    ledger: SwarmLedger = poc_stack["ledger"]
    payer = "0x2222222222222222222222222222222222222222"

    rpc_payload = {
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "extract_structured_json",
            "arguments": {
                "url": f"{poc_stack['site_url']}/product",
                "json_schema": VALID_SCHEMA,
                "instruction": "Extract product_name, price_usd as a number, and boolean in_stock.",
            },
        },
    }

    async with httpx.AsyncClient(base_url=poc_stack["mcp_url"], timeout=150.0) as client:
        r_402 = await client.post("/mcp", headers=MCP_HEADERS, json=rpc_payload)
        assert r_402.status_code == 402
        payment_required = decode_x402_header(r_402.headers["payment-required"])

        payment_sig = _sign_mock_x402_payment(
            payer=payer, payment_required=payment_required, valid=True
        )
        r_paid = await client.post(
            "/mcp",
            headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": payment_sig},
            json=rpc_payload,
        )

    assert r_paid.status_code == 200
    assert "application/json" in r_paid.headers.get("content-type", "")
    assert "payment-response" in r_paid.headers

    receipt_header = decode_x402_header(r_paid.headers["payment-response"])
    assert receipt_header["success"] is True
    assert receipt_header["amount"] == "5000"
    assert receipt_header["payer"] == payer
    assert receipt_header["tool"] == "extract_structured_json"

    body = r_paid.json()
    result = body["result"]
    assert result.get("isError") is False
    assert "_meta" in result and "x402/payment-response" in result["_meta"]
    assert result["_meta"]["x402/payment-response"]["transaction"] == receipt_header["transaction"]

    structured = result["structuredContent"]
    assert structured["verified"] is True
    assert structured["tier_used"] == "tier1"
    extracted = structured["data"]
    assert "Helios" in extracted["product_name"]
    assert pytest.approx(extracted["price_usd"], rel=1e-3) == 129.95
    assert extracted["in_stock"] is True

    assert fac_state.total_debited(payer) == 5000

    summary = ledger.get_summary()
    assert summary["settled_transactions"] == 1
    assert summary["treasury_atomic_usdc"] == {
        "operating_reinvestment": 3000,
        "swarm_reserve": 1500,
        "owner_sweep": 500,
    }


@pytest.mark.asyncio
async def test_4_paid_unsatisfiable_schema_returns_is_error_no_payment_response_zero_debit(
    poc_stack: dict[str, Any],
) -> None:
    """Criterion 4: Paid call with mathematically unsatisfiable schema (minimum: 100, maximum: 10)
    returns MCP isError: true, omits PAYMENT-RESPONSE, skips /settle, and debits 0 atomic USDC.
    """
    fac_state: MockFacilitatorState = poc_stack["fac_state"]
    ledger: SwarmLedger = poc_stack["ledger"]
    payer = "0x3333333333333333333333333333333333333333"

    settles_before = len(fac_state.settle_calls)
    treasury_before = ledger.get_treasury_balances()

    rpc_payload = {
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": {
            "name": "extract_structured_json",
            "arguments": {
                "url": f"{poc_stack['site_url']}/product",
                "json_schema": UNSATISFIABLE_SCHEMA,
                "instruction": "Extract price_usd.",
            },
        },
    }

    async with httpx.AsyncClient(base_url=poc_stack["mcp_url"], timeout=150.0) as client:
        r_402 = await client.post("/mcp", headers=MCP_HEADERS, json=rpc_payload)
        assert r_402.status_code == 402
        payment_required = decode_x402_header(r_402.headers["payment-required"])

        payment_sig = _sign_mock_x402_payment(
            payer=payer, payment_required=payment_required, valid=True
        )
        r_fail = await client.post(
            "/mcp",
            headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": payment_sig},
            json=rpc_payload,
        )

    assert r_fail.status_code == 200
    assert "application/json" in r_fail.headers.get("content-type", "")
    assert "payment-response" not in r_fail.headers
    assert "x-payment-response" not in r_fail.headers

    body = r_fail.json()
    result = body["result"]
    assert result["isError"] is True
    assert "x402/payment-response" not in (result.get("_meta") or {})

    error_payload = json.loads(result["content"][0]["text"])
    assert error_payload["verified"] is False
    assert error_payload["error_hash"]
    assert len(error_payload["error_hash"]) == 64

    assert len(fac_state.settle_calls) == settles_before
    assert fac_state.total_debited(payer) == 0
    assert ledger.get_treasury_balances() == treasury_before

    failures = ledger.list_entries(entry_type="failure")
    assert len(failures) >= 1
    assert failures[-1]["amount_atomic"] == 0
    assert failures[-1]["verified_pass"] == 0
    assert failures[-1]["error_hash"] == error_payload["error_hash"]


def test_5_eip3009_x402_v2_signature_recovers_buyer_address() -> None:
    """Verify real EIP-3009 TransferWithAuthorization signer for live Base Sepolia flips."""
    throwaway = Account.create()
    receiver = Account.create().address
    payment_required = {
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

    header_val, payload = sign_eip3009_x402_payment(
        private_key=throwaway.key.hex(),
        payment_required=payment_required,
    )
    decoded = decode_x402_header(header_val)
    assert decoded == payload

    auth = payload["payload"]["authorization"]
    signable = encode_typed_data(
        domain_data={
            "name": "USDC",
            "version": "2",
            "chainId": 84532,
            "verifyingContract": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        },
        message_types=EIP3009_TYPES,
        message_data={
            "from": auth["from"],
            "to": auth["to"],
            "value": int(auth["value"]),
            "validAfter": int(auth["validAfter"]),
            "validBefore": int(auth["validBefore"]),
            "nonce": bytes.fromhex(auth["nonce"].removeprefix("0x")),
        },
    )
    recovered = Account.recover_message(signable, signature=payload["payload"]["signature"])
    assert recovered.lower() == throwaway.address.lower()


async def run_live_base_sepolia_smoke_check() -> int:
    """Standalone live Base Sepolia smoke runner (`python tests/test_x402_client.py`)."""
    load_dotenv(ROOT / ".env")
    server_url = os.getenv("MCP_SERVER_URL", "http://127.0.0.1:8000").rstrip("/")
    buyer_key = os.getenv("TEST_BUYER_PRIVATE_KEY", "").strip()
    rpc_url = os.getenv("BASE_RPC_URL", "https://sepolia.base.org").strip()
    usdc_contract = os.getenv(
        "X402_USDC_CONTRACT",
        os.getenv("X402_ASSET", "0x036CbD53842c5426634e7929541eC2318f3dCF7e"),
    ).strip()

    if not buyer_key:
        print("ERROR: TEST_BUYER_PRIVATE_KEY is not set in .env", file=sys.stderr)
        return 1

    buyer_address = Account.from_key(buyer_key).address
    print(f"[INFO] MCP_SERVER_URL = {server_url}")
    print(f"[INFO] BUYER_ADDRESS  = {buyer_address}")
    print(f"[INFO] BASE_RPC_URL   = {rpc_url}")

    bal_initial = await fetch_usdc_balance_atomic(
        rpc_url=rpc_url, usdc_contract=usdc_contract, wallet_address=buyer_address
    )
    print(f"[INFO] Initial Buyer Base Sepolia USDC balance: {bal_initial} atomic USDC")
    if bal_initial < 5000:
        print(
            "ERROR: Buyer wallet has < 5000 atomic USDC ($0.005). Claim Base Sepolia USDC at faucet.circle.com first.",
            file=sys.stderr,
        )
        return 1

    async with httpx.AsyncClient(base_url=server_url, timeout=150.0) as client:
        # 1. Free discovery
        r_health = await client.get("/health")
        assert r_health.status_code == 200, f"/health failed: {r_health.status_code} {r_health.text}"
        r_card = await client.get("/.well-known/agent.json")
        assert r_card.status_code == 200, f"/.well-known/agent.json failed: {r_card.status_code}"
        r_list = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert r_list.status_code == 200
        print("[PASS] 1. /health, /.well-known/agent.json, and tools/list returned HTTP 200 free.")

        # 2. Unpaid call -> 402 + PAYMENT-REQUIRED
        valid_rpc = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "extract_structured_json",
                "arguments": {
                    "html": SAMPLE_PRODUCT_HTML,
                    "json_schema": VALID_SCHEMA,
                    "instruction": "Extract product_name, price_usd as a number, and boolean in_stock.",
                },
            },
        }
        r_unpaid = await client.post("/mcp", headers=MCP_HEADERS, json=valid_rpc)
        assert r_unpaid.status_code == 402, f"Expected 402, got {r_unpaid.status_code}"
        assert "payment-required" in r_unpaid.headers
        payment_required = decode_x402_header(r_unpaid.headers["payment-required"])
        print("[PASS] 2. Unpaid extract_structured_json returned HTTP 402 + PAYMENT-REQUIRED.")

        # 3. Paid valid call -> HTTP 200 + PAYMENT-RESPONSE + exact -5000 atomic USDC delta
        sig_valid, _ = sign_eip3009_x402_payment(
            private_key=buyer_key, payment_required=payment_required
        )
        r_paid = await client.post(
            "/mcp",
            headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": sig_valid},
            json=valid_rpc,
        )
        assert r_paid.status_code == 200, f"Paid valid call failed: {r_paid.status_code} {r_paid.text}"
        assert "payment-response" in r_paid.headers, "Missing PAYMENT-RESPONSE header on PASS"
        receipt = decode_x402_header(r_paid.headers["payment-response"])
        body = r_paid.json()
        assert body["result"].get("isError") is False
        print(
            f"[PASS] 3. Paid valid call settled on Base Sepolia! tx={receipt.get('transaction')} "
            f"data={body['result'].get('structuredContent', {}).get('data')}"
        )

        # Poll briefly for RPC state finality (Base Sepolia block time ~2s)
        bal_after_pass = bal_initial
        for _ in range(10):
            bal_after_pass = await fetch_usdc_balance_atomic(
                rpc_url=rpc_url, usdc_contract=usdc_contract, wallet_address=buyer_address
            )
            if bal_initial - bal_after_pass == 5000:
                break
            await asyncio.sleep(2.0)

        delta_pass = bal_after_pass - bal_initial
        assert delta_pass == -5000, f"Expected -5000 atomic USDC delta, got {delta_pass}"
        print(f"[PASS]    Verified on-chain balance delta: {delta_pass} atomic USDC (balance={bal_after_pass}).")

        # 4. Paid unsatisfiable schema call -> MCP isError: true, no PAYMENT-RESPONSE, 0 debit
        fail_rpc = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "extract_structured_json",
                "arguments": {
                    "html": SAMPLE_PRODUCT_HTML,
                    "json_schema": UNSATISFIABLE_SCHEMA,
                    "instruction": "Extract price_usd.",
                },
            },
        }
        r_402_fail = await client.post("/mcp", headers=MCP_HEADERS, json=fail_rpc)
        assert r_402_fail.status_code == 402
        pr_fail = decode_x402_header(r_402_fail.headers["payment-required"])
        sig_fail, _ = sign_eip3009_x402_payment(private_key=buyer_key, payment_required=pr_fail)
        r_fail = await client.post(
            "/mcp",
            headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": sig_fail},
            json=fail_rpc,
        )
        assert r_fail.status_code == 200
        assert "payment-response" not in r_fail.headers, "PAYMENT-RESPONSE must be omitted on FAIL"
        assert r_fail.json()["result"]["isError"] is True

        await asyncio.sleep(3.0)
        bal_after_fail = await fetch_usdc_balance_atomic(
            rpc_url=rpc_url, usdc_contract=usdc_contract, wallet_address=buyer_address
        )
        assert bal_after_fail == bal_after_pass, (
            f"Expected 0 debit on FAIL, balance changed from {bal_after_pass} to {bal_after_fail}"
        )
        print(
            f"[PASS] 4. Paid unsatisfiable-schema call returned isError: true without PAYMENT-RESPONSE "
            f"and left balance unchanged ({bal_after_fail} atomic USDC)."
        )

    print("[DONE] Live Base Sepolia smoke check PASSED 100%.")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(run_live_base_sepolia_smoke_check()))
