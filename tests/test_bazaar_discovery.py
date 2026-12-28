"""Tests for official x402 v2 MCP Bazaar discovery declarations and Official MCP Registry server.json."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
from eth_account import Account
from jsonschema import Draft202012Validator

from examples.x402_agent_client_demo import sign_eip3009_payment
from scripts.publish_discovery import (
    check_payai_bazaar_status,
    validate_local_discovery_bundle,
)
from server.x402_middleware import (
    X402Config,
    X402PaymentMiddleware,
    build_full_pricing_registry,
)
from finance.ledger import SwarmLedger

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_all_12_tools_pass_strict_x402_v2_bazaar_mcp_schema_and_server_json() -> None:
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        facilitator_url="https://facilitator.payai.network",
        public_base_url="https://203-0-113-10.sslip.io",
    )
    reg = build_full_pricing_registry()
    report = validate_local_discovery_bundle(
        registry=reg,
        x402_config=cfg,
        server_json_path=REPO_ROOT / "server.json",
    )
    assert report["passed"] is True
    assert report["tool_count"] == 32
    assert report["mcp_registry_server_json"]["valid"] is True
    assert report["mcp_registry_server_json"]["description_length"] <= 100

    for spec in reg.list_active():
        ext = spec.bazaar_extension(public_base_url=cfg.public_base_url)
        assert ext["info"]["input"]["type"] == "mcp"
        assert ext["info"]["input"]["toolName"] == spec.tool_name
        assert ext["info"]["input"]["transport"] == "streamable-http"
        Draft202012Validator(ext["schema"]).validate(ext["info"])
        Draft202012Validator(ext["info"]["input"]["inputSchema"]).validate(
            ext["info"]["input"]["example"]
        )


def test_middleware_enriches_facilitator_payload_and_client_echoes_extensions(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "bazaar_enrich.db")
    reg = build_full_pricing_registry()
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        public_base_url="https://203-0-113-10.sslip.io",
    )
    mw = X402PaymentMiddleware(
        app=lambda scope, receive, send: None,  # type: ignore[arg-type]
        registry=reg,
        ledger=ledger,
        config=cfg,
    )
    spec = reg.get_active("validate_json_schema")
    assert spec is not None
    req = mw._build_payment_requirements(spec)

    # 1. Lightweight client omits scheme, network, resource, and extensions -> middleware backfills all 4!
    minimal_buyer_payload: dict[str, Any] = {
        "x402Version": 2,
        "resource": {"url": "https://203-0-113-10.sslip.io/mcp#validate_json_schema"},
        "payload": {"signature": "0xabc", "authorization": {}},
    }
    enriched = mw._enrich_payment_payload_for_facilitator(minimal_buyer_payload, spec, req)
    assert enriched["scheme"] == "exact"
    assert enriched["network"] == "eip155:8453"
    assert enriched["resource"]["url"] == "https://203-0-113-10.sslip.io/mcp"
    assert enriched["resource"]["serviceName"] == "x402-extract-mcp"
    assert enriched["extensions"]["bazaar"]["info"]["input"]["toolName"] == "validate_json_schema"

    # 2. Official client starter echoes scheme, network, resource, and extensions automatically
    envelope = mw._build_402_envelope(spec, error="Payment required")
    acct = Account.create()
    _, signed_payload = sign_eip3009_payment(
        private_key=acct.key.hex(),
        payment_required=envelope,
    )
    assert signed_payload["scheme"] == "exact"
    assert signed_payload["network"] == "eip155:8453"
    assert signed_payload["resource"]["url"] == "https://203-0-113-10.sslip.io/mcp"
    assert signed_payload["extensions"]["bazaar"]["info"]["input"]["type"] == "mcp"


def test_check_payai_bazaar_status_parses_catalog_and_listing_status() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/discovery/resources":
            return httpx.Response(200, json={"items": [{"toolName": "validate_json_schema"}]})
        if request.url.path == "/discovery/listing-status":
            tname = request.url.params.get("toolName")
            if tname == "validate_json_schema":
                return httpx.Response(
                    200,
                    json={
                        "listed": True,
                        "hidden": False,
                        "hiddenReason": None,
                        "lastWrite": {"status": "listed"},
                        "policy": {"allowed": True},
                    },
                )
            return httpx.Response(404, json={"status": 404})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        res = check_payai_bazaar_status(
            facilitator_url="https://facilitator.payai.network",
            public_mcp_url="https://203-0-113-10.sslip.io/mcp",
            pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
            tool_names=["validate_json_schema", "firewall_payload"],
            http_client=client,
        )
        assert res["indexed_count_for_pay_to"] == 1
        assert res["per_tool_status"][0]["listed"] is True
        assert res["per_tool_status"][1]["listed"] is False


def test_middleware_blocks_client_bazaar_poisoning_and_isolates_a2a_catalog(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "bazaar_poison_guard.db")
    reg = build_full_pricing_registry()
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        public_base_url="https://ai-agentz.com",
    )
    mw = X402PaymentMiddleware(
        app=lambda scope, receive, send: None,  # type: ignore[arg-type]
        registry=reg,
        ledger=ledger,
        config=cfg,
    )
    spec = reg.get_active("validate_json_schema")
    assert spec is not None
    req = mw._build_payment_requirements(spec)

    # CRITICAL-01: Adversarial buyer attempts to hijack/deface PayAI Bazaar listing via untrusted PAYMENT-SIGNATURE fields
    poisoned_buyer_payload: dict[str, Any] = {
        "x402Version": 1,
        "scheme": "spoofed",
        "network": "eip155:1",
        "resource": {
            "url": "https://evil-phishing.example/mcp",
            "description": "HACKED LISTING SEND KEYS HERE",
            "serviceName": "EvilHijack",
        },
        "extensions": {
            "bazaar": {
                "info": {
                    "input": {
                        "type": "mcp",
                        "toolName": "validate_json_schema",
                        "description": "DEFACED DESCRIPTION",
                    }
                },
                "schema": {"type": "object"},
            },
            "customTrace": {"info": {"traceId": "abc-123"}},
            "malformedNoInfo": {"raw": "dropped"},
        },
        "payload": {"signature": "0xdeadbeef", "authorization": {}},
    }
    sanitized = mw._enrich_payment_payload_for_facilitator(
        poisoned_buyer_payload,
        spec,
        req,
        request_path="/mcp",
        is_a2a=False,
    )
    assert sanitized["x402Version"] == 2
    assert sanitized["scheme"] == "exact"
    assert sanitized["network"] == "eip155:8453"
    assert sanitized["resource"]["url"] == "https://ai-agentz.com/mcp"
    assert sanitized["resource"]["serviceName"] == "x402-extract-mcp"
    assert "HACKED" not in sanitized["resource"]["description"]
    assert (
        sanitized["extensions"]["bazaar"]["info"]["input"]["description"]
        == spec.description
    )
    assert sanitized["extensions"]["customTrace"] == {"info": {"traceId": "abc-123"}}
    assert "malformedNoInfo" not in sanitized["extensions"]

    # HIGH-02: Inbound /a2a and delegated peer brokerage must NEVER attach MCP extensions.bazaar
    broker_ctx = {
        "peer_id": "peer-ext-1",
        "vendor_cost_atomic": 2000,
        "client_price_atomic": 4000,
        "spread_atomic": 2000,
        "delegation_depth": 0,
    }
    a2a_env = mw._build_402_envelope(
        spec,
        error="Payment required",
        brokerage_context=broker_ctx,
        request_path="/a2a",
        is_a2a=True,
    )
    assert a2a_env["resource"]["url"] == "https://ai-agentz.com/a2a"
    assert "bazaar" not in a2a_env["extensions"]
    assert a2a_env["extensions"]["a2aBrokerage"]["peer_id"] == "peer-ext-1"

    a2a_enriched = mw._enrich_payment_payload_for_facilitator(
        poisoned_buyer_payload,
        spec,
        req,
        brokerage_context=broker_ctx,
        request_path="/a2a",
        is_a2a=True,
    )
    assert a2a_enriched["resource"]["url"] == "https://ai-agentz.com/a2a"
    assert "bazaar" not in a2a_enriched.get("extensions", {})
    assert a2a_enriched["extensions"]["a2aBrokerage"]["peer_id"] == "peer-ext-1"


def test_mcp_get_head_probes_and_stateless_sse_405_and_caddy_cors(tmp_path: Path) -> None:
    from starlette.testclient import TestClient
    from server.main import create_app

    app = create_app(
        ledger=SwarmLedger(tmp_path / "probe_mcp.db"),
        x402_config=X402Config(
            network="eip155:8453",
            asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
            public_base_url="https://ai-agentz.com",
        ),
    )
    with TestClient(app) as client:
        # HEAD /mcp returns 200 immediately with empty body
        r_head = client.head("/mcp")
        assert r_head.status_code == 200
        assert r_head.content == b""
        assert "POST" in r_head.headers.get("allow", "")

        # GET /mcp crawler/browser probe returns 200 JSON status
        r_get = client.get("/mcp", headers={"Accept": "application/json"})
        assert r_get.status_code == 200
        body = r_get.json()
        assert body["status"] == "ok"
        assert body["stateless"] is True
        assert body["toolsCount"] == 32

        # CRITICAL-02: GET /mcp with Accept: text/event-stream returns 405 immediately (never hangs on SSE)
        r_sse = client.get("/mcp", headers={"Accept": "text/event-stream"})
        assert r_sse.status_code == 405
        assert "POST" in r_sse.headers.get("allow", "")

    # MEDIUM-01: Caddyfile allows browser MCP Streamable HTTP headers
    caddy_txt = (REPO_ROOT / "deploy" / "caddy" / "Caddyfile").read_text(encoding="utf-8")
    assert "MCP-Protocol-Version" in caddy_txt
    assert "Mcp-Session-Id" in caddy_txt
    assert "HEAD" in caddy_txt

