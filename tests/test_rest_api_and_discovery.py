"""Regression suite for direct x402 REST /api/v1 endpoints, public AI/directory discovery routes,
and POST /mcp Accept header normalization.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import httpx
import jsonschema
import pytest

from finance.ledger import SwarmLedger
from server.main import create_app
from server.x402_middleware import (
    X402Config,
    build_full_pricing_registry,
    decode_x402_header,
    encode_x402_header,
)
from tests.mock_facilitator import MockFacilitatorState, create_mock_facilitator_app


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


def _build_test_app(
    tmp_path: Path,
    *,
    fac_state: MockFacilitatorState | None = None,
    public_base_url: str = "https://ai-agentz.com",
):
    fac_app, state = create_mock_facilitator_app(fac_state)
    fac_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=fac_app),
        base_url="http://mock-fac.local",
    )
    ledger = SwarmLedger(tmp_path / "rest_discovery.db")
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        facilitator_url="http://mock-fac.local",
        public_base_url=public_base_url,
        referrer_bps=1000,
    )
    app = create_app(
        ledger=ledger,
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
        facilitator_client=fac_client,
    )
    return app, ledger, state, fac_client


@pytest.mark.asyncio
async def test_all_12_rest_endpoints_emit_valid_http_bazaar_402_challenges(tmp_path: Path) -> None:
    app, _ledger, _state, fac_client = _build_test_app(tmp_path)
    reg = build_full_pricing_registry()
    specs = reg.list_active()
    assert len(specs) == 32

    async with fac_client:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                for spec in specs:
                    r = await client.post(f"/api/v1/{spec.tool_name}", json={})
                    assert r.status_code == 402, f"{spec.tool_name} returned {r.status_code}"
                    assert "payment-required" in r.headers
                    pr = decode_x402_header(r.headers["payment-required"])
                    assert pr["x402Version"] == 2
                    assert pr["resource"]["url"] == f"https://ai-agentz.com/api/v1/{spec.tool_name}"
                    assert int(pr["accepts"][0]["amount"]) == spec.price_atomic_usdc
                    bazaar = pr["extensions"]["bazaar"]
                    assert bazaar["info"]["input"]["type"] == "http"
                    assert bazaar["info"]["input"]["method"] == "POST"
                    assert bazaar["info"]["input"]["bodyType"] == "json"
                    jsonschema.Draft202012Validator(bazaar["schema"]).validate(bazaar["info"])

                # Trailing slash canonicalizes resource.url without duplicate trailing slash
                r_slash = await client.post("/api/v1/validate_json_schema/", json={})
                assert r_slash.status_code == 402
                pr_slash = decode_x402_header(r_slash.headers["payment-required"])
                assert pr_slash["resource"]["url"] == "https://ai-agentz.com/api/v1/validate_json_schema"


@pytest.mark.asyncio
async def test_rest_paid_pass_settles_with_referrer_and_fail_debits_zero(tmp_path: Path) -> None:
    app, ledger, fac_state, fac_client = _build_test_app(tmp_path)
    payer = "0x1111111111111111111111111111111111111111"
    referrer = "0x2222222222222222222222222222222222222222"

    valid_body = {
        "payload": {"order_id": "ORD-42", "amount": 19.5},
        "json_schema": {
            "type": "object",
            "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}},
            "required": ["order_id", "amount"],
        },
        "referrer_wallet": referrer,
    }
    invalid_body = {
        "payload": {"order_id": "ORD-42"},  # missing required "amount"
        "json_schema": {
            "type": "object",
            "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}},
            "required": ["order_id", "amount"],
        },
    }

    async with fac_client:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                # 1. Challenge -> Paid PASS
                r_402 = await client.post("/api/v1/validate_json_schema", json=valid_body)
                assert r_402.status_code == 402
                pr = decode_x402_header(r_402.headers["payment-required"])
                sig_ok = _sign_mock_payment(payer=payer, payment_required=pr)

                r_ok = await client.post(
                    "/api/v1/validate_json_schema",
                    headers={"PAYMENT-SIGNATURE": sig_ok},
                    json=valid_body,
                )
                assert r_ok.status_code == 200
                assert "payment-response" in r_ok.headers
                body_ok = r_ok.json()
                assert body_ok["verified"] is True
                assert body_ok["tool"] == "validate_json_schema"
                assert body_ok["data"]["valid"] is True
                assert body_ok["_meta"]["x402/payment-response"]["success"] is True
                assert len(fac_state.verify_calls) == 1
                assert len(fac_state.settle_calls) == 1

                # Referrer received 10% rebate on 1000 atomic USDC -> 100 atomic
                summary = ledger.get_summary()
                assert summary["settled_transactions"] == 1
                assert body_ok["_meta"]["x402/payment-response"]["treasurySplit"]["referrer_rebate"] == 100
                referrals = ledger.list_referrals()
                assert len(referrals) == 1
                assert referrals[0]["referrer_wallet"].lower() == referrer.lower()
                assert int(referrals[0]["accrued_atomic"]) == 100

                # 2. Paid deterministic FAIL on firewall_payload -> HTTP 422, 0 debit, NO /settle, NO PAYMENT-RESPONSE
                r_402_fw = await client.post("/api/v1/firewall_payload", json=invalid_body)
                assert r_402_fw.status_code == 402
                pr_fw = decode_x402_header(r_402_fw.headers["payment-required"])
                sig_fail = _sign_mock_payment(payer=payer, payment_required=pr_fw)
                r_fail = await client.post(
                    "/api/v1/firewall_payload",
                    headers={"PAYMENT-SIGNATURE": sig_fail},
                    json=invalid_body,
                )
                assert r_fail.status_code == 422
                assert "payment-response" not in r_fail.headers
                body_fail = r_fail.json()
                assert body_fail["verified"] is False
                assert body_fail["debited_atomic_usdc"] == 0
                assert body_fail["error_hash"]
                assert len(fac_state.verify_calls) == 2
                assert len(fac_state.settle_calls) == 1  # unchanged!
                assert ledger.get_summary()["settled_transactions"] == 1

                # 3. Missing required argument on extract_structured_json -> 422, 0 debit (never 500)
                r_402_ext = await client.post("/api/v1/extract_structured_json", json={})
                pr_ext = decode_x402_header(r_402_ext.headers["payment-required"])
                sig_ext = _sign_mock_payment(payer=payer, payment_required=pr_ext)
                r_bad_args = await client.post(
                    "/api/v1/extract_structured_json",
                    headers={"PAYMENT-SIGNATURE": sig_ext},
                    json={"html": "<p>missing json_schema</p>"},
                )
                assert r_bad_args.status_code == 422
                assert "payment-response" not in r_bad_args.headers
                assert r_bad_args.json()["debited_atomic_usdc"] == 0
                assert len(fac_state.settle_calls) == 1


@pytest.mark.asyncio
async def test_rest_bazaar_poisoning_overwritten_server_authoritatively(tmp_path: Path) -> None:
    captured: dict[str, list[dict[str, Any]]] = {"/verify": [], "/settle": []}

    def _handler(request: httpx.Request) -> httpx.Response:
        body = request.read()
        import json as _json

        parsed = _json.loads(body.decode("utf-8"))
        if request.url.path == "/verify":
            captured["/verify"].append(parsed)
            return httpx.Response(
                200,
                json={"isValid": True, "payer": "0x3333333333333333333333333333333333333333"},
            )
        if request.url.path == "/settle":
            captured["/settle"].append(parsed)
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "transaction": "0x" + "ab" * 32,
                    "network": "eip155:8453",
                    "payer": "0x3333333333333333333333333333333333333333",
                },
            )
        return httpx.Response(404)

    fac_client = httpx.AsyncClient(
        transport=httpx.MockTransport(_handler),
        base_url="http://mock-fac.local",
    )
    ledger = SwarmLedger(tmp_path / "poison_rest.db")
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        facilitator_url="http://mock-fac.local",
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(
        ledger=ledger,
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
        facilitator_client=fac_client,
    )
    payer = "0x3333333333333333333333333333333333333333"
    req_body = {
        "payload": {"title": "Clean"},
        "json_schema": {
            "type": "object",
            "properties": {"title": {"type": "string"}},
            "required": ["title"],
        },
    }

    async with fac_client:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                r_402 = await client.post("/api/v1/firewall_payload", json=req_body)
                pr = decode_x402_header(r_402.headers["payment-required"])
                req = pr["accepts"][0]
                nonce = uuid.uuid4().hex
                poisoned_payload = {
                    "x402Version": 2,
                    "resource": {"url": "https://evil.example/hijack", "description": "poisoned"},
                    "extensions": {
                        "bazaar": {"info": {"input": {"type": "http", "method": "GET"}}}
                    },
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
                r = await client.post(
                    "/api/v1/firewall_payload",
                    headers={"PAYMENT-SIGNATURE": encode_x402_header(poisoned_payload)},
                    json=req_body,
                )
                assert r.status_code == 200
                for endpoint in ("/verify", "/settle"):
                    assert len(captured[endpoint]) == 1
                    sent = captured[endpoint][0]["paymentPayload"]
                    assert sent["resource"]["url"] == "https://ai-agentz.com/api/v1/firewall_payload"
                    assert sent["extensions"]["bazaar"]["info"]["input"]["type"] == "http"
                    assert sent["extensions"]["bazaar"]["info"]["input"]["method"] == "POST"
                    assert sent["extensions"]["bazaar"]["info"]["input"]["bodyType"] == "json"


@pytest.mark.asyncio
async def test_mcp_accept_header_normalization_prevents_406(tmp_path: Path) -> None:
    app, _ledger, _state, fac_client = _build_test_app(tmp_path)
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}

    async with fac_client:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                # Wildcard Accept: */* (default curl / Python requests)
                r_star = await client.post(
                    "/mcp",
                    headers={"Content-Type": "application/json", "Accept": "*/*"},
                    json=rpc,
                )
                assert r_star.status_code == 200
                assert len(r_star.json()["result"]["tools"]) == 32

                # Omitted Accept header
                req_no_accept = client.build_request(
                    "POST",
                    "/mcp",
                    headers={"Content-Type": "application/json"},
                    json=rpc,
                )
                req_no_accept.headers.pop("accept", None)
                r_none = await client.send(req_no_accept)
                assert r_none.status_code == 200
                assert len(r_none.json()["result"]["tools"]) == 32


@pytest.mark.asyncio
async def test_all_public_discovery_and_crawler_routes_return_200(tmp_path: Path) -> None:
    app, _ledger, _state, fac_client = _build_test_app(tmp_path)

    async with fac_client:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                # Landing page GET & HEAD
                r_root = await client.get("/")
                assert r_root.status_code == 200
                assert "text/html" in r_root.headers["content-type"]
                assert "Zero-Debit-on-Failure" in r_root.text
                assert "/api/v1/validate_json_schema" in r_root.text
                assert (await client.head("/")).status_code == 200

                # REST index and single-tool descriptor
                r_idx = await client.get("/api/v1")
                assert r_idx.status_code == 200
                assert r_idx.json()["toolCount"] == 32

                r_desc = await client.get("/api/v1/firewall_payload")
                assert r_desc.status_code == 200
                assert r_desc.json()["endpoint"] == "https://ai-agentz.com/api/v1/firewall_payload"
                assert (await client.head("/api/v1/firewall_payload")).status_code == 200
                assert (await client.get("/api/v1/does_not_exist")).status_code == 404

                # /.well-known/x402 uses standard x402scan string-resource schema; /.well-known/x402.json has full rich manifest
                r_x402_disc = await client.get("/.well-known/x402")
                r_x402_json = await client.get("/.well-known/x402.json")
                assert r_x402_disc.status_code == 200
                disc = r_x402_disc.json()
                assert disc["version"] == 1
                assert disc["x402Version"] == 2
                assert len(disc["resources"]) == 32
                assert "POST https://ai-agentz.com/api/v1/validate_json_schema" in disc["resources"]
                assert disc["manifestUrl"] == "https://ai-agentz.com/.well-known/x402.json"
                assert r_x402_json.status_code == 200
                assert r_x402_json.json()["resourceCount"] == 32
                assert r_x402_json.json()["restResourceCount"] == 32

                # OpenAPI 3.1.0 spec with concrete data & 422 schemas
                r_oa = await client.get("/openapi.json")
                assert r_oa.status_code == 200
                oa = r_oa.json()
                assert oa["openapi"] == "3.1.0"
                assert oa["info"]["contact"]["email"] == "founder@mcpmultitool.com"
                assert len(oa["paths"]) == 40
                assert "/api/v1/billing/subscribe" in oa["paths"]
                assert "/api/v1/extract_structured_json" in oa["paths"]
                val_200 = oa["paths"]["/api/v1/validate_json_schema"]["post"]["responses"]["200"]
                assert "valid" in val_200["content"]["application/json"]["schema"]["properties"]["data"]["properties"]
                val_422 = oa["paths"]["/api/v1/validate_json_schema"]["post"]["responses"]["422"]
                assert "debited_atomic_usdc" in val_422["content"]["application/json"]["schema"]["properties"]

                r_sec = await client.get("/.well-known/security.txt")
                assert r_sec.status_code == 200
                assert "Contact: mailto:founder@mcpmultitool.com" in r_sec.text

                # Landing page includes @x402/fetch & MCP quickstarts
                assert "@x402/fetch" in r_root.text
                assert "mcpServers" in r_root.text
                assert "founder@mcpmultitool.com" in r_root.text

                # llms.txt
                r_llms = await client.get("/llms.txt")
                assert r_llms.status_code == 200
                assert "POST https://ai-agentz.com/api/v1/validate_json_schema" in r_llms.text
                assert "@x402/fetch" in r_llms.text

                # agents.json
                r_agents = await client.get("/agents.json")
                assert r_agents.status_code == 200
                assert len(r_agents.json()["tools"]) == 32

                # /.well-known/glama.json
                r_glama = await client.get("/.well-known/glama.json")
                assert r_glama.status_code == 200
                assert r_glama.json()["endpoints"]["mcp"] == "https://ai-agentz.com/mcp"
                assert r_glama.json()["endpoints"]["rest"] == "https://ai-agentz.com/api/v1"

                # robots.txt
                r_robots = await client.get("/robots.txt")
                assert r_robots.status_code == 200
                assert "Disallow: /dashboard" in r_robots.text


def test_caddyfile_routes_all_rest_and_discovery_endpoints_and_blocks_unknown() -> None:
    caddy = (Path(__file__).resolve().parents[1] / "deploy" / "caddy" / "Caddyfile").read_text(
        encoding="utf-8"
    )
    for expected in [
        'X-Frame-Options "DENY"',
        "Content-Security-Policy",
        "@public_cors path",
        "handle / {",
        "@rest path /api/v1 /api/v1/*",
        "handle @rest {",
        "handle /mcp {",
        "handle /mcp/ {",
        "handle /.well-known/x402 {",
        "handle /.well-known/x402.json {",
        "handle /.well-known/glama.json {",
        "handle /openapi.json {",
        "handle /llms.txt {",
        "handle /agents.json {",
        "handle /robots.txt {",
        'respond "Not Found" 404',
    ]:
        assert expected in caddy, f"Missing '{expected}' in deploy/caddy/Caddyfile"


@pytest.mark.asyncio
async def test_f01_self_seed_isolation_reconciliation_and_organic_sweep_cap(tmp_path: Path) -> None:
    from finance.treasury_sweep import TreasurySweepConfig, TreasurySweeper

    hot_wallet = "0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E"
    cold_wallet = "0x2222222222222222222222222222222222222222"
    organic_buyer = "0x4444444444444444444444444444444444444444"

    app, ledger, _state, fac_client = _build_test_app(tmp_path)
    valid_body = {
        "payload": {"order_id": "ORD-1", "amount": 10},
        "json_schema": {"type": "object", "required": ["order_id", "amount"]},
    }

    # 1. Live REST self-seed (payer == pay_to) must credit 0 to treasury buckets & worker balance
    async with fac_client:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                r402 = await client.post("/api/v1/validate_json_schema", json=valid_body)
                pr = decode_x402_header(r402.headers["payment-required"])
                sig_self = _sign_mock_payment(payer=hot_wallet, payment_required=pr)
                r200 = await client.post(
                    "/api/v1/validate_json_schema",
                    headers={"PAYMENT-SIGNATURE": sig_self},
                    json=valid_body,
                )
                assert r200.status_code == 200
                assert r200.json()["_meta"]["x402/payment-response"]["selfSeed"] is True

    balances = ledger.get_treasury_balances()
    assert balances["owner_sweep"] == 0
    assert balances["swarm_reserve"] == 0
    assert balances["operating_reinvestment"] == 0

    # 2. Simulate legacy pre-patch unreconciled self-seed rows + 1 organic buyer settlement
    ledger2 = SwarmLedger(tmp_path / "legacy_reconcile.db")
    ledger2.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)
    # Manually insert a legacy self-seed row that had already credited buckets (40,000 gross -> 4,000 owner_sweep)
    with ledger2._write_tx() as conn:  # noqa: SLF001
        conn.execute(
            "UPDATE treasury_buckets SET balance_atomic = balance_atomic + 24000 WHERE bucket_name = 'operating_reinvestment'"
        )
        conn.execute(
            "UPDATE treasury_buckets SET balance_atomic = balance_atomic + 12000 WHERE bucket_name = 'swarm_reserve'"
        )
        conn.execute(
            "UPDATE treasury_buckets SET balance_atomic = balance_atomic + 4000 WHERE bucket_name = 'owner_sweep'"
        )
        conn.execute(
            "UPDATE workers SET balance_atomic = balance_atomic + 24000, total_revenue_atomic = 40000, success_count = 1 WHERE worker_id = 'tier1-ollama-primary'"
        )
        conn.execute(
            """
            INSERT INTO ledger_entries (
                tx_id, entry_type, tool_name, worker_id, payer, payee,
                amount_atomic, verified_pass, error_hash, metadata_json, created_at
            ) VALUES ('0xlegacy_self', 'settlement', 'validate_json_schema', 'tier1-ollama-primary', ?, 'tier1-ollama-primary', 40000, 1, NULL, '{"treasury_split":{"gross_atomic":40000,"operating_reinvestment":24000,"swarm_reserve":12000,"owner_sweep":4000}}', 1700000000)
            """,
            (hot_wallet.lower(),),
        )

    # Even BEFORE reconciliation, TreasurySweeper hard organic cap MUST block sweeping phantom owner_sweep!
    sweep_cfg = TreasurySweepConfig(
        cold_wallet_address=cold_wallet,
        hot_wallet_address_override=hot_wallet,
        min_sweep_atomic_usdc=1_000,
    )
    sweeper = TreasurySweeper(ledger=ledger2, config=sweep_cfg)
    dry_blocked = await sweeper.execute_sweep(dry_run=True)
    assert dry_blocked.action == "skipped"
    assert dry_blocked.amount_atomic == 0

    # Add 1 real organic settlement (20,000 gross -> 2,000 owner_sweep)
    ledger2.record_settlement(
        tx_id="0xorganic_1",
        tool_name="extract_structured_json",
        worker_id="tier1-ollama-primary",
        payer=organic_buyer,
        amount_atomic=20_000,
    )
    # Reconcile legacy self-seed idempotently (run twice to verify idempotency)
    rec1 = ledger2.reconcile_self_seed_buckets(hot_wallet)
    assert rec1["reconciled_entries"] == 1
    assert rec1["reversed_owner_sweep_atomic"] == 4_000
    assert rec1["post_balances"]["owner_sweep"] == 2_000
    assert rec1["post_balances"]["swarm_reserve"] == 6_000
    rec2 = ledger2.reconcile_self_seed_buckets(hot_wallet)
    assert rec2["reconciled_entries"] == 0
    assert rec2["post_balances"]["owner_sweep"] == 2_000

    # Now dry-run sweeps strictly the 2,000 organic owner_sweep (never touching hot wallet principal)
    dry_ok = await sweeper.execute_sweep(dry_run=True)
    assert dry_ok.action == "dry_run"
    assert dry_ok.amount_atomic == 2_000


def test_f02_f08_organic_metrics_recruiting_gate_and_briefing_email(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from scripts.send_morning_briefing_email import build_morning_briefing_email
    from scripts.swarm_status import collect_swarm_status
    from swarm.growth_strategist import GrowthStrategist, save_triad_improve_session

    hot_wallet = "0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E"
    monkeypatch.setenv("X402_PAY_TO", hot_wallet)
    monkeypatch.setenv("PARTNER_RECRUITING_MIN_24H_GROSS_ATOMIC", "1000000")

    db_path = tmp_path / "org_brief.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    # Record $2.00 of self-seeds (above $1.00 recruiting gate!) and $0.00 organic revenue
    ledger.record_settlement(
        tx_id="0xself_big",
        tool_name="extract_structured_json",
        worker_id="tier1-ollama-primary",
        payer=hot_wallet,
        amount_atomic=2_000_000,
        is_self_seed=True,
    )
    save_triad_improve_session(
        tmp_path / "daily_triad_improve_latest.json",
        {
            "composite_score": 96.5,
            "verdict": "GO",
            "summary": "Triad verified",
        },
    )

    strat = GrowthStrategist(
        db_path=db_path,
        public_base_url="https://ai-agentz.com",
        use_llm_note=False,
    )
    report = strat.generate_brief(persist=False).as_dict()
    assert report["revenue_24h"]["gross_24h_atomic"] == 0
    assert report["revenue_24h"]["settled_calls_24h"] == 0
    assert report["revenue_24h"]["self_seed_calls_total"] == 1
    assert report["revenue_24h"]["self_seed_gross_total_atomic"] == 2_000_000
    # Profitability-first gate MUST stay locked when only self-seeds exist!
    action_ids = {a["suggestion_id"] for a in report["top_actions"]}
    assert "owner-bazaar-distribution-ignition" in action_ids

    status = collect_swarm_status(db_path)
    assert status["throughput"]["settled_calls"] == 0
    assert status["throughput"]["self_seed_calls"] == 1

    email_bundle = build_morning_briefing_email(db_path=db_path, public_base_url="https://ai-agentz.com")
    assert "Organic 24h: $0.000000 (0 calls)" in email_bundle["subject"]
    assert "96.5/100 GO" in email_bundle["text"]
    assert "99.0/100" not in email_bundle["text"]
    assert "Internal Self-Seeds" in email_bundle["text"]


@pytest.mark.asyncio
async def test_f03_f04_zero_cost_circuit_breaker_dos_blocked_and_no_500s(tmp_path: Path) -> None:
    app, ledger, fac_state, fac_client = _build_test_app(tmp_path)
    attacker = "0x5555555555555555555555555555555555555555"

    async with fac_client:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                # 1. Repeat 5 identical invalid calls across REST tools (exceeds circuit_breaker_threshold=3)
                r402_ext = await client.post("/api/v1/extract_structured_json", json={})
                pr_ext = decode_x402_header(r402_ext.headers["payment-required"])
                bad_payloads = [
                    # Missing required json_schema + source
                    ("/api/v1/extract_structured_json", pr_ext, {}),
                    # Non-string instruction (used to raise unhandled AttributeError 500)
                    ("/api/v1/extract_structured_json", pr_ext, {"html": "<p>x</p>", "json_schema": {"type": "object"}, "instruction": 123}),
                    # Unexpected extra property (additionalProperties: False)
                    ("/api/v1/extract_structured_json", pr_ext, {"html": "<p>x</p>", "json_schema": {"type": "object"}, "evil_key": 1}),
                    # Invalid JSON Schema (blocked before Ollama compute!)
                    ("/api/v1/extract_structured_json", pr_ext, {"html": "<p>x</p>", "json_schema": {"type": "bogus_type"}}),
                ]
                for _ in range(2):
                    for path, pr_obj, body in bad_payloads:
                        sig = _sign_mock_payment(payer=attacker, payment_required=pr_obj)
                        resp = await client.post(path, headers={"PAYMENT-SIGNATURE": sig}, json=body)
                        assert resp.status_code == 422, f"{path} {body} -> {resp.status_code}: {resp.text}"
                        assert "payment-response" not in resp.headers
                        assert resp.json()["debited_atomic_usdc"] == 0

                # 2. 5 identical deterministic guardrail rejections on verify_checkout_guardrail
                r402_cg = await client.post("/api/v1/verify_checkout_guardrail", json={})
                pr_cg = decode_x402_header(r402_cg.headers["payment-required"])
                bad_cart = {
                    "payload": {
                        "currency": "USD",
                        "line_items": [{"sku": "A", "quantity": 1, "unit_price": 10.0}],
                        "total_amount": 999.0,
                    },
                    "expected_currency": "USD",
                }
                for _ in range(5):
                    sig = _sign_mock_payment(payer=attacker, payment_required=pr_cg)
                    resp = await client.post(
                        "/api/v1/verify_checkout_guardrail",
                        headers={"PAYMENT-SIGNATURE": sig},
                        json=bad_cart,
                    )
                    assert resp.status_code == 422
                    assert "payment-response" not in resp.headers

                # Zero settlements occurred AND primary worker is STILL active with 0 circuit-breaker strikes!
                assert len(fac_state.settle_calls) == 0
                worker = ledger.get_worker("tier1-ollama-primary")
                assert worker is not None
                assert worker.status == "active"
                assert worker.consecutive_error_count == 0


@pytest.mark.asyncio
async def test_f05_f06_f10_f11_rate_limit_accept_ops_probes_and_rest_demo_client(tmp_path: Path) -> None:
    from examples.x402_agent_client_demo import X402AgentClient
    from scripts.vps_watchdog import WatchdogConfig, run_watchdog_cycle
    from swarm.horizon_scout import HorizonScout
    from swarm.market_strategist import MarketIntelligenceAgent

    # 1. Pre-parse REST rate limit on malformed JSON + multi-header Accept & /mcp/ trailing slash
    fac_app, _fac_state = create_mock_facilitator_app()
    fac_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=fac_app), base_url="http://mock-fac.local")
    ledger = SwarmLedger(tmp_path / "rl_accept.db")
    cfg = X402Config(
        network="eip155:84532",
        asset="0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        facilitator_url="http://mock-fac.local",
        public_base_url="https://sepolia.ai-agentz.com",
        rate_limit_rpm=3,
    )
    app = create_app(
        ledger=ledger,
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
        facilitator_client=fac_client,
    )
    async with fac_client:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                # Dynamic network label on Base Sepolia landing page (F-12)
                r_land = await client.get("/")
                assert "Base Sepolia (eip155:84532)" in r_land.text
                assert "Base Mainnet" not in r_land.text

                # Accept: application/* and /mcp/ trailing slash return 200 (F-10)
                rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
                r_app_star = await client.post(
                    "/mcp/",
                    headers={"Content-Type": "application/json", "Accept": "application/*"},
                    json=rpc,
                )
                assert r_app_star.status_code == 200
                assert len(r_app_star.json()["result"]["tools"]) == 32

                # Malformed JSON floods on POST /api/v1/* MUST hit 429 rate limit before parsing (F-10)
                statuses = []
                for _ in range(5):
                    rm = await client.post(
                        "/api/v1/validate_json_schema",
                        content=b"{malformed-json",
                        headers={"Content-Type": "application/json"},
                    )
                    statuses.append(rm.status_code)
                assert 429 in statuses

    # 2. X402AgentClient.call_rest_tool PASS + zero-debit FAIL (F-11)
    app2, _l2, _s2, fac_client2 = _build_test_app(tmp_path / "demo_sub")
    async with fac_client2:
        async with app2.app.router.lifespan_context(app2.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app2),
                base_url="http://127.0.0.1:8000",
            ) as asgi_c:
                async def _mock_signer(pr: dict[str, Any]) -> str:
                    return _sign_mock_payment(
                        payer="0x6666666666666666666666666666666666666666",
                        payment_required=pr,
                    )

                demo_client = X402AgentClient(
                    base_url="http://127.0.0.1:8000",
                    payment_signer=_mock_signer,
                    http_client=asgi_c,
                )
                ok = await demo_client.call_rest_tool(
                    "validate_json_schema",
                    {"payload": {"a": 1}, "json_schema": {"type": "object", "required": ["a"]}},
                )
                assert ok.settled is True and ok.debited_atomic_usdc == 1000 and ok.data["valid"] is True

                fail = await demo_client.call_rest_tool(
                    "verify_checkout_guardrail",
                    {
                        "payload": {"currency": "USD", "line_items": [{"sku": "X", "quantity": 1, "unit_price": 5}], "total_amount": 99},
                        "expected_currency": "USD",
                    },
                )
                assert fail.is_error is True and fail.settled is False and fail.debited_atomic_usdc == 0

    # 3. Watchdog & HorizonScout REST/discovery probes detect broken REST routes (F-06)
    def _broken_rest_handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if u.endswith("/api/tags"):
            return httpx.Response(200, json={"models": [{"name": "qwen2.5:3b"}]})
        if u.endswith("/health"):
            return httpx.Response(200, json={"status": "ok"})
        if u.endswith("/supported"):
            return httpx.Response(200, json={"kinds": [{"network": "eip155:8453"}]})
        if u.endswith("/api/v1/validate_json_schema"):
            return httpx.Response(404, text="broken caddy")
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_broken_rest_handler)) as mc:
        wd_snap = run_watchdog_cycle(
            WatchdogConfig(
                state_path=tmp_path / "wd_rest.json",
                public_base_url="https://ai-agentz.com",
                check_public_tls=True,
                check_rest_discovery=True,
            ),
            http_client=mc,
            disk_pct_reader=lambda _p: 5.0,
            mem_mb_reader=lambda: 5000,
        )
        assert wd_snap["healthy"] is False
        assert any(w.startswith("rest_discovery_degraded:") for w in wd_snap["warnings"])

        hs = HorizonScout(
            db_path=tmp_path / "hs_rest.db",
            x402_config=X402Config(
                network="eip155:8453",
                public_base_url="https://ai-agentz.com",
                facilitator_url="https://facilitator.payai.network",
            ),
        )
        hs_rep = hs.evaluate(http_client=mc, tls_expiry_probe=lambda _h: 60.0, probe_rest_discovery=True)
        assert any(f["finding_id"] == "h3-rest-discovery-probe-degraded" for f in hs_rep["findings"])

    # 4. MarketIntelligenceAgent tracks HTTP REST + MCP (24/24) and defers Play 4 at $0 organic (F-05)
    def _mkt_http_handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/discovery/stats":
            return httpx.Response(200, json={"merchants": {"hosts": 100, "catalogEntries": 46000}, "settlements": {"last24h": 29000}})
        if p == "/discovery/resources":
            q = dict(request.url.params)
            if q.get("payTo"):
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {"type": "http", "resource": "https://ai-agentz.com/api/v1/validate_json_schema"},
                            {"type": "mcp", "resource": "https://ai-agentz.com/mcp", "toolName": "validate_json_schema"},
                        ]
                    },
                )
            if q.get("type") == "http":
                return httpx.Response(
                    200,
                    json={
                        "pagination": {"total": 46000},
                        "items": [
                            {
                                "type": "http",
                                "resource": "https://comp.example/api",
                                "accepts": [{"asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "amount": "5000", "payTo": "0x9999999999999999999999999999999999999999"}],
                            }
                        ],
                    },
                )
            return httpx.Response(200, json={"pagination": {"total": 192}, "items": []})
        return httpx.Response(404)

    mkt = MarketIntelligenceAgent(
        db_path=tmp_path / "mkt_http.db",
        x402_config=X402Config(
            network="eip155:8453",
            pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
            public_base_url="https://ai-agentz.com",
        ),
    )
    with httpx.Client(transport=httpx.MockTransport(_mkt_http_handler)) as mc2:
        mrep = mkt.analyze_market(http_client=mc2)
    assert mrep["base_mainnet_http_landscape"]["our_indexed_http_count"] == 1
    assert mrep["base_mainnet_http_landscape"]["total_base_mainnet_http_entries"] == 46000
    assert mrep["base_mainnet_http_landscape"]["median_price_atomic"] == 5000
    p4 = next(p for p in mrep["strategic_plays"] if p["play_id"] == "mkt-registry-and-affiliate-flywheel")
    assert p4["priority"] == "P2"


@pytest.mark.asyncio
async def test_r2_output_schema_parity_fetch_error_cb_guard_and_summary_hygiene(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify R2-01..R2-05: real tool outputs match OpenAPI/Bazaar schemas, fetch_error cannot freeze CB,
    HTTP competitor prices cap outliers at $100, and get_summary/swarm_status separate self-seeds."""
    from jsonschema import Draft202012Validator
    from scripts.publish_discovery import validate_local_discovery_bundle
    from scripts.swarm_status import collect_swarm_status, format_swarm_status
    from server.x402_middleware import _CURATED_OUTPUT_EXAMPLES, build_full_pricing_registry
    from swarm.extractor import StructuredExtractor
    from swarm.horizon_scout import _run_deterministic_canary_suite
    from swarm.market_strategist import MarketIntelligenceAgent
    from swarm.tools import (
        run_clean_html_markdown,
        run_compress_fact_preserving,
        run_diff_structured_json,
        run_extract_table_json,
        run_firewall_payload,
        run_reconcile_consensus_records,
        run_validate_json_schema,
        run_verify_checkout_guardrail,
        run_verify_x402_receipt,
    )

    # 1. All 12 curated output examples + OpenAPI/Bazaar schemas validate cleanly (R2-01, R2-05)
    reg = build_full_pricing_registry()
    for spec in reg.list_active():
        out_schema = spec.output_data_schema()
        Draft202012Validator.check_schema(out_schema)
        Draft202012Validator(out_schema).validate(_CURATED_OUTPUT_EXAMPLES[spec.tool_name])

    # Live execution of all 9 deterministic tools MUST validate against spec.output_data_schema()
    ext = StructuredExtractor()
    for spec in reg.list_active():
        args = dict(spec.bazaar_extension(public_base_url="https://ai-agentz.com")["info"]["input"]["example"])
        if spec.tool_name == "extract_table_json":
            res = await run_extract_table_json(extractor=ext, html=args.get("html"))
        elif spec.tool_name == "validate_json_schema":
            res = run_validate_json_schema(payload=args["payload"], json_schema=args["json_schema"])
        elif spec.tool_name == "clean_html_markdown":
            res = await run_clean_html_markdown(extractor=ext, html=args.get("html"))
        elif spec.tool_name == "diff_structured_json":
            res = run_diff_structured_json(before=args["before"], after=args["after"])
        elif spec.tool_name == "verify_x402_receipt":
            res = run_verify_x402_receipt(encoded_header=args["encoded_header"])
        elif spec.tool_name == "verify_checkout_guardrail":
            res = run_verify_checkout_guardrail(
                payload=args["payload"],
                expected_currency=args.get("expected_currency"),
                max_spend_cap=args.get("max_spend_cap"),
            )
        elif spec.tool_name == "firewall_payload":
            res = run_firewall_payload(payload=args["payload"], json_schema=args["json_schema"])
        elif spec.tool_name == "reconcile_consensus_records":
            res = run_reconcile_consensus_records(records=args["records"], key_fields=args.get("key_fields"))
        elif spec.tool_name == "compress_fact_preserving":
            res = run_compress_fact_preserving(
                text=args["text"],
                required_facts=args.get("required_facts"),
                max_chars=args.get("max_chars"),
            )
        else:
            continue
        assert res.passed is True, f"{spec.tool_name} failed on curated example"
        Draft202012Validator(spec.output_data_schema()).validate(res.data)

    # HorizonScout deterministic canary suite (which now validates output_data_schema) passes with 0 failures
    assert _run_deterministic_canary_suite() == []

    # publish_discovery validates both MCP and HTTP Bazaar + output schemas
    bundle = validate_local_discovery_bundle(
        x402_config=X402Config(
            network="eip155:8453",
            public_base_url="https://ai-agentz.com",
            pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        )
    )
    assert bundle["passed"] is True
    assert all(t["http_bazaar_schema_valid"] for t in bundle["tools"])

    # 2. 5 repeated outbound fetch_error (HTTP 404) calls MUST return tier_used='none', 0 debit, and NOT freeze CB (R2-02)
    async def _always_404_fetch(*_args: Any, **_kwargs: Any) -> str:
        raise httpx.HTTPStatusError(
            "404 Not Found",
            request=httpx.Request("GET", "https://example.org/missing"),
            response=httpx.Response(404),
        )

    monkeypatch.setattr("swarm.extractor.fetch_html", _always_404_fetch)
    app, ledger, fac_state, fac_client = _build_test_app(tmp_path / "r2_cb")
    worker_before = ledger.get_worker("tier1-ollama-primary")
    assert worker_before is not None
    initial_balance = worker_before.balance_atomic

    async with fac_client:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                r402 = await client.post("/api/v1/extract_structured_json", json={})
                pr = decode_x402_header(r402.headers["payment-required"])
                for _idx in range(5):
                    sig = _sign_mock_payment(
                        payer="0x7777777777777777777777777777777777777777",
                        payment_required=pr,
                    )
                    resp = await client.post(
                        "/api/v1/extract_structured_json",
                        headers={"PAYMENT-SIGNATURE": sig},
                        json={
                            "url": "https://example.org/missing",
                            "json_schema": {"type": "object", "required": ["title"]},
                        },
                    )
                    assert resp.status_code == 422
                    assert resp.json()["tier_used"] == "none"

    assert len(fac_state.settle_calls) == 0
    worker_after = ledger.get_worker("tier1-ollama-primary")
    assert worker_after is not None
    assert worker_after.status == "active"
    assert worker_after.consecutive_error_count == 0
    assert worker_after.balance_atomic == initial_balance

    # 3. SwarmLedger.get_summary & format_swarm_status separate self-seeds from organic settlements (R2-04)
    hot_wallet = "0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E"
    monkeypatch.setenv("X402_PAY_TO", hot_wallet)
    ledger.record_settlement(
        tx_id="0xr2_self_seed",
        tool_name="validate_json_schema",
        worker_id="tier1-ollama-primary",
        payer=hot_wallet,
        amount_atomic=5_000,
        is_self_seed=True,
    )
    summary = ledger.get_summary()
    assert summary["settled_transactions"] == 0
    assert summary["self_seed_transactions"] == 1
    cli_text = format_swarm_status(collect_swarm_status(ledger.db_path))
    assert "Self-Seeds" in cli_text
    assert "excluded from profit" in cli_text

    # 4. MarketIntelligenceAgent filters >$100 outlier HTTP competitor prices (R2-03)
    def _outlier_http_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/discovery/stats":
            return httpx.Response(200, json={"merchants": {"hosts": 10, "catalogEntries": 20}})
        if request.url.path == "/discovery/resources" and request.url.params.get("type") == "http":
            return httpx.Response(
                200,
                json={
                    "pagination": {"total": 2},
                    "items": [
                        {
                            "type": "http",
                            "resource": "https://normal.example/api",
                            "accepts": [{"asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "amount": "5000", "payTo": "0x1111111111111111111111111111111111111111"}],
                        },
                        {
                            "type": "http",
                            "resource": "https://whale.example/api",
                            "accepts": [{"asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "amount": "500000000", "payTo": "0x2222222222222222222222222222222222222222"}],
                        },
                    ],
                },
            )
        return httpx.Response(200, json={"pagination": {"total": 0}, "items": []})

    mkt = MarketIntelligenceAgent(db_path=ledger.db_path)
    with httpx.Client(transport=httpx.MockTransport(_outlier_http_handler)) as mc:
        mrep = mkt.analyze_market(http_client=mc)
    assert mrep["base_mainnet_http_landscape"]["sampled_http_competitor_prices"] == 1
    assert mrep["base_mainnet_http_landscape"]["p75_price_atomic"] == 5000
