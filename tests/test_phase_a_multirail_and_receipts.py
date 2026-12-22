"""Phase A regression tests: Multi-Rail Solana exact USDC ingress, feePayer-pinned routing,
RFC 8785 + ES256 X-Swarm-Audit-Receipt verification, multi-rail WAL ledger & sweep isolation,
and multi-page Bazaar + REST/MCP 402 funnel telemetry.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from eth_account import Account

from finance.ledger import SwarmLedger, TreasurySplit, is_self_seed_settlement
from server.audit_receipt import (
    AUDIT_RECEIPT_HEADER_NAME,
    verify_audit_receipt,
)
from swarm.extractor import ExtractorConfig, StructuredExtractor
from server.main import create_app
from server.x402_middleware import (
    SOLANA_MAINNET_CAIP2,
    SOLANA_USDC_MINT,
    X402Config,
    build_full_pricing_registry,
    decode_x402_header,
    encode_x402_header,
)
from swarm.growth_strategist import GrowthStrategist
from swarm.market_strategist import MarketIntelligenceAgent

SOLANA_PAY_TO_TEST = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
SOLANA_BUYER_TEST = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
CDP_FEE_PAYER = "BENrLoUbndxoNMUS5JXApGMtNykLjFXXixMtpDwDR9SP"
PAYAI_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww"


@pytest.mark.anyio
async def test_phase_a_solana_flag_off_and_fail_closed_discovery(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "flag_off.db")
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    # 1. Flag off -> Base only
    cfg_off = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=Account.create().address,
        facilitator_url="https://facilitator.payai.network",
        public_base_url="https://ai-agentz.com",
        enable_solana=False,
        solana_pay_to=SOLANA_PAY_TO_TEST,
    )
    app_off = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg_off,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_off),
        base_url="https://ai-agentz.com",
    ) as client:
        r402 = await client.post(
            "/api/v1/validate_json_schema",
            json={"payload": {"a": 1}, "json_schema": {"type": "object"}},
        )
        assert r402.status_code == 402
        accepts = decode_x402_header(r402.headers["payment-required"])["accepts"]
        assert len(accepts) == 1
        assert accepts[0]["network"] == "eip155:8453"

        # Verify discovery endpoints advertise X-Swarm-Audit-Receipt
        for ep in ("/.well-known/agent-card.json", "/.well-known/x402.json", "/openapi.json", "/health"):
            res = await client.get(ep)
            assert res.status_code == 200
            body = res.json()
            if ep == "/health":
                assert body["audit_receipt_enabled"] is True
                assert body["audit_receipt_header"] == AUDIT_RECEIPT_HEADER_NAME
                assert body["solana_enabled"] is False
            elif ep == "/openapi.json":
                assert body["x-x402"]["auditReceipt"]["header"] == AUDIT_RECEIPT_HEADER_NAME
            else:
                assert body["auditReceipt"]["header"] == AUDIT_RECEIPT_HEADER_NAME

        r_llms = await client.get("/llms.txt")
        assert r_llms.status_code == 200
        assert "X-Swarm-Audit-Receipt" in r_llms.text

    # 2. Flag on, but /supported fails -> fail-closed (Base only, never emit broken Solana quote)
    async def broken_supported(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "upstream down"})

    broken_fac = httpx.AsyncClient(transport=httpx.MockTransport(broken_supported))
    try:
        cfg_fail = X402Config(
            network="eip155:8453",
            asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            pay_to=Account.create().address,
            facilitator_url="https://facilitator.payai.network",
            public_base_url="https://ai-agentz.com",
            enable_solana=True,
            solana_pay_to=SOLANA_PAY_TO_TEST,
        )
        app_fail = create_app(
            ledger=ledger,
            extractor=StructuredExtractor(config=ExtractorConfig()),
            pricing_registry=build_full_pricing_registry(),
            x402_config=cfg_fail,
            facilitator_client=broken_fac,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_fail),
            base_url="https://ai-agentz.com",
        ) as client:
            r402 = await client.post(
                "/api/v1/validate_json_schema",
                json={"payload": {"a": 1}, "json_schema": {"type": "object"}},
            )
            assert r402.status_code == 402
            accepts = decode_x402_header(r402.headers["payment-required"])["accepts"]
            assert len(accepts) == 1
            assert accepts[0]["network"] == "eip155:8453"
    finally:
        await broken_fac.aclose()


@pytest.mark.anyio
async def test_phase_a_solana_feepayer_pinning_audit_receipt_and_failure_headers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Verify optional Solana env-override seam works alongside Base parity default
    monkeypatch.setenv("X402_SOLANA_FIREWALL_PAYLOAD_PRICE_ATOMIC_USDC", "2200")
    ledger = SwarmLedger(tmp_path / "multirail.db")
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    routed_hosts: list[tuple[str, str]] = []
    fail_settle_mode = {"fail": False}

    async def dual_svm_mock(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        routed_hosts.append((host, path))
        if path.endswith("/supported"):
            fp = CDP_FEE_PAYER if "coinbase.com" in host else PAYAI_FEE_PAYER
            return httpx.Response(
                200,
                json={
                    "kinds": [
                        {
                            "x402Version": 2,
                            "scheme": "exact",
                            "network": SOLANA_MAINNET_CAIP2,
                            "extra": {"feePayer": fp, "transactionVersions": [0, 1]},
                        }
                    ]
                },
            )
        body = json.loads(request.content.decode("utf-8"))
        if path.endswith("/verify"):
            return httpx.Response(200, json={"isValid": True, "payer": SOLANA_BUYER_TEST})
        if path.endswith("/settle"):
            if fail_settle_mode["fail"]:
                return httpx.Response(
                    400,
                    json={
                        "success": False,
                        "errorReason": "solana_blockhash_expired",
                        "network": SOLANA_MAINNET_CAIP2,
                        "payer": SOLANA_BUYER_TEST,
                    },
                )
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "transaction": "5eyktSolanaTxSignature11111111111111111111111111111111111",
                    "network": SOLANA_MAINNET_CAIP2,
                    "payer": SOLANA_BUYER_TEST,
                },
            )
        return httpx.Response(404)

    fac_client = httpx.AsyncClient(transport=httpx.MockTransport(dual_svm_mock))
    base_pay_to = Account.create().address
    try:
        cfg = X402Config(
            network="eip155:8453",
            asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            pay_to=base_pay_to,
            facilitator_url="https://facilitator.payai.network",
            public_base_url="https://ai-agentz.com",
            enable_solana=True,
            solana_pay_to=SOLANA_PAY_TO_TEST,
        )
        app = create_app(
            ledger=ledger,
            extractor=StructuredExtractor(config=ExtractorConfig()),
            pricing_registry=build_full_pricing_registry(),
            x402_config=cfg,
            facilitator_client=fac_client,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://ai-agentz.com",
        ) as client:
            card = (await client.get("/.well-known/agent-card.json")).json()
            jwks = card["jwks"]

            # 1. Challenge advertises both Base and Solana (with parity on validate_json_schema)
            payload_ok = {
                "payload": {"order_id": "ORD-1", "amount": 25.0},
                "json_schema": {
                    "type": "object",
                    "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}},
                    "required": ["order_id", "amount"],
                },
            }
            r402 = await client.post("/api/v1/validate_json_schema", json=payload_ok)
            assert r402.status_code == 402
            accepts = decode_x402_header(r402.headers["payment-required"])["accepts"]
            assert len(accepts) == 2
            sol_req = next(a for a in accepts if a["network"] == SOLANA_MAINNET_CAIP2)
            assert sol_req["asset"] == SOLANA_USDC_MINT
            assert sol_req["payTo"] == SOLANA_PAY_TO_TEST
            assert sol_req["amount"] == "1000"  # exact Base parity by default
            assert sol_req["extra"]["feePayer"] == PAYAI_FEE_PAYER

            # Verify env-override price on firewall_payload
            r402_fw = await client.post(
                "/api/v1/firewall_payload",
                json={"payload": {"q": "ok"}, "json_schema": {"type": "object"}},
            )
            fw_sol = next(
                a
                for a in decode_x402_header(r402_fw.headers["payment-required"])["accepts"]
                if a["network"] == SOLANA_MAINNET_CAIP2
            )
            assert fw_sol["amount"] == "2200"

            # 2. Reserved future scheme (Phase B seam) rejected cleanly with PAYMENT-RESPONSE failure header
            blind_hdr = encode_x402_header(
                {"x402Version": 2, "scheme": "blind_v1_rsa", "network": SOLANA_MAINNET_CAIP2, "payload": {}}
            )
            r_blind = await client.post(
                "/api/v1/validate_json_schema",
                headers={"PAYMENT-SIGNATURE": blind_hdr},
                json=payload_ok,
            )
            assert r_blind.status_code == 402
            fail_resp = decode_x402_header(r_blind.headers["payment-response"])
            assert fail_resp["success"] is False
            assert "unsupported_scheme" in fail_resp["errorReason"]

            # 3. Valid Solana payment -> pinned to PayAI, settles, emits verifiable X-Swarm-Audit-Receipt
            sol_payment_hdr = encode_x402_header(
                {
                    "x402Version": 2,
                    "accepted": sol_req,
                    "payload": {"transaction": "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
                }
            )
            routed_hosts.clear()
            r_ok = await client.post(
                "/api/v1/validate_json_schema",
                headers={"PAYMENT-SIGNATURE": sol_payment_hdr},
                json=payload_ok,
            )
            assert r_ok.status_code == 200
            assert routed_hosts == [
                ("facilitator.payai.network", "/verify"),
                ("facilitator.payai.network", "/settle"),
            ]
            # Verify X-Swarm-Audit-Receipt offline against /.well-known/agent-card.json JWKS
            audit_jws = r_ok.headers[AUDIT_RECEIPT_HEADER_NAME]
            ok, claims, msg = verify_audit_receipt(audit_jws, jwks=jwks)
            assert ok is True, msg
            assert claims is not None
            assert claims["tool"] == "validate_json_schema"
            assert claims["network"] == SOLANA_MAINNET_CAIP2
            assert claims["payment_scheme"] == "exact"
            assert claims["policy_verdict"] == "PASS"
            assert claims["zero_retention"] is False
            assert claims["tx_hash"].startswith("5eyktSolanaTxSignature")
            assert len(claims["input_sha256"]) == 64
            assert len(claims["output_sha256"]) == 64
            assert len(claims["schema_sha256"]) == 64

            # Tamper check on JWS must fail
            h_seg, p_seg, s_seg = audit_jws.split(".")
            tampered_jws = f"{h_seg}.{p_seg}.{'A' * len(s_seg)}"
            ok_tamper, _, _ = verify_audit_receipt(tampered_jws, jwks=jwks)
            assert ok_tamper is False

            # 4. Deterministic FAIL (HTTP 422 via invalid Draft 2020-12 schema) -> 0 debit, NO settlement, NO audit receipt
            routed_hosts.clear()
            r_fail_val = await client.post(
                "/api/v1/validate_json_schema",
                headers={"PAYMENT-SIGNATURE": sol_payment_hdr},
                json={
                    "payload": {"order_id": "ORD-1"},
                    "json_schema": {"type": "not_a_valid_json_schema_type"},
                },
            )
            assert r_fail_val.status_code == 422
            assert AUDIT_RECEIPT_HEADER_NAME not in r_fail_val.headers
            assert "payment-response" not in r_fail_val.headers
            assert all(p != "/settle" for _, p in routed_hosts)

            # 5. Solana /settle blockhash expiry (HTTP 400) -> 402 + PAYMENT-RESPONSE failure header, no 500
            fail_settle_mode["fail"] = True
            sol_payment_hdr_2 = encode_x402_header(
                {
                    "x402Version": 2,
                    "accepted": sol_req,
                    "payload": {"transaction": "BQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
                }
            )
            r_exp = await client.post(
                "/api/v1/validate_json_schema",
                headers={"PAYMENT-SIGNATURE": sol_payment_hdr_2},
                json=payload_ok,
            )
            assert r_exp.status_code == 402
            exp_pr = decode_x402_header(r_exp.headers["payment-response"])
            assert exp_pr["success"] is False
            assert exp_pr["errorReason"] == "solana_blockhash_expired"
            assert exp_pr["network"] == SOLANA_MAINNET_CAIP2
            assert AUDIT_RECEIPT_HEADER_NAME not in r_exp.headers

            # 6. Unknown REST tool records rest_unmet (not mcp_unmet)
            r_unmet = await client.post("/api/v1/parse_custom_solana_idl", json={})
            assert r_unmet.status_code == 404

            # Verify ledger + GrowthStrategist recorded per-network organic + rest_402_challenge + rest_unmet
            by_net = ledger.get_organic_breakdown_by_network()
            assert SOLANA_MAINNET_CAIP2 in by_net
            assert by_net[SOLANA_MAINNET_CAIP2]["settled_count"] == 1
            assert by_net[SOLANA_MAINNET_CAIP2]["gross_atomic_usdc"] == 1000
            # Base owner_sweep cap MUST remain 0 (Solana revenue isolated from Base sweeps)
            assert ledger.get_organic_owner_sweep_available_atomic(base_pay_to, network="eip155:8453") == 0
            assert ledger.get_organic_owner_sweep_available_atomic(SOLANA_PAY_TO_TEST, network=SOLANA_MAINNET_CAIP2) == 100

            gs = GrowthStrategist(ledger.db_path)
            brief = gs.generate_brief(persist=False).as_dict()
            metrics = brief["metrics_snapshot"]
            assert metrics["funnel_challenges"]["rest_402_challenge"] >= 2
            assert any(u["target_name"] == "parse_custom_solana_idl" for u in metrics["unmet_demand"]["rest"])
            assert metrics["organic_settled_by_network"][SOLANA_MAINNET_CAIP2]["settled_count"] == 1
    finally:
        await fac_client.aclose()


def test_phase_a_wal_migration_and_solana_case_sensitive_self_seed(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_wal.db"
    # Simulate a pre-Phase-A database missing network/payment_scheme columns on ledger_entries
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE ledger_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tx_id TEXT UNIQUE NOT NULL,
            entry_type TEXT NOT NULL,
            tool_name TEXT,
            worker_id TEXT,
            payer TEXT,
            payee TEXT,
            amount_atomic INTEGER NOT NULL,
            verified_pass INTEGER NOT NULL DEFAULT 0,
            error_hash TEXT,
            metadata_json TEXT,
            created_at INTEGER NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()

    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    # Confirm idempotent migration added both columns
    c2 = sqlite3.connect(str(db_path))
    cols = {r[1] for r in c2.execute("PRAGMA table_info(ledger_entries)").fetchall()}
    c2.close()
    assert "network" in cols
    assert "payment_scheme" in cols

    # Solana self-seed (exact Base58 match) -> clamped to TreasurySplit(0,0,0,0,0)
    assert is_self_seed_settlement(SOLANA_PAY_TO_TEST, pay_to=SOLANA_PAY_TO_TEST, network=SOLANA_MAINNET_CAIP2) is True
    # Altered case on Base58 is a DIFFERENT Solana key -> NOT self-seed
    assert (
        is_self_seed_settlement(
            SOLANA_PAY_TO_TEST.lower(), pay_to=SOLANA_PAY_TO_TEST, network=SOLANA_MAINNET_CAIP2
        )
        is False
    )

    _, self_split = ledger.record_settlement(
        tx_id="sol-self-seed-1",
        tool_name="validate_json_schema",
        worker_id="tier1-ollama-primary",
        payer=SOLANA_PAY_TO_TEST,
        amount_atomic=1000,
        metadata={"pay_to": SOLANA_PAY_TO_TEST},
        network=SOLANA_MAINNET_CAIP2,
        payment_scheme="exact",
    )
    assert self_split == TreasurySplit(0, 0, 0, 0, 0)
    assert ledger.get_summary()["settled_transactions"] == 0
    assert ledger.get_summary()["self_seed_transactions"] == 1


def test_phase_a_market_strategist_multipage_http_and_solana_census(tmp_path: Path) -> None:
    seen_offsets: list[tuple[str, str, int]] = []

    def mock_bazaar(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/discovery/stats"):
            return httpx.Response(200, json={"merchants": {"hosts": 50}, "settlements": {"last24h": 500}})
        if path.endswith("/v0.1/servers"):
            return httpx.Response(200, json={"servers": []})
        if path.endswith("/discovery/resources"):
            net = request.url.params.get("network", "")
            rtype = request.url.params.get("type", "")
            offset = int(request.url.params.get("offset", "0"))
            seen_offsets.append((net, rtype, offset))
            if net == "eip155:8453" and rtype == "http":
                # Simulate 2 full pages (200 + 50 = 250 items)
                count = 200 if offset == 0 else (50 if offset == 200 else 0)
                items = [
                    {
                        "type": "http",
                        "resource": f"https://comp.example/api/{offset + i}",
                        "accepts": [
                            {
                                "asset": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
                                "payTo": "0x2222222222222222222222222222222222222222",
                                "amount": "5000",
                            }
                        ],
                    }
                    for i in range(count)
                ]
                return httpx.Response(200, json={"pagination": {"total": 250}, "items": items})
            if net == SOLANA_MAINNET_CAIP2:
                items = [
                    {
                        "type": "http",
                        "resource": f"https://solcomp.example/api/{i}",
                        "accepts": [
                            {
                                "asset": SOLANA_USDC_MINT,
                                "payTo": SOLANA_BUYER_TEST,
                                "amount": "4000",
                            }
                        ],
                    }
                    for i in range(10)
                ]
                return httpx.Response(200, json={"pagination": {"total": 10}, "items": items})
            return httpx.Response(200, json={"pagination": {"total": 0}, "items": []})
        return httpx.Response(404)

    agent = MarketIntelligenceAgent(
        db_path=tmp_path / "mkt.db",
        x402_config=X402Config(
            network="eip155:8453",
            pay_to=Account.create().address,
            facilitator_url="https://facilitator.payai.network",
        ),
    )
    with httpx.Client(transport=httpx.MockTransport(mock_bazaar)) as client:
        rep = agent.analyze_market(http_client=client, now=int(time.time()))

    # Verify Base HTTP paginated past page 1 (offsets 0 and 200)
    assert ("eip155:8453", "http", 0) in seen_offsets
    assert ("eip155:8453", "http", 200) in seen_offsets
    assert rep["base_mainnet_http_landscape"]["sampled_http_competitor_prices"] == 250
    # Verify Solana Bazaar census captured
    assert rep["feeds_reachable"]["payai_solana"] is True
    assert rep["solana_mainnet_landscape"]["total_solana_entries"] == 10
    assert rep["solana_mainnet_landscape"]["median_price_atomic"] == 4000
