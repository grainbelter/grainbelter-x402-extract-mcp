"""Tests for Tool #17 `solana_onchain_intel`, landing page audit receipt quickstart, and multi-rail 402 quote."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

from finance.ledger import SwarmLedger
from server.agent_card import load_or_create_signing_key
from server.audit_receipt import AUDIT_RECEIPT_HEADER_NAME, verify_audit_receipt
from server.main import create_app
from server.x402_middleware import (
    SOLANA_MAINNET_CAIP2 as DEFAULT_SOLANA_MAINNET_NETWORK,
    SOLANA_USDC_MINT as DEFAULT_SOLANA_MAINNET_USDC,
    X402Config,
    build_full_pricing_registry,
)
from swarm.live_intel_tools import (
    CANONICAL_SOLANA_MAINNET_USDC,
    SOLANA_ONCHAIN_OUTPUT_SCHEMA,
    run_solana_onchain_intel,
)
from swarm.verifier import verify_payload

SAMPLE_SOL_WALLET = "GVpAGnqJKDib4C8jnrpB6NHwq616wzyCie2r7cpcfxkn"
SAMPLE_USDC_ATA = "7nkJZePkYA4yPkqbRcZTqR5U5rZfoCeyWz8hmweXmkFE"
SAMPLE_CUSTOM_MINT = "So11111111111111111111111111111111111111112"


def _mock_solana_rpc_transport(*, usdc_atomic: str = "284168", custom_raw: str = "5000000000") -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert isinstance(body, list)
        out = []
        for req in body:
            rid = req["id"]
            method = req["method"]
            if method == "getSlot":
                out.append({"jsonrpc": "2.0", "id": rid, "result": 312345678})
            elif method == "getAccountInfo":
                out.append(
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {
                            "context": {"slot": 312345678},
                            "value": {
                                "lamports": 6_812_000,
                                "owner": "11111111111111111111111111111111",
                                "executable": False,
                                "space": 0,
                                "data": ["", "base64"],
                            },
                        },
                    }
                )
            elif method == "getTokenAccountsByOwner":
                mint_arg = req["params"][1]["mint"]
                if mint_arg == CANONICAL_SOLANA_MAINNET_USDC:
                    out.append(
                        {
                            "jsonrpc": "2.0",
                            "id": rid,
                            "result": {
                                "context": {"slot": 312345678},
                                "value": [
                                    {
                                        "pubkey": SAMPLE_USDC_ATA,
                                        "account": {
                                            "data": {
                                                "parsed": {
                                                    "info": {
                                                        "tokenAmount": {
                                                            "amount": usdc_atomic,
                                                            "decimals": 6,
                                                        }
                                                    }
                                                }
                                            }
                                        },
                                    }
                                ],
                            },
                        }
                    )
                else:
                    out.append(
                        {
                            "jsonrpc": "2.0",
                            "id": rid,
                            "result": {
                                "context": {"slot": 312345678},
                                "value": [
                                    {
                                        "pubkey": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
                                        "account": {
                                            "data": {
                                                "parsed": {
                                                    "info": {
                                                        "tokenAmount": {
                                                            "amount": custom_raw,
                                                            "decimals": 9,
                                                        }
                                                    }
                                                }
                                            }
                                        },
                                    }
                                ],
                            },
                        }
                    )
            elif method == "getSignaturesForAddress":
                out.append(
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": [
                            {"signature": "5abc", "slot": 312345600, "blockTime": 1797870000},
                            {"signature": "5def", "slot": 312345500, "blockTime": 1797869000},
                        ],
                    }
                )
        return httpx.Response(200, json=out)

    return httpx.MockTransport(handler)


def _mock_facilitator_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/verify"):
            return httpx.Response(
                200,
                json={
                    "isValid": True,
                    "payer": SAMPLE_SOL_WALLET,
                    "network": DEFAULT_SOLANA_MAINNET_NETWORK,
                },
            )
        if request.url.path.endswith("/settle"):
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "transaction": "5SolanaTxSigMock1111111111111111111111111111111",
                    "network": DEFAULT_SOLANA_MAINNET_NETWORK,
                    "payer": SAMPLE_SOL_WALLET,
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_solana_onchain_intel_rejects_invalid_base58() -> None:
    res_addr = await run_solana_onchain_intel(address="0x1234567890abcdef1234567890abcdef12345678")
    assert not res_addr.passed
    assert "Base58 Solana public key" in res_addr.verification.errors[0].message

    res_mint = await run_solana_onchain_intel(address=SAMPLE_SOL_WALLET, mint_address="not-a-mint!")
    assert not res_mint.passed
    assert "Base58 Solana SPL token mint" in res_mint.verification.errors[0].message


@pytest.mark.asyncio
async def test_solana_onchain_intel_passes_strict_schema_with_usdc_and_custom_mint() -> None:
    async with httpx.AsyncClient(transport=_mock_solana_rpc_transport()) as client:
        res = await run_solana_onchain_intel(
            address=SAMPLE_SOL_WALLET,
            mint_address=SAMPLE_CUSTOM_MINT,
            http_client=client,
        )
    assert res.passed, res.verification.errors
    assert res.data is not None
    ver = verify_payload(res.data, SOLANA_ONCHAIN_OUTPUT_SCHEMA)
    assert ver.passed, ver.errors
    assert res.data["network"] == DEFAULT_SOLANA_MAINNET_NETWORK
    assert res.data["address"] == SAMPLE_SOL_WALLET
    assert res.data["sol_balance_lamports"] == "6812000"
    assert res.data["sol_balance"] == pytest.approx(0.006812)
    assert res.data["usdc_ata_initialized"] is True
    assert res.data["usdc_ata_address"] == SAMPLE_USDC_ATA
    assert res.data["usdc_balance_atomic"] == "284168"
    assert res.data["usdc_balance"] == pytest.approx(0.284168)
    assert res.data["mint_address"] == SAMPLE_CUSTOM_MINT
    assert res.data["mint_balance_raw"] == "5000000000"
    assert res.data["recent_tx_count"] == 2
    assert res.data["latest_block_time"] == 1797870000
    assert res.data["slot"] == 312345678
    assert res.data["x402_ready"] is True


def test_solana_onchain_intel_rest_402_and_paid_audit_receipt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db")
    key_path = tmp_path / "agent_signing_key.pem"
    monkeypatch.setenv("A2A_SIGNING_KEY_PATH", str(key_path))

    x402_cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xf3e5e55b49f7b00c7c40147208ceb49b8333fa6e",
        facilitator_url="https://facilitator.example.test",
        public_base_url="https://ai-agentz.com",
        enable_solana=True,
        solana_network=DEFAULT_SOLANA_MAINNET_NETWORK,
        solana_asset=DEFAULT_SOLANA_MAINNET_USDC,
        solana_pay_to=SAMPLE_SOL_WALLET,
        solana_fee_payer="BENrLoUbndxoNMUS5JXApGMtNykLjFXXixMtpDwDR9SP",
        solana_facilitator_url="https://facilitator.example.test",
    )
    registry = build_full_pricing_registry()
    spec = registry.get_active("solana_onchain_intel")
    assert spec is not None
    assert spec.price_atomic_usdc == 8000

    orig_run = run_solana_onchain_intel

    async def mocked_run(*, address: str, mint_address: str | None = None, http_client=None):
        async with httpx.AsyncClient(transport=_mock_solana_rpc_transport()) as mock_client:
            return await orig_run(address=address, mint_address=mint_address, http_client=mock_client)

    monkeypatch.setattr("swarm.a2a_broker.run_solana_onchain_intel", mocked_run)
    monkeypatch.setattr("swarm.live_intel_tools.run_solana_onchain_intel", mocked_run)

    fac_client = httpx.AsyncClient(transport=_mock_facilitator_transport())
    app = create_app(
        ledger=ledger,
        x402_config=x402_cfg,
        pricing_registry=registry,
        facilitator_client=fac_client,
    )

    with TestClient(app) as client:
        # 1. Landing page mentions Solana Mainnet USDC and X-Swarm-Audit-Receipt verifier
        r_home = client.get("/")
        assert r_home.status_code == 200
        assert "Solana Mainnet USDC" in r_home.text
        assert "X-Swarm-Audit-Receipt" in r_home.text
        assert "/api/v1/solana_onchain_intel" in r_home.text

        # 2. Unpaid REST call returns 402 with both Base & Solana rails
        r_402 = client.post("/api/v1/solana_onchain_intel", json={"address": SAMPLE_SOL_WALLET})
        assert r_402.status_code == 402
        req_header = r_402.headers.get("PAYMENT-REQUIRED")
        assert req_header
        challenge = json.loads(base64.b64decode(req_header).decode("utf-8"))
        networks = {a["network"] for a in challenge["accepts"]}
        assert networks == {"eip155:8453", DEFAULT_SOLANA_MAINNET_NETWORK}
        sol_accept = next(a for a in challenge["accepts"] if a["network"] == DEFAULT_SOLANA_MAINNET_NETWORK)
        assert sol_accept["amount"] == "8000"
        assert sol_accept["payTo"] == SAMPLE_SOL_WALLET
        assert sol_accept["extra"]["feePayer"] == "BENrLoUbndxoNMUS5JXApGMtNykLjFXXixMtpDwDR9SP"

        # 3. Paid REST call returns 200 + verifiable X-Swarm-Audit-Receipt
        sig_payload = {
            "x402Version": 2,
            "scheme": "exact",
            "network": DEFAULT_SOLANA_MAINNET_NETWORK,
            "accepted": sol_accept,
            "payload": {"transaction": "AAAA"},
        }
        sig_b64 = base64.b64encode(json.dumps(sig_payload).encode("utf-8")).decode("ascii")
        r_paid = client.post(
            "/api/v1/solana_onchain_intel",
            headers={"PAYMENT-SIGNATURE": sig_b64},
            json={"address": SAMPLE_SOL_WALLET},
        )
        assert r_paid.status_code == 200, r_paid.text
        body = r_paid.json()
        assert body["data"]["usdc_ata_initialized"] is True
        assert body["data"]["x402_ready"] is True

        receipt_jws = r_paid.headers.get(AUDIT_RECEIPT_HEADER_NAME)
        assert receipt_jws
        card = client.get("/.well-known/agent-card.json").json()
        ok, claims, err = verify_audit_receipt(receipt_jws, jwks=card["jwks"])
        assert ok, err
        assert claims["tool"] == "solana_onchain_intel"
        assert claims["network"] == DEFAULT_SOLANA_MAINNET_NETWORK
        assert claims["policy_verdict"] == "PASS"
        assert claims["tx_hash"] == "5SolanaTxSigMock1111111111111111111111111111111"
