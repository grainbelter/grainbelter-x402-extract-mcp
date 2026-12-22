"""Unit and integration tests for Coinbase CDP Facilitator JWT auth (`server/cdp_auth.py`),
dual-facilitator automatic failover (`server/x402_middleware.py`), and CDP Bazaar discovery
probing & circular self-seeding (`scripts/publish_discovery.py`).
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from eth_account import Account

from examples.x402_agent_client_demo import sign_eip3009_payment
from finance.ledger import SwarmLedger
from scripts.publish_discovery import (
    check_cdp_bazaar_status,
    probe_cdp_supported,
    seed_cdp_bazaar_catalog_paid,
)
from server.cdp_auth import (
    CDP_CORRELATION_CONTEXT,
    CDP_FACILITATOR_URL,
    CdpJwtSigner,
    is_cdp_facilitator_url,
)
from server.main import create_app
from server.x402_middleware import (
    X402Config,
    build_full_pricing_registry,
    decode_x402_header,
)
from swarm.extractor import ExtractorConfig, StructuredExtractor


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _make_ed25519_cdp_secret() -> tuple[str, ed25519.Ed25519PublicKey]:
    priv = ed25519.Ed25519PrivateKey.generate()
    seed = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub = priv.public_key()
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(seed + pub_bytes).decode("ascii"), pub


def _make_es256_cdp_secret_escaped() -> tuple[str, ec.EllipticCurvePublicKey]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    escaped_single_line = pem.replace("\n", "\\n")
    return escaped_single_line, priv.public_key()


def test_ed25519_eddsa_jwt_signing_claims_and_secret_hygiene() -> None:
    secret_b64, pub_key = _make_ed25519_cdp_secret()
    key_id = "cdp-key-uuid-1234"
    signer = CdpJwtSigner(api_key_id=key_id, api_key_secret=secret_b64)

    assert signer.algorithm == "EdDSA"
    assert secret_b64 not in repr(signer)

    headers = signer.build_auth_headers(
        "POST",
        f"{CDP_FACILITATOR_URL}/verify?foo=ignored",
        now=1_900_000_000,
    )
    assert headers["Correlation-Context"] == CDP_CORRELATION_CONTEXT
    assert headers["Authorization"].startswith("Bearer ")

    jwt_token = headers["Authorization"].split(" ", 1)[1]
    h_b64, c_b64, s_b64 = jwt_token.split(".")
    header = json.loads(_b64url_decode(h_b64))
    claims = json.loads(_b64url_decode(c_b64))
    sig_bytes = _b64url_decode(s_b64)

    assert header["alg"] == "EdDSA"
    assert header["kid"] == key_id
    assert header["typ"] == "JWT"
    assert len(header["nonce"]) == 32

    assert claims == {
        "sub": key_id,
        "iss": "cdp",
        "uris": ["POST api.cdp.coinbase.com/platform/v2/x402/verify"],
        "iat": 1_900_000_000,
        "nbf": 1_900_000_000,
        "exp": 1_900_000_120,
    }

    # Verify cryptographic Ed25519 signature over signing input
    pub_key.verify(sig_bytes, f"{h_b64}.{c_b64}".encode("ascii"))

    # Corrupted 64-byte suffix must reject without echoing secret bytes
    raw = bytearray(base64.b64decode(secret_b64))
    raw[-1] ^= 0xFF
    tampered = base64.b64encode(bytes(raw)).decode("ascii")
    with pytest.raises(ValueError) as exc_info:
        CdpJwtSigner(api_key_id=key_id, api_key_secret=tampered)
    assert tampered not in str(exc_info.value)


def test_ec_p256_es256_jwt_signing_and_host_guardrail() -> None:
    escaped_pem, pub_key = _make_es256_cdp_secret_escaped()
    key_id = "organizations/org-1/apiKeys/key-2"
    signer = CdpJwtSigner(api_key_id=key_id, api_key_secret=escaped_pem)

    assert signer.algorithm == "ES256"
    assert "PRIVATE KEY" not in repr(signer)

    headers = signer.build_auth_headers("GET", f"{CDP_FACILITATOR_URL}/supported", now=1_900_000_500)
    jwt_token = headers["Authorization"].split(" ", 1)[1]
    h_b64, c_b64, s_b64 = jwt_token.split(".")
    header = json.loads(_b64url_decode(h_b64))
    claims = json.loads(_b64url_decode(c_b64))
    raw_sig = _b64url_decode(s_b64)

    assert header["alg"] == "ES256"
    assert claims["uris"] == ["GET api.cdp.coinbase.com/platform/v2/x402/supported"]
    assert len(raw_sig) == 64

    r_int = int.from_bytes(raw_sig[:32], "big")
    s_int = int.from_bytes(raw_sig[32:], "big")
    der_sig = encode_dss_signature(r_int, s_int)
    pub_key.verify(der_sig, f"{h_b64}.{c_b64}".encode("ascii"), ec.ECDSA(hashes.SHA256()))

    # Host guardrail: never build CDP auth headers for non-Coinbase or plaintext HTTP targets
    assert is_cdp_facilitator_url(CDP_FACILITATOR_URL) is True
    assert is_cdp_facilitator_url("http://api.cdp.coinbase.com/platform/v2/x402") is False
    assert is_cdp_facilitator_url("https://facilitator.payai.network") is False
    assert is_cdp_facilitator_url("https://evilcoinbase.com/platform/v2/x402") is False

    with pytest.raises(ValueError):
        signer.build_auth_headers("POST", "https://facilitator.payai.network/verify")


@pytest.mark.anyio
async def test_dual_facilitator_cdp_primary_and_zero_leak_failover(tmp_path: Path) -> None:
    secret_b64, pub_key = _make_ed25519_cdp_secret()
    seller = Account.create()
    buyer = Account.create()

    ledger = SwarmLedger(tmp_path / "dual_fac.db")
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    cdp_mode = {"fail_status": 0}
    recorded_calls: list[tuple[str, str, dict[str, str]]] = []

    async def mock_facilitator_router(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        hdrs = {k.lower(): v for k, v in request.headers.items()}
        recorded_calls.append((host, path, hdrs))
        body = json.loads(request.content.decode("utf-8"))
        payer_addr = body["paymentPayload"]["payload"]["authorization"]["from"]

        if host == "api.cdp.coinbase.com":
            assert "authorization" in hdrs
            assert hdrs.get("correlation-context") == CDP_CORRELATION_CONTEXT
            token = hdrs["authorization"].split(" ", 1)[1]
            h_b64, c_b64, s_b64 = token.split(".")
            claims = json.loads(_b64url_decode(c_b64))
            assert claims["uris"] == [f"POST api.cdp.coinbase.com{path}"]
            pub_key.verify(_b64url_decode(s_b64), f"{h_b64}.{c_b64}".encode("ascii"))

            if cdp_mode["fail_status"]:
                return httpx.Response(cdp_mode["fail_status"], json={"error": "cdp_unavailable"})
            if path.endswith("/verify"):
                return httpx.Response(200, json={"isValid": True, "payer": payer_addr})
            if path.endswith("/settle"):
                return httpx.Response(
                    200,
                    json={
                        "success": True,
                        "transaction": f"0x{'cd' * 32}",
                        "network": "eip155:8453",
                        "payer": payer_addr,
                    },
                )

        if host == "facilitator.payai.network":
            # CRITICAL SECURITY INVARIANT: Coinbase CDP JWT must NEVER leak to PayAI!
            assert "authorization" not in hdrs
            assert "correlation-context" not in hdrs
            if path.endswith("/verify"):
                return httpx.Response(200, json={"isValid": True, "payer": payer_addr})
            if path.endswith("/settle"):
                return httpx.Response(
                    200,
                    json={
                        "success": True,
                        "transaction": f"0x{'fa' * 32}",
                        "network": "eip155:8453",
                        "payer": payer_addr,
                    },
                )

        return httpx.Response(404)

    fac_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_facilitator_router))
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=seller.address,
        facilitator_url="https://facilitator.payai.network",
        facilitator_fallback_urls=("https://x402.roundhouse.md",),
        cdp_api_key_id="cdp-key-live-test",
        cdp_api_key_secret=secret_b64,
        public_base_url="https://ai-agentz.com",
    )
    assert cfg.facilitator_urls == (
        CDP_FACILITATOR_URL,
        "https://facilitator.payai.network",
        "https://x402.roundhouse.md",
    )

    app = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
        facilitator_client=fac_client,
    )

    payload = {
        "payload": {"order_id": "ORD-1", "amount": 25.0},
        "json_schema": {
            "type": "object",
            "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}},
            "required": ["order_id", "amount"],
        },
    }

    try:
        async with app.app.state.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="https://ai-agentz.com",
            ) as client:
                r_health = await client.get("/health")
                assert r_health.status_code == 200
                health_json = r_health.json()
                assert health_json["facilitator_mode"] == "cdp+payai_dual"
                assert health_json["cdp_bazaar_auth_ready"] is True
                assert health_json["x402_facilitator_url"] == CDP_FACILITATOR_URL

                # 1. CDP Primary healthy -> settles via api.cdp.coinbase.com
                r_402 = await client.post("/api/v1/validate_json_schema", json=payload)
                assert r_402.status_code == 402
                pr = decode_x402_header(r_402.headers["payment-required"])
                sig1, _ = sign_eip3009_payment(private_key=buyer.key.hex(), payment_required=pr)

                r_ok1 = await client.post(
                    "/api/v1/validate_json_schema",
                    headers={"PAYMENT-SIGNATURE": sig1},
                    json=payload,
                )
                assert r_ok1.status_code == 200
                rec1 = decode_x402_header(r_ok1.headers["payment-response"])
                assert rec1["transaction"] == f"0x{'cd' * 32}"
                assert [c[0] for c in recorded_calls] == [
                    "api.cdp.coinbase.com",
                    "api.cdp.coinbase.com",
                ]

                # 2. CDP returns HTTP 401 (e.g. rotated key or rate-limit) -> seamless failover to PayAI
                recorded_calls.clear()
                cdp_mode["fail_status"] = 401
                sig2, _ = sign_eip3009_payment(private_key=buyer.key.hex(), payment_required=pr)
                r_ok2 = await client.post(
                    "/api/v1/validate_json_schema",
                    headers={"PAYMENT-SIGNATURE": sig2},
                    json=payload,
                )
                assert r_ok2.status_code == 200
                rec2 = decode_x402_header(r_ok2.headers["payment-response"])
                assert rec2["transaction"] == f"0x{'fa' * 32}"
                assert [c[0] for c in recorded_calls] == [
                    "api.cdp.coinbase.com",
                    "facilitator.payai.network",
                    "api.cdp.coinbase.com",
                    "facilitator.payai.network",
                ]
    finally:
        await fac_client.aclose()


@pytest.mark.anyio
async def test_publish_discovery_cdp_probe_check_and_circular_self_seed(tmp_path: Path) -> None:
    secret_b64, _ = _make_ed25519_cdp_secret()
    signer = CdpJwtSigner(api_key_id="cdp-probe-id", api_key_secret=secret_b64)
    seller = Account.create()

    # 1. Missing signer returns clean diagnostic
    missing_res = probe_cdp_supported(cdp_signer=None)
    assert missing_res["ok"] is False
    assert missing_res["reason"] == "missing_or_invalid_cdp_credentials"

    # 2. Authenticated probe_cdp_supported + check_cdp_bazaar_status against mock CDP catalog
    def sync_cdp_mock(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/supported"):
            assert request.headers.get("authorization", "").startswith("Bearer ")
            return httpx.Response(
                200,
                json={"kinds": [{"scheme": "exact", "network": "eip155:8453"}]},
            )
        if request.url.path.endswith("/discovery/resources"):
            return httpx.Response(
                200,
                json={
                    "pagination": {"total": 2},
                    "items": [
                        {
                            "type": "http",
                            "resource": "https://ai-agentz.com/api/v1/validate_json_schema",
                            "accepts": [{"payTo": seller.address}],
                        },
                        {
                            "type": "mcp",
                            "resource": {"url": "https://ai-agentz.com/mcp"},
                            "accepts": [{"payTo": seller.address}],
                        },
                        {
                            "type": "http",
                            "resource": "https://other.example.com/api",
                            "accepts": [{"payTo": "0x1111111111111111111111111111111111111111"}],
                        },
                    ],
                },
            )
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(sync_cdp_mock)) as sync_client:
        sup = probe_cdp_supported(
            cdp_signer=signer,
            expected_network="eip155:8453",
            http_client=sync_client,
        )
        assert sup["ok"] is True
        assert sup["algorithm"] == "EdDSA"
        assert sup["supports_expected_network"] is True

        cat = check_cdp_bazaar_status(
            pay_to=seller.address,
            public_base_url="https://ai-agentz.com",
            http_client=sync_client,
        )
        assert cat["indexed_count_for_service"] == 2
        assert cat["indexed_rest_count"] == 1
        assert cat["indexed_mcp_count"] == 1

    # 3. Circular payTo -> payTo self-seed across REST + MCP settles cleanly with $0 organic inflation
    ledger = SwarmLedger(tmp_path / "seed_cdp.db")
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    tx_seq = {"n": 0}

    async def seed_fac_mock(request: httpx.Request) -> httpx.Response:
        body: dict[str, Any] = json.loads(request.content.decode("utf-8"))
        payer_addr = body["paymentPayload"]["payload"]["authorization"]["from"]
        if request.url.path.endswith("/verify"):
            return httpx.Response(200, json={"isValid": True, "payer": payer_addr})
        tx_seq["n"] += 1
        return httpx.Response(
            200,
            json={
                "success": True,
                "transaction": f"0x{tx_seq['n']:064x}",
                "network": "eip155:8453",
                "payer": payer_addr,
            },
        )

    fac_client = httpx.AsyncClient(transport=httpx.MockTransport(seed_fac_mock))
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=seller.address,
        facilitator_url="https://facilitator.payai.network",
        cdp_api_key_id="cdp-seed-id",
        cdp_api_key_secret=secret_b64,
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
        facilitator_client=fac_client,
    )

    try:
        async with app.app.state.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="https://ai-agentz.com",
            ) as app_client:
                seed_summary = await seed_cdp_bazaar_catalog_paid(
                    public_base_url="https://ai-agentz.com",
                    buyer_private_key=seller.key.hex(),  # Circular payTo -> payTo self-seed
                    tools_filter=["validate_json_schema"],
                    include_rest=True,
                    include_mcp=True,
                    http_client=app_client,
                )
                assert seed_summary["rest_settled_count"] == 1
                assert seed_summary["mcp_settled_count"] == 1

                summary = ledger.get_summary()
                balances = ledger.get_treasury_balances()
                assert summary["settled_transactions"] == 0
                assert summary["self_seed_transactions"] == 2
                assert balances["owner_sweep"] == 0
                assert balances["operating_reinvestment"] == 0
    finally:
        await fac_client.aclose()


@pytest.mark.mcp_jsonrpc_signaling
@pytest.mark.anyio
async def test_seed_cdp_catalog_with_mcp_spec_jsonrpc_signaling(tmp_path: Path) -> None:
    secret_b64, _ = _make_ed25519_cdp_secret()
    seller = Account.create()
    ledger = SwarmLedger(tmp_path / "seed_cdp_spec.db")
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    async def fac_mock(request: httpx.Request) -> httpx.Response:
        body: dict[str, Any] = json.loads(request.content.decode("utf-8"))
        payer_addr = body["paymentPayload"]["payload"]["authorization"]["from"]
        if request.url.path.endswith("/verify"):
            return httpx.Response(200, json={"isValid": True, "payer": payer_addr})
        return httpx.Response(
            200,
            json={
                "success": True,
                "transaction": f"0x{'ab' * 32}",
                "network": "eip155:8453",
                "payer": payer_addr,
            },
        )

    fac_client = httpx.AsyncClient(transport=httpx.MockTransport(fac_mock))
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=seller.address,
        facilitator_url="https://facilitator.payai.network",
        cdp_api_key_id="cdp-spec-id",
        cdp_api_key_secret=secret_b64,
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
        facilitator_client=fac_client,
    )

    try:
        async with app.app.state.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="https://ai-agentz.com",
            ) as app_client:
                seed_summary = await seed_cdp_bazaar_catalog_paid(
                    public_base_url="https://ai-agentz.com",
                    buyer_private_key=seller.key.hex(),
                    tools_filter=["validate_json_schema"],
                    include_rest=False,
                    include_mcp=True,
                    http_client=app_client,
                )
                assert seed_summary["mcp_settled_count"] == 1
    finally:
        await fac_client.aclose()


@pytest.mark.anyio
async def test_bazaar_seed_buyer_address_isolation_and_cdp_400_buyer_rejection_no_failover(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_b64, _ = _make_ed25519_cdp_secret()
    seller = Account.create()
    seed_buyer = Account.create()
    broke_buyer = Account.create()
    monkeypatch.setenv("BAZAAR_SEED_BUYER_ADDRESS", seed_buyer.address)

    ledger = SwarmLedger(tmp_path / "seed_addr_iso.db")
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    payai_hits = {"count": 0}

    async def fac_mock(request: httpx.Request) -> httpx.Response:
        if request.url.host == "facilitator.payai.network":
            payai_hits["count"] += 1
            return httpx.Response(500)
        body: dict[str, Any] = json.loads(request.content.decode("utf-8"))
        payer_addr = body["paymentPayload"]["payload"]["authorization"]["from"]
        if payer_addr.lower() == broke_buyer.address.lower():
            return httpx.Response(
                400,
                json={
                    "isValid": False,
                    "invalidReason": "insufficient_funds",
                    "payer": payer_addr,
                },
            )
        if request.url.path.endswith("/verify"):
            return httpx.Response(200, json={"isValid": True, "payer": payer_addr})
        return httpx.Response(
            200,
            json={
                "success": True,
                "transaction": f"0x{'ee' * 32}",
                "network": "eip155:8453",
                "payer": payer_addr,
            },
        )

    fac_client = httpx.AsyncClient(transport=httpx.MockTransport(fac_mock))
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=seller.address,
        facilitator_url="https://facilitator.payai.network",
        cdp_api_key_id="cdp-iso-id",
        cdp_api_key_secret=secret_b64,
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
        facilitator_client=fac_client,
    )
    payload = {
        "payload": {"order_id": "ORD-1", "amount": 25.0},
        "json_schema": {"type": "object"},
    }

    try:
        async with app.app.state.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="https://ai-agentz.com",
            ) as client:
                r402 = await client.post("/api/v1/validate_json_schema", json=payload)
                pr = decode_x402_header(r402.headers["payment-required"])

                # 1. HTTP 400 insufficient_funds from CDP returns 402 directly without failing over to PayAI
                broke_sig, _ = sign_eip3009_payment(
                    private_key=broke_buyer.key.hex(),
                    payment_required=pr,
                )
                r_broke = await client.post(
                    "/api/v1/validate_json_schema",
                    headers={"PAYMENT-SIGNATURE": broke_sig},
                    json=payload,
                )
                assert r_broke.status_code == 402
                assert payai_hits["count"] == 0

                # 2. Distinct BAZAAR_SEED_BUYER_ADDRESS settles via CDP and stays isolated from organic buckets
                seed_sig, _ = sign_eip3009_payment(
                    private_key=seed_buyer.key.hex(),
                    payment_required=pr,
                )
                r_seed = await client.post(
                    "/api/v1/validate_json_schema",
                    headers={"PAYMENT-SIGNATURE": seed_sig},
                    json=payload,
                )
                assert r_seed.status_code == 200
                assert ledger.get_summary()["settled_transactions"] == 0
                assert ledger.get_summary()["self_seed_transactions"] == 1
                assert ledger.get_treasury_balances()["owner_sweep"] == 0
    finally:
        await fac_client.aclose()


def test_cdp_bazaar_middle_catalog_pagination_and_early_exit() -> None:
    seller = Account.create().address
    requested_offsets: list[int] = []

    def paged_mock(request: httpx.Request) -> httpx.Response:
        limit = int(request.url.params.get("limit", "100"))
        offset = int(request.url.params.get("offset", "0"))
        assert limit == 1000
        requested_offsets.append(offset)
        items: list[dict[str, Any]] = [
            {
                "type": "http",
                "resource": f"https://other.example.com/item/{offset + i}",
                "accepts": [{"payTo": "0x1111111111111111111111111111111111111111"}],
            }
            for i in range(limit)
        ]
        if offset == 5000:
            items[0] = {
                "type": "http",
                "resource": "https://ai-agentz.com/api/v1/validate_json_schema",
                "accepts": [{"payTo": seller}],
            }
        elif offset == 30000:
            items[0] = {
                "type": "mcp",
                "resource": "https://ai-agentz.com/mcp#validate_json_schema",
                "accepts": [{"payTo": seller}],
            }
        return httpx.Response(
            200,
            json={"pagination": {"limit": limit, "offset": offset, "total": 51200}, "items": items},
        )

    with httpx.Client(transport=httpx.MockTransport(paged_mock)) as client:
        res = check_cdp_bazaar_status(
            pay_to=seller,
            public_base_url="https://ai-agentz.com",
            http_client=client,
            expected_count=2,
        )
    assert res["indexed_count_for_service"] == 2
    assert res["indexed_rest_count"] == 1
    assert res["indexed_mcp_count"] == 1
    assert res["catalog_total_resources"] == 51200
    # Stopped immediately after offset 30000 instead of scanning all 52 pages
    assert requested_offsets[-1] == 30000
    assert len(requested_offsets) == 31

