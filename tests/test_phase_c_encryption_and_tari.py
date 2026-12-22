"""Tests for Phase C: XChaCha20-Poly1305 Encrypted Cleanroom Payloads, $0.015 Floor, and Tari Ootle Stealth."""

from __future__ import annotations

import base64
import json
import secrets
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from starlette.testclient import TestClient

from finance.ledger import SwarmLedger
from server.blind_x402 import (
    BLIND_TOKEN_HEADER,
    blind_public_key_to_jwk,
    client_blind_message,
    client_finalize_token,
    issuer_blind_sign,
    jwk_to_blind_public_numbers,
    load_or_create_blind_rsa_key,
)
from server.encrypted_payload import (
    ENCRYPTED_ALG,
    ENCRYPTED_PAYLOAD_MIN_ATOMIC_USDC,
    load_or_create_x25519_key,
    open_encrypted_envelope,
    seal_encrypted_envelope,
)
from server.main import create_app
from server.tari_stealth import (
    TariStealthVerifier,
    is_valid_tari_stealth_address,
    run_offline_stealth_benchmark,
)
from server.x402_middleware import X402Config, build_full_pricing_registry


def test_xchacha20_poly1305_envelope_roundtrip_and_aad_binding(tmp_path: Path) -> None:
    priv, pub = load_or_create_x25519_key(tmp_path / "x25519.pem")
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    reply_priv = X25519PrivateKey.generate()
    reply_pub_bytes = reply_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    sealed = seal_encrypted_envelope(
        {"text": "Secret SSN 123-45-6789"},
        recipient_pub_bytes=pub_bytes,
        kid="test-kid",
        aad=b"x402_cleanroom_pii_firewall",
        reply_pub_bytes=reply_pub_bytes,
    )
    assert sealed["encrypted_envelope"]["alg"] == ENCRYPTED_ALG

    pt, got_reply_pub = open_encrypted_envelope(
        sealed,
        recipient_priv=priv,
        aad=b"x402_cleanroom_pii_firewall",
    )
    assert json.loads(pt.decode("utf-8"))["text"] == "Secret SSN 123-45-6789"
    assert got_reply_pub == reply_pub_bytes

    # Wrong AAD must fail AEAD authentication
    with pytest.raises(Exception):
        open_encrypted_envelope(sealed, recipient_priv=priv, aad=b"wrong_tool")


def test_tari_stealth_verifier_and_offline_benchmark() -> None:
    verifier = TariStealthVerifier()
    proof = verifier.build_synthetic_stealth_proof(amount_atomic=25_000)
    ok_res = verifier.verify_offline(proof, expected_min_atomic=15_000)
    assert ok_res.valid, ok_res.error
    assert len(ok_res.nullifier_hash) == 64
    assert ok_res.latency_ms < 50.0

    # Underpayment rejected
    low_res = verifier.verify_offline(proof, expected_min_atomic=50_000)
    assert not low_res.valid

    # Stealth address validation
    valid_addr = "tari_stealth:" + ("ab" * 32)
    assert is_valid_tari_stealth_address(valid_addr)
    assert not is_valid_tari_stealth_address("0x1234")

    # Benchmark meets <1500ms SLA
    bench = run_offline_stealth_benchmark(iterations=50)
    assert bench["passed"] == 50
    assert bench["meets_sla"] is True


def test_encrypted_cleanroom_e2e_floor_reply_encryption_and_stealth_referral(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db")
    monkeypatch.setenv("A2A_SIGNING_KEY_PATH", str(tmp_path / "a2a_es256.pem"))
    blind_key_path = tmp_path / "blind_rsa2048.pem"
    monkeypatch.setenv("BLIND_X402_KEY_PATH", str(blind_key_path))
    monkeypatch.setenv("CLEANROOM_X25519_KEY_PATH", str(tmp_path / "cleanroom_x25519.pem"))

    # Mint 2 blind tokens offline for testing
    b_priv, b_pub = load_or_create_blind_rsa_key(blind_key_path)
    jwk = blind_public_key_to_jwk(b_pub)
    pub_n, pub_e, kid = jwk_to_blind_public_numbers(jwk)

    def _mint_local_token() -> str:
        nonce = secrets.token_bytes(32)
        bm, inv_r = client_blind_message(nonce, pub_n=pub_n, pub_e=pub_e)
        bsig = issuer_blind_sign(bm, b_priv)
        return client_finalize_token(msg=nonce, blind_sig=bsig, inv_r=inv_r, pub_n=pub_n, pub_e=pub_e, kid=kid)

    tok_floor = _mint_local_token()
    tok_cleanroom = _mint_local_token()

    x402_cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xf3e5e55b49f7b00c7c40147208ceb49b8333fa6e",
        facilitator_url="https://facilitator.example.test",
        public_base_url="https://ai-agentz.com",
        referrer_bps=1000,
    )
    app = create_app(
        ledger=ledger,
        x402_config=x402_cfg,
        pricing_registry=build_full_pricing_registry(),
    )

    with TestClient(app) as client:
        # 1. Discover X25519 public key from /.well-known/blind-x402.json
        disc = client.get("/.well-known/blind-x402.json").json()
        enc_meta = disc["encryptedCleanroom"]
        assert enc_meta["alg"] == ENCRYPTED_ALG
        assert enc_meta["minPriceAtomicUsdc"] == ENCRYPTED_PAYLOAD_MIN_ATOMIC_USDC
        s_pub_b64 = enc_meta["publicKeyB64"]
        server_pub_bytes = base64.urlsafe_b64decode(s_pub_b64 + "=" * ((4 - len(s_pub_b64) % 4) % 4))

        # 2. $0.010 Floor check: sending encrypted_envelope to $0.001 tool returns 400 & does NOT burn token!
        env_cheap = seal_encrypted_envelope(
            {"payload": {"a": 1}, "json_schema": {"type": "object"}},
            recipient_pub_bytes=server_pub_bytes,
            aad=b"validate_json_schema",
        )
        r_floor = client.post(
            "/api/v1/validate_json_schema",
            headers={BLIND_TOKEN_HEADER: tok_floor},
            json=env_cheap,
        )
        assert r_floor.status_code == 400
        assert "0.010" in r_floor.text
        assert ledger.get_blind_x402_stats()["redeemed_tokens"] == 0

        # Verify empty operating_reinvestment refuses unfunded stealth referral accrual
        stealth_ref = "tari_stealth:" + ("cd" * 32)
        assert ledger.accrue_stealth_referral(stealth_address=stealth_ref, rebate_atomic=2_500) is False

        # Fund operating_reinvestment via a $1.00 blind mint batch (60% = 600,000 atomic USDC)
        ledger.record_blind_mint_batch(
            batch_id="batch_seed_ref",
            bucket_id="bucket_1",
            network="eip155:8453",
            tx_hash="0x" + ("ee" * 32),
            gross_atomic_usdc=1_000_000,
            token_count=40,
        )
        op_before = ledger.get_treasury_balances()["operating_reinvestment"]
        assert op_before == 600_000

        # 3. Encrypted cleanroom call ($0.025) with reply_pub + X-X402-Referrer-Stealth -> 200 encrypted response!
        client_reply_priv = X25519PrivateKey.generate()
        client_reply_pub_bytes = client_reply_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        env_pii = seal_encrypted_envelope(
            {"text": "Private email alice@secret.io and SSN 123-45-6789"},
            recipient_pub_bytes=server_pub_bytes,
            kid=enc_meta["kid"],
            aad=b"x402_cleanroom_pii_firewall",
            reply_pub_bytes=client_reply_pub_bytes,
        )
        r_enc = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={
                BLIND_TOKEN_HEADER: tok_cleanroom,
                "X-X402-Referrer-Stealth": stealth_ref,
            },
            json=env_pii,
        )
        assert r_enc.status_code == 200, r_enc.text
        raw_resp = r_enc.json()
        assert "encrypted_envelope" in raw_resp
        assert "alice@secret.io" not in r_enc.text

        # Client decrypts response with its ephemeral reply_priv!
        decrypted_bytes, _ = open_encrypted_envelope(
            raw_resp,
            recipient_priv=client_reply_priv,
            aad=b"x402_cleanroom_pii_firewall",
        )
        decrypted = json.loads(decrypted_bytes.decode("utf-8"))
        assert decrypted["verified"] is True
        assert decrypted["data"]["zero_retention"] is True
        assert "[REDACTED:EMAIL]" in decrypted["data"]["redacted_text"]
        assert "[REDACTED:SSN]" in decrypted["data"]["redacted_text"]

        # Verify 10% Stealth referral rebate (1,000 atomic USDC on $0.010 call) accrued AND debited from operating_reinvestment!
        stealth_refs = ledger.list_stealth_referrals()
        assert len(stealth_refs) == 1
        assert stealth_refs[0]["stealth_address"] == stealth_ref
        assert stealth_refs[0]["accrued_atomic"] == 1_000
        assert stealth_refs[0]["settled_count"] == 1
        assert ledger.get_treasury_balances()["operating_reinvestment"] == op_before - 1_000

        # Verify per-address daily cap refuses accrual above cap
        monkeypatch.setenv("X402_STEALTH_REFERRAL_DAILY_CAP_ATOMIC", "5000")
        assert ledger.accrue_stealth_referral(stealth_address=stealth_ref, rebate_atomic=2_500) is True
        assert ledger.accrue_stealth_referral(stealth_address=stealth_ref, rebate_atomic=2_500) is False


def test_encrypted_cleanroom_on_standard_exact_x402_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import httpx

    ledger = SwarmLedger(tmp_path / "ledger_exact_enc.db")
    monkeypatch.setenv("A2A_SIGNING_KEY_PATH", str(tmp_path / "a2a_es256.pem"))
    monkeypatch.setenv("BLIND_X402_KEY_PATH", str(tmp_path / "blind_rsa2048.pem"))
    monkeypatch.setenv("CLEANROOM_X25519_KEY_PATH", str(tmp_path / "cleanroom_x25519.pem"))

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/verify"):
            return httpx.Response(200, json={"isValid": True, "payer": "0x2222222222222222222222222222222222222222"})
        if request.url.path.endswith("/settle"):
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "transaction": "0x" + ("ab" * 32),
                    "network": "eip155:8453",
                    "payer": "0x2222222222222222222222222222222222222222",
                },
            )
        return httpx.Response(404)

    x402_cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xf3e5e55b49f7b00c7c40147208ceb49b8333fa6e",
        facilitator_url="https://facilitator.example.test",
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(
        ledger=ledger,
        x402_config=x402_cfg,
        pricing_registry=build_full_pricing_registry(),
        facilitator_client=httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
    )

    with TestClient(app) as client:
        disc = client.get("/.well-known/blind-x402.json").json()
        enc_meta = disc["encryptedCleanroom"]
        s_pub_b64 = enc_meta["publicKeyB64"]
        server_pub_bytes = base64.urlsafe_b64decode(s_pub_b64 + "=" * ((4 - len(s_pub_b64) % 4) % 4))

        # Fetch 402 payment requirement for standard exact Base call
        r_402 = client.post("/api/v1/x402_cleanroom_pii_firewall", json={"text": "ping"})
        assert r_402.status_code == 402
        challenge = json.loads(base64.b64decode(r_402.headers["PAYMENT-REQUIRED"]).decode("utf-8"))
        base_accept = next(a for a in challenge["accepts"] if a["network"] == "eip155:8453")

        pay_sig = base64.b64encode(
            json.dumps(
                {
                    "x402Version": 2,
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "accepted": base_accept,
                    "payload": {
                        "signature": "0x" + "11" * 65,
                        "authorization": {"from": "0x2222222222222222222222222222222222222222"},
                    },
                }
            ).encode("utf-8")
        ).decode("ascii")

        reply_priv = X25519PrivateKey.generate()
        reply_pub_bytes = reply_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        env_pii = seal_encrypted_envelope(
            {"text": "Standard exact encrypted payload for bob@corp.io"},
            recipient_pub_bytes=server_pub_bytes,
            kid=enc_meta["kid"],
            aad=b"x402_cleanroom_pii_firewall",
            reply_pub_bytes=reply_pub_bytes,
        )
        r_ok = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"PAYMENT-SIGNATURE": pay_sig},
            json=env_pii,
        )
        assert r_ok.status_code == 200, r_ok.text
        assert "PAYMENT-RESPONSE" in r_ok.headers
        raw_resp = r_ok.json()
        assert "encrypted_envelope" in raw_resp
        assert "bob@corp.io" not in r_ok.text

        decrypted_bytes, _ = open_encrypted_envelope(
            raw_resp,
            recipient_priv=reply_priv,
            aad=b"x402_cleanroom_pii_firewall",
        )
        decrypted = json.loads(decrypted_bytes.decode("utf-8"))
        assert decrypted["verified"] is True
        assert "[REDACTED:EMAIL]" in decrypted["data"]["redacted_text"]

