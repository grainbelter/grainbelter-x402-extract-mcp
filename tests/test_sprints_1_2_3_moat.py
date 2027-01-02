"""End-to-end tests for Sprints 1, 2, and 3 Competitive Moat features:
- Sprint 1: /.well-known/ucp, server.json, keyless X-Cleanroom-Sandbox rate-limited preview, Cache-Control: no-store
- Sprint 2: Hash-chained X-Swarm-Prev-Receipt -> Tool #23 x402_compliance_evidence_pack, Five-Attack x402 Security Auditor
- Sprint 3: Stripe/AP2 Fiat-to-Blind-Token Mint Bridge & /.well-known/erc-8004.json manifest
"""

from __future__ import annotations

import base64
import json
import secrets
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

from finance.ledger import SwarmLedger
from scripts.register_erc8004 import validate_erc8004_manifest
from server.audit_receipt import (
    AUDIT_RECEIPT_HEADER_NAME,
    PREV_RECEIPT_HEADER_NAME,
    verify_audit_receipt,
)
from server.blind_x402 import (
    BLIND_TOKEN_HEADER,
    client_blind_message,
    client_finalize_token,
    jwk_to_blind_public_numbers,
)
from server.main import create_app
from server.x402_middleware import X402Config, build_full_pricing_registry
from swarm.live_intel_tools import CANONICAL_BASE_MAINNET_USDC, run_audit_x402_endpoint


def _make_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fetch_client: httpx.AsyncClient | None = None):
    ledger = SwarmLedger(tmp_path / "ledger.db")
    monkeypatch.setenv("A2A_SIGNING_KEY_PATH", str(tmp_path / "a2a_es256.pem"))
    monkeypatch.setenv("BLIND_X402_KEY_PATH", str(tmp_path / "blind_rsa2048.pem"))
    monkeypatch.setenv("CLEANROOM_X25519_KEY_PATH", str(tmp_path / "cleanroom_x25519.pem"))
    cfg = X402Config(
        network="eip155:8453",
        asset=CANONICAL_BASE_MAINNET_USDC,
        pay_to="0xf3e5e55b49f7b00c7c40147208ceb49b8333fa6e",
        facilitator_url="https://facilitator.example.test",
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(
        ledger=ledger,
        x402_config=cfg,
        pricing_registry=build_full_pricing_registry(),
        fetch_client=fetch_client,
    )
    return app, ledger


def test_sprint1_ucp_erc8004_server_json_and_sandbox_trial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("X402_SANDBOX_DAILY_LIMIT", "2")
    monkeypatch.setenv("X402_SANDBOX_MAX_BODY_BYTES", "512")
    app, _ledger = _make_app(tmp_path, monkeypatch)

    # Verify Official MCP Registry server.json exists and is valid JSON
    srv_json = json.loads((Path(__file__).resolve().parents[1] / "server.json").read_text(encoding="utf-8"))
    assert srv_json["name"] == "com.ai-agentz/x402-extract-mcp"
    assert srv_json["remotes"][0]["url"] == "https://ai-agentz.com/mcp"

    with TestClient(app) as client:
        # 1. /.well-known/ucp
        r_ucp = client.get("/.well-known/ucp")
        assert r_ucp.status_code == 200
        ucp = r_ucp.json()["ucp"]
        assert ucp["catalogCount"] == 32
        assert any(s["sku"] == "x402_compliance_evidence_pack" for s in ucp["catalog"])
        assert any(h["id"] == "ap2_stripe_fiat_blind_mint" for h in ucp["paymentHandlers"])

        # 2. /.well-known/erc-8004.json
        r_erc = client.get("/.well-known/erc-8004.json")
        assert r_erc.status_code == 200
        erc_doc = r_erc.json()
        assert validate_erc8004_manifest(erc_doc) == []
        assert erc_doc["activeToolCount"] == 32

        # 3. 402 response includes Cache-Control: no-store, private (Five-Attack defense)
        r_402 = client.post("/api/v1/x402_cleanroom_pii_firewall", json={"text": "hello@acme.io"})
        assert r_402.status_code == 402
        assert "no-store" in (r_402.headers.get("cache-control") or "").lower()

        # 4. Keyless X-Cleanroom-Sandbox trial works for 2 calls & chains ES256 receipts!
        card = client.get("/.well-known/agent-card.json").json()
        r_sb1 = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"X-Cleanroom-Sandbox": "true"},
            json={"text": "Contact alice@corp.io"},
        )
        assert r_sb1.status_code == 200, r_sb1.text
        assert r_sb1.headers.get("x-cleanroom-sandbox") == "active"
        assert r_sb1.headers.get("x-cleanroom-sandbox-remaining") == "1"
        assert "no-store" in (r_sb1.headers.get("cache-control") or "").lower()
        assert "[REDACTED:EMAIL]" in r_sb1.json()["data"]["redacted_text"]
        sb_meta = r_sb1.json()["_meta"]["x402/sandbox"]
        assert sb_meta["active"] is True
        assert sb_meta["remaining_today"] == 1
        assert sb_meta["stripe_plans_url"].endswith("/api/v1/billing/plans")
        assert sb_meta["stripe_subscribe_url"].endswith("/api/v1/billing/subscribe")
        assert sb_meta["verify_receipt_url"].endswith("/verify")
        assert sb_meta["x402_price_atomic_usdc"] > 0
        assert sb_meta["sdks"]["python"] == "pip install ai-agentz-cleanroom"
        assert sb_meta["sdks"]["typescript"] == "npm install ai-agentz-cleanroom"
        rec1 = r_sb1.headers[AUDIT_RECEIPT_HEADER_NAME]
        ok1, c1, err1 = verify_audit_receipt(rec1, jwks=card["jwks"])
        assert ok1, err1
        assert c1["payment_scheme"] == "sandbox_trial"

        # 2nd sandbox call links via X-Swarm-Prev-Receipt
        r_sb2 = client.post(
            "/api/v1/x402_cleanroom_hipaa_phi_scrubber",
            headers={
                "X-Cleanroom-Sandbox": "true",
                PREV_RECEIPT_HEADER_NAME: rec1,
            },
            json={"clinical_text": "Patient: Jane Doe, SSN 123-45-6789"},
        )
        assert r_sb2.status_code == 200, r_sb2.text
        assert r_sb2.headers.get("x-cleanroom-sandbox-remaining") == "0"
        rec2 = r_sb2.headers[AUDIT_RECEIPT_HEADER_NAME]
        ok2, c2, err2 = verify_audit_receipt(rec2, jwks=card["jwks"])
        assert ok2, err2
        assert "prev_receipt_sha256" in c2

        # 3rd sandbox call exceeds daily quota (2) -> cleanly falls back to HTTP 402
        r_sb3 = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"X-Cleanroom-Sandbox": "true"},
            json={"text": "Quota exceeded"},
        )
        assert r_sb3.status_code == 402

        # Non-cleanroom tool cannot use sandbox -> HTTP 402
        r_non = client.post(
            "/api/v1/validate_json_schema",
            headers={"X-Cleanroom-Sandbox": "true"},
            json={"payload": {}, "json_schema": {"type": "object"}},
        )
        assert r_non.status_code == 402

        # Tool #23: Sandbox receipts verify signatures & hash-chain, but sandbox trials are NOT production compliance_ready!
        from swarm.cleanroom_tools import run_cleanroom_compliance_evidence_pack

        pack_sb = run_cleanroom_compliance_evidence_pack(
            receipts=[rec1, rec2],
            framework="combined",
            organization_id="acme-health-ai",
        )
        assert pack_sb.passed, pack_sb.verification.errors
        assert pack_sb.data["issuer_jwks_verified"] is True
        assert pack_sb.data["strictly_hash_chained"] is True
        assert pack_sb.data["valid_signature_count"] == 2
        assert pack_sb.data["compliance_ready"] is False
        assert any("sandbox:free_tier" in e for e in pack_sb.data["verification_errors"])

        # Reversing receipt order breaks the hash chain -> strictly_hash_chained is False
        broken = run_cleanroom_compliance_evidence_pack(
            receipts=[rec2, rec1],
            framework="eu_ai_act_art12",
        )
        assert broken.passed
        assert broken.data["strictly_hash_chained"] is False
        assert broken.data["compliance_ready"] is False


@pytest.mark.anyio
async def test_sprint2_five_attack_x402_security_auditor() -> None:
    good_env = {
        "x402Version": 2,
        "accepts": [
            {
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": CANONICAL_BASE_MAINNET_USDC,
                "payTo": "0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
                "amount": "1000",
                "maxTimeoutSeconds": 300,
            }
        ],
    }
    good_hdr = base64.b64encode(json.dumps(good_env).encode("utf-8")).decode("ascii")

    weak_env = {
        "x402Version": 2,
        "accepts": [
            {
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": CANONICAL_BASE_MAINNET_USDC,
                "payTo": "0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
                "amount": "1000",
            }
        ],
    }
    weak_hdr = base64.b64encode(json.dumps(weak_env).encode("utf-8")).decode("ascii")

    def _handler(request: httpx.Request) -> httpx.Response:
        if "hardened" in str(request.url):
            return httpx.Response(
                402,
                json=good_env,
                headers={
                    "PAYMENT-REQUIRED": good_hdr,
                    "Cache-Control": "no-store, private",
                    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Swarm-Audit-Receipt",
                },
            )
        return httpx.Response(402, json=weak_env, headers={"PAYMENT-REQUIRED": weak_hdr})

    def _fake_dns(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    from swarm.extractor import ExtractorConfig, StructuredExtractor

    ext = StructuredExtractor(config=ExtractorConfig(), dns_resolver=_fake_dns)
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as hc:
        r_good = await run_audit_x402_endpoint(
            url="https://hardened.example.com/api/v1/tool",
            extractor=ext,
            http_client=hc,
        )
        assert r_good.passed, r_good.verification.errors
        assert r_good.data["security_grade"] == "A+"
        assert r_good.data["security_score"] == 100
        assert r_good.data["five_attack_checks"]["cache_leakage_mitigated"] is True
        assert r_good.data["five_attack_checks"]["bounded_settlement_timeout"] is True

        r_weak = await run_audit_x402_endpoint(
            url="https://weak.example.com/api/v1/tool",
            extractor=ext,
            http_client=hc,
        )
        assert r_weak.passed
        assert r_weak.data["security_score"] < 80
        assert "missing_cache_control_no_store" in r_weak.data["risk_flags"]
        assert "unbounded_or_missing_timeout" in r_weak.data["risk_flags"]


def test_sprint3_stripe_fiat_to_blind_token_mint_and_replay_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _stripe_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/v1/checkout/sessions":
            return httpx.Response(
                200,
                json={
                    "id": "cs_test_a1b2c3d4e5f6",
                    "url": "https://checkout.stripe.com/c/pay/cs_test_a1b2c3d4e5f6",
                },
            )
        if request.method == "GET" and request.url.path == "/v1/checkout/sessions/cs_test_a1b2c3d4e5f6":
            return httpx.Response(
                200,
                json={
                    "id": "cs_test_a1b2c3d4e5f6",
                    "status": "complete",
                    "mode": "payment",
                    "currency": "usd",
                    "payment_status": "paid",
                    "amount_total": 100,
                    "metadata": {"bucket_id": "bucket_1"},
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    stripe_mock = httpx.AsyncClient(transport=httpx.MockTransport(_stripe_handler))
    app, ledger = _make_app(tmp_path, monkeypatch, fetch_client=stripe_mock)

    with TestClient(app) as client:
        # 1. Without STRIPE_SECRET_KEY -> clean 503 with crypto fallback
        monkeypatch.delenv("STRIPE_SECRET_KEY", raising=False)
        r_unconf = client.post("/api/v1/blind/mint/fiat-checkout", json={"bucket_id": "bucket_1"})
        assert r_unconf.status_code == 503
        assert r_unconf.json()["status"] == "stripe_key_not_configured"

        # 2. With STRIPE_SECRET_KEY -> creates Checkout session, redeems for valid blind token!
        monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_mock_key")
        r_co = client.post("/api/v1/blind/mint/fiat-checkout", json={"bucket_id": "bucket_1"})
        assert r_co.status_code == 200, r_co.text
        session_id = r_co.json()["session_id"]
        assert session_id == "cs_test_a1b2c3d4e5f6"

        # Blind 1 nonce locally using discovery JWK
        disc = client.get("/.well-known/blind-x402.json").json()
        assert disc["fiatMint"]["enabled"] is True
        pub_n, pub_e, kid = jwk_to_blind_public_numbers(disc["jwks"]["keys"][0])
        nonce = secrets.token_bytes(32)
        bm, inv_r = client_blind_message(nonce, pub_n=pub_n, pub_e=pub_e)
        bm_b64 = base64.urlsafe_b64encode(bm).rstrip(b"=").decode("ascii")

        r_red = client.post(
            "/api/v1/blind/mint/fiat-redeem",
            json={"session_id": session_id, "bucket_id": "bucket_1", "blinded_messages": [bm_b64]},
        )
        assert r_red.status_code == 200, r_red.text
        red_body = r_red.json()
        assert red_body["network"] == "fiat:stripe"
        assert red_body["token_count"] == 1

        # 3. Replay of same Stripe session_id is atomically rejected with 409 Conflict!
        r_dup = client.post(
            "/api/v1/blind/mint/fiat-redeem",
            json={"session_id": session_id, "bucket_id": "bucket_1", "blinded_messages": [bm_b64]},
        )
        assert r_dup.status_code == 409

        # 4. Unblind & spend the fiat-minted token on Cleanroom PII Firewall + verify production Evidence Pack!
        sig_b64 = red_body["blind_signatures"][0]
        sig_bytes = base64.urlsafe_b64decode(sig_b64 + "=" * ((4 - len(sig_b64) % 4) % 4))
        tok = client_finalize_token(
            msg=nonce, blind_sig=sig_bytes, inv_r=inv_r, pub_n=pub_n, pub_e=pub_e, kid=kid
        )
        r_spend = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={BLIND_TOKEN_HEADER: tok},
            json={"text": "Enterprise secret ceo@fortune500.com"},
        )
        assert r_spend.status_code == 200, r_spend.text
        assert "[REDACTED:EMAIL]" in r_spend.json()["data"]["redacted_text"]
        assert ledger.get_treasury_balances()["operating_reinvestment"] == 600_000

        # Settled production receipt produces compliance_ready=True & issuer_jwks_verified=True!
        from swarm.cleanroom_tools import run_cleanroom_compliance_evidence_pack

        prod_rec = r_spend.headers[AUDIT_RECEIPT_HEADER_NAME]
        prod_pack = run_cleanroom_compliance_evidence_pack(
            receipts=[prod_rec],
            framework="combined",
            organization_id="fortune500-ai",
        )
        assert prod_pack.passed, prod_pack.verification.errors
        assert prod_pack.data["compliance_ready"] is True
        assert prod_pack.data["issuer_jwks_verified"] is True
        assert all(c["status"] == "SATISFIED" for c in prod_pack.data["controls_mapped"])


def test_browser_js_rfc9474_blind_unblind_interop_with_python(tmp_path: Path) -> None:
    """Verify pure-JS RFC 9474 blind/unblind (with local pubE self-check) in /playground.js matches Python."""
    import subprocess
    from server.blind_x402 import (
        blind_public_key_to_jwk,
        issuer_blind_sign,
        load_or_create_blind_rsa_key,
        verify_blind_token,
    )
    from server.playground_assets import PLAYGROUND_JS

    priv, pub = load_or_create_blind_rsa_key(tmp_path / "js_interop_rsa.pem")
    jwk = blind_public_key_to_jwk(pub)
    js_path = tmp_path / "playground.cjs"
    js_path.write_text(PLAYGROUND_JS, encoding="utf-8")

    # Step 1: Blind 32-byte nonce in Node 22 using PLAYGROUND_JS
    blind_script = f"""
    const pg = require({json.dumps(str(js_path))});
    const jwk = {json.dumps(jwk)};
    (async () => {{
      const pubN = pg.bytesToBigInt(pg.b64urlToBytes(jwk.n));
      const pubE = pg.bytesToBigInt(pg.b64urlToBytes(jwk.e));
      const nonce = new Uint8Array(32);
      globalThis.crypto.getRandomValues(nonce);
      const {{ blindedBytes, invR }} = await pg.blindMessage(nonce, pubN, pubE);
      console.log(JSON.stringify({{
        nonce_b64: pg.bytesToB64url(nonce),
        blinded_b64: pg.bytesToB64url(blindedBytes),
        inv_r: invR.toString(10),
      }}));
    }})();
    """
    out1 = subprocess.check_output(["node", "-e", blind_script], text=True).strip()
    step1 = json.loads(out1)

    # Step 2: Blind-sign in Python issuer
    bm_s = step1["blinded_b64"]
    bm_bytes = base64.urlsafe_b64decode(bm_s + "=" * ((4 - len(bm_s) % 4) % 4))
    bsig_bytes = issuer_blind_sign(bm_bytes, priv)
    bsig_b64 = base64.urlsafe_b64encode(bsig_bytes).rstrip(b"=").decode("ascii")

    # Step 3: Unblind & self-verify token in Node 22 using PLAYGROUND_JS
    unblind_script = f"""
    const pg = require({json.dumps(str(js_path))});
    const jwk = {json.dumps(jwk)};
    (async () => {{
      const pubN = pg.bytesToBigInt(pg.b64urlToBytes(jwk.n));
      const pubE = pg.bytesToBigInt(pg.b64urlToBytes(jwk.e));
      const nonce = pg.b64urlToBytes({json.dumps(step1["nonce_b64"])});
      const bsig = pg.b64urlToBytes({json.dumps(bsig_b64)});
      const invR = BigInt({json.dumps(step1["inv_r"])});
      const tok = await pg.finalizeToken(nonce, bsig, invR, pubN, jwk.kid, pubE);
      console.log(tok);
    }})();
    """
    token = subprocess.check_output(["node", "-e", unblind_script], text=True).strip()

    # Step 4: Verify browser-minted token in Python server verifier!
    ok, kid, nullifier_hash, err = verify_blind_token(token, pub)
    assert ok, err
    assert kid == jwk["kid"]
    assert len(nullifier_hash) == 64


def test_triad_v21_adversarial_security_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Adversarial regressions for P0/P1/P2 Triad v2.1.0 security & UX fixes."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from server.agent_card import public_key_to_jwk
    from server.audit_receipt import build_audit_receipt_payload, sign_audit_receipt
    from swarm.cleanroom_tools import (
        run_cleanroom_compliance_evidence_pack,
        run_cleanroom_hipaa_phi_scrubber,
    )

    def _bad_stripe_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/cs_non_usd_123456"):
            return httpx.Response(
                200,
                json={
                    "id": "cs_non_usd_123456",
                    "status": "complete",
                    "mode": "payment",
                    "currency": "jpy",
                    "payment_status": "paid",
                    "amount_total": 100,
                    "metadata": {"bucket_id": "bucket_1"},
                },
            )
        if request.url.path.endswith("/cs_no_meta_123456"):
            return httpx.Response(
                200,
                json={
                    "id": "cs_no_meta_123456",
                    "status": "complete",
                    "mode": "payment",
                    "currency": "usd",
                    "payment_status": "paid",
                    "amount_total": 100,
                    "metadata": {},
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_mock_key")
    monkeypatch.setenv("X402_SANDBOX_DAILY_LIMIT", "1")
    stripe_mock = httpx.AsyncClient(transport=httpx.MockTransport(_bad_stripe_handler))
    app, _ledger = _make_app(tmp_path, monkeypatch, fetch_client=stripe_mock)

    with TestClient(app) as client:
        # 1. Cross-origin Stripe success_url / cancel_url hijack is rejected with 400
        r_hijack = client.post(
            "/api/v1/blind/mint/fiat-checkout",
            json={"bucket_id": "bucket_25", "success_url": "https://evil.tld/steal?sid={CHECKOUT_SESSION_ID}"},
        )
        assert r_hijack.status_code == 400
        assert "same origin" in r_hijack.json()["error"].lower()

        # 2. Non-USD currency & missing metadata.bucket_id in fiat-redeem are rejected
        disc = client.get("/.well-known/blind-x402.json").json()
        pub_n, pub_e, _kid = jwk_to_blind_public_numbers(disc["jwks"]["keys"][0])
        bm, _inv_r = client_blind_message(secrets.token_bytes(32), pub_n=pub_n, pub_e=pub_e)
        bm_b64 = base64.urlsafe_b64encode(bm).rstrip(b"=").decode("ascii")

        r_jpy = client.post(
            "/api/v1/blind/mint/fiat-redeem",
            json={"session_id": "cs_non_usd_123456", "bucket_id": "bucket_1", "blinded_messages": [bm_b64]},
        )
        assert r_jpy.status_code == 402
        assert "usd" in r_jpy.json()["error"].lower()

        r_nometa = client.post(
            "/api/v1/blind/mint/fiat-redeem",
            json={"session_id": "cs_no_meta_123456", "bucket_id": "bucket_1", "blinded_messages": [bm_b64]},
        )
        assert r_nometa.status_code == 400
        assert "metadata.bucket_id" in r_nometa.json()["error"]

        # 3. GET discovery on /api/v1/blind/mint and /fiat-checkout returns 200 JSON (no 404)
        for path in ("/api/v1/blind/mint", "/api/v1/blind/mint/fiat-checkout", "/api/v1/blind/mint/fiat-redeem"):
            r_get = client.get(path)
            assert r_get.status_code == 200, path
            assert r_get.json()["protocol"] == "blind-x402"

        # 4. Rogue caller-supplied JWKS & duplicated receipts cannot mint compliance_ready=True
        rogue_priv = ec.generate_private_key(ec.SECP256R1())
        rogue_jwk = public_key_to_jwk(rogue_priv.public_key(), key_id="rogue-kid")
        fake_rec = sign_audit_receipt(
            build_audit_receipt_payload(
                tool="x402_cleanroom_hipaa_phi_scrubber",
                network="eip155:8453",
                payment_scheme="exact",
                schema_sha256="0" * 64,
                input_sha256="1" * 64,
                output_sha256="2" * 64,
                policy_verdict="PASS",
                zero_retention=True,
                tx_hash="0xabc",
            ),
            rogue_priv,
            key_id="rogue-kid",
        )
        laundered = run_cleanroom_compliance_evidence_pack(
            receipts=[fake_rec, fake_rec],
            framework="combined",
            jwks={"keys": [rogue_jwk]},
        )
        assert laundered.passed
        assert laundered.data["issuer_jwks_verified"] is False
        assert laundered.data["compliance_ready"] is False
        assert laundered.data["strictly_hash_chained"] is False
        assert all(c["status"] == "FAILED" for c in laundered.data["controls_mapped"])

        # 5. Sandbox IPv6 /64 rotation within same /48 shares daily quota + non-ASCII prev receipt never crashes
        from server.audit_receipt import compute_receipt_chain_digest
        from server.x402_middleware import X402PaymentMiddleware

        assert len(compute_receipt_chain_digest("bad.nonascii.\u2603")) == 64
        assert (
            X402PaymentMiddleware._extract_prev_receipt_sha256(
                {"headers": [(b"x-swarm-prev-receipt", b"bad.nonascii.\xff")]}
            )
            is None
        )
        r_v6_a = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={
                "X-Cleanroom-Sandbox": "true",
                "X-Real-IP": "2001:db8:abcd:0001::1",
            },
            json={"text": "Email test@acme.io"},
        )
        assert r_v6_a.status_code == 200
        assert AUDIT_RECEIPT_HEADER_NAME in r_v6_a.headers

        r_v6_b = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={
                "X-Cleanroom-Sandbox": "true",
                "X-Real-IP": "2001:db8:abcd:ffff::99",
            },
            json={"text": "Email test2@acme.io"},
        )
        assert r_v6_b.status_code == 402

        # 6. REST 422 response carries Cache-Control: no-store, private
        r_422 = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"X-Cleanroom-Sandbox": "true", "X-Real-IP": "198.51.100.77"},
            json={"wrong_field": "missing text"},
        )
        assert r_422.status_code == 422
        assert "no-store" in (r_422.headers.get("cache-control") or "").lower()
        assert AUDIT_RECEIPT_HEADER_NAME not in r_422.headers

        # 7. HIPAA Safe Harbor aggregates ages >89 to 90+
        hipaa = run_cleanroom_hipaa_phi_scrubber(
            clinical_text="Patient age 94 (also noted as 92-year-old male) admitted."
        )
        assert hipaa.passed
        assert "94" not in hipaa.data["deidentified_text"]
        assert "92" not in hipaa.data["deidentified_text"]
        assert "90+" in hipaa.data["deidentified_text"]


def test_triad_v211_reliability_security_and_conversion_upgrades(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Patches #1-#5 from Triad v2.1.1 Turbo critique (NameError fixes, crypto, 402 hints, discovery, SDK)."""
    import asyncio
    import sys

    sdk_py_dir = str(Path(__file__).resolve().parents[1] / "sdk" / "python")
    if sdk_py_dir not in sys.path:
        sys.path.insert(0, sdk_py_dir)
    from ai_agentz_cleanroom import CleanroomGuard
    from server.audit_receipt import verify_audit_receipt
    from swarm.sentinel_24x7 import Sentinel24x7

    def _stripe_missing_status(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/cs_missing_status_123"):
            return httpx.Response(
                200,
                json={
                    "id": "cs_missing_status_123",
                    "currency": "usd",
                    "payment_status": "paid",
                    "amount_total": 100,
                    "metadata": {"bucket_id": "bucket_1"},
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_mock_key")
    monkeypatch.setenv("COLAB_SENTINEL_TOKEN", "colab_test_secret_token_1234567890")
    monkeypatch.setattr(Sentinel24x7, "_try_send_alert_email", lambda self, urgent, scan_summary=None: {"sent": True})

    stripe_mock = httpx.AsyncClient(transport=httpx.MockTransport(_stripe_missing_status))
    app, ledger = _make_app(tmp_path, monkeypatch, fetch_client=stripe_mock)

    with TestClient(app) as client:
        # 1a. Patch #1 (missing import time): Urgent Colab CRITICAL alert with send_email=True succeeds (201, no 500)
        r_colab = client.post(
            "/api/operator/sentinel/ingest",
            headers={"Authorization": "Bearer colab_test_secret_token_1234567890"},
            json={
                "send_email": True,
                "heartbeat": {"runtime_tier": "colab-cpu", "external_latency_ms": "not_a_float", "checks_completed": 1},
                "events": [
                    {
                        "fingerprint": "colab_test_urgent_1",
                        "kind": "PROBLEM",
                        "severity": "CRITICAL",
                        "title": "Test Urgent Alert",
                        "evidence": "Testing time.monotonic import & email throttle",
                    }
                ],
            },
        )
        assert r_colab.status_code == 201, r_colab.text
        assert r_colab.json()["accepted"] is True

        # 1b. Patch #1 (missing import asyncio): demand signal persists in non-pytest async branch
        mw = app
        monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)

        async def _run_prod_branch() -> None:
            await mw._record_demand_signal_safe(
                {"headers": [(b"user-agent", b"real-agent/1.0")], "client": ("203.0.113.55", 12345)},
                "rest_402_challenge",
                "x402_cleanroom_pii_firewall",
            )
            if mw._bg_tasks:
                await asyncio.gather(*list(mw._bg_tasks))

        asyncio.run(_run_prod_branch())
        sigs = ledger.list_demand_signals(limit=10)
        assert any(s.channel == "rest_402_challenge" and s.target_name == "x402_cleanroom_pii_firewall" for s in sigs)

        # 2. Patch #2: Stripe fiat-redeem fails closed on missing status/mode; malformed JWK never throws ValueError
        disc = client.get("/.well-known/blind-x402.json").json()
        pub_n, pub_e, _kid = jwk_to_blind_public_numbers(disc["jwks"]["keys"][0])
        bm, _inv = client_blind_message(secrets.token_bytes(32), pub_n=pub_n, pub_e=pub_e)
        bm_b64 = base64.urlsafe_b64encode(bm).rstrip(b"=").decode("ascii")
        r_miss = client.post(
            "/api/v1/blind/mint/fiat-redeem",
            json={"session_id": "cs_missing_status_123", "bucket_id": "bucket_1", "blinded_messages": [bm_b64]},
        )
        assert r_miss.status_code == 402
        assert "not complete" in r_miss.json()["error"].lower()

        bad_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "ES256", "typ": "x402-audit+jwt", "jcs": "RFC8785"}).encode()).rstrip(b"=").decode()
        bad_pay = base64.urlsafe_b64encode(json.dumps({"a": 1}, separators=(",", ":")).encode()).rstrip(b"=").decode()
        ok_nokid, _, msg_nokid = verify_audit_receipt(f"{bad_hdr}.{bad_pay}.AAAA", jwks={"keys": [{"kty": "RSA"}]})
        assert ok_nokid is False and "kid" in msg_nokid.lower()

        bad_jwk_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "ES256", "kid": "k1", "typ": "x402-audit+jwt", "jcs": "RFC8785"}).encode()).rstrip(b"=").decode()
        ok_badjwk, _, msg_badjwk = verify_audit_receipt(
            f"{bad_jwk_hdr}.{bad_pay}.AAAA",
            public_jwk={"kty": "EC", "crv": "P-256", "x": "!!!", "y": "!!!"},
        )
        assert ok_badjwk is False and "invalid" in msg_badjwk.lower()

        # 3. Patch #3: Cleanroom 402 includes extensions.cleanroomAccess + onboarding error text + Tool #23 5 tags
        r_402 = client.post("/api/v1/x402_cleanroom_pii_firewall", json={"text": "hello@acme.io"})
        assert r_402.status_code == 402
        body_402 = r_402.json()
        assert "X-Cleanroom-Sandbox: true" in body_402["error"]
        ca = body_402["extensions"]["cleanroomAccess"]
        assert ca["freeSandbox"]["header"] == "X-Cleanroom-Sandbox: true"
        assert ca["blindX402"]["packsUsd"] == [1, 5, 25]

        ev_spec = build_full_pricing_registry().get_active("x402_compliance_evidence_pack")
        assert ev_spec is not None
        assert "compliance" in ev_spec.tags and "audit" in ev_spec.tags and len(ev_spec.tags) <= 5

        # 4. Patch #4: /llms.txt, /openapi.json, /.well-known/mcp.json, /.well-known/paycheck.json upgraded
        llms = client.get("/llms.txt").text
        assert "X-Cleanroom-Sandbox: true" in llms
        assert llms.index("x402_cleanroom_pii_firewall") < llms.index("validate_json_schema")

        oas = client.get("/openapi.json").json()
        assert oas["info"]["version"] == "2.5.1"
        assert "/api/v1/blind/mint/fiat-checkout" in oas["paths"]
        pii_params = {p["name"] for p in oas["paths"]["/api/v1/x402_cleanroom_pii_firewall"]["post"]["parameters"]}
        assert {"X-Blind-x402-Token", "X-Cleanroom-Sandbox", "X-Swarm-Prev-Receipt"}.issubset(pii_params)

        mcp_card = client.get("/.well-known/mcp.json").json()
        assert mcp_card["version"] == "2.5.1"
        assert "32 x402 v2" in mcp_card["description"]

        paycheck = client.get("/.well-known/paycheck.json").json()
        assert "/api/v1/x402_cleanroom_pii_firewall" in paycheck["tests"]
        assert "/api/v1/x402_private_financial_guardrail" in paycheck["tests"]

        # 5. Patch #5: Landing page has Cleanroom first + Financial Guardrail tab + inline CTA; SDK loads token file
        home = client.get("/").text
        assert 'data-cleanroom-tool="x402_private_financial_guardrail"' in home
        assert 'id="pg-upgrade-cta"' in home
        assert home.index("POST /api/v1/x402_cleanroom_pii_firewall") < home.index("POST /api/v1/validate_json_schema")

        tok_file = tmp_path / "ai-agentz-blind-tokens-bucket_1.json"
        tok_file.write_text(
            json.dumps({"issuer": "https://ai-agentz.com", "tokens": ["bx402_v1_rsa_tok1", "bx402_v1_rsa_tok2"]}),
            encoding="utf-8",
        )
        guard = CleanroomGuard.from_token_file(tok_file)
        assert guard.mode == "blind"
        assert guard.base_url == "https://ai-agentz.com"
        assert guard.remaining_blind_tokens == ["bx402_v1_rsa_tok1", "bx402_v1_rsa_tok2"]
        guard.close()


def test_sprint1_v212_redenomination_stripe_webhook_self_describing_and_sdk_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Sprint #1 v2.1.2: $0.010 pricing, Stripe webhook HMAC + order lifecycle, self-describing schemas, and SDK persistence + auto-retry."""
    import base64
    import hashlib
    import hmac
    import secrets
    import sys
    import time

    from server.blind_x402 import (
        BLIND_BUCKETS,
        BLIND_DENOMINATION_ATOMIC_USDC,
        client_blind_message,
        client_finalize_token,
        jwk_to_blind_public_numbers,
    )
    from server.encrypted_payload import ENCRYPTED_PAYLOAD_MIN_ATOMIC_USDC

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))
    from ai_agentz_cleanroom import CleanroomGuard

    # 1. Verify $0.010 re-denomination across Blind-x402, encrypted floor, and all 6 Cleanroom tools
    assert BLIND_DENOMINATION_ATOMIC_USDC == 10_000
    assert ENCRYPTED_PAYLOAD_MIN_ATOMIC_USDC == 10_000
    assert BLIND_BUCKETS["bucket_1"].token_count == 100
    assert BLIND_BUCKETS["bucket_5"].token_count == 500
    assert BLIND_BUCKETS["bucket_25"].token_count == 2_500

    reg = build_full_pricing_registry()
    for tool in (
        "x402_cleanroom_pii_firewall",
        "x402_private_financial_guardrail",
        "x402_cleanroom_hipaa_phi_scrubber",
        "x402_cleanroom_secret_scanner",
        "x402_cleanroom_contract_risk_audit",
        "x402_compliance_evidence_pack",
    ):
        spec = reg.get_active(tool)
        assert spec is not None and spec.price_atomic_usdc == 10_000

    ledger = SwarmLedger(tmp_path / "ledger_v212.db")
    monkeypatch.setenv("A2A_SIGNING_KEY_PATH", str(tmp_path / "a2a_v212.pem"))
    monkeypatch.setenv("BLIND_X402_KEY_PATH", str(tmp_path / "blind_v212.pem"))
    monkeypatch.setenv("CLEANROOM_X25519_KEY_PATH", str(tmp_path / "x25519_v212.pem"))
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_v212")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_v212_test_secret")

    def _stripe_handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/checkout/sessions":
            return httpx.Response(
                200,
                json={"id": "cs_live_v212order0001", "url": "https://checkout.stripe.com/pay/cs_live_v212order0001"},
            )
        if req.method == "GET" and req.url.path == "/v1/checkout/sessions/cs_live_v212order0001":
            return httpx.Response(
                200,
                json={
                    "id": "cs_live_v212order0001",
                    "mode": "payment",
                    "status": "complete",
                    "payment_status": "paid",
                    "currency": "usd",
                    "amount_total": 100,
                    "metadata": {"bucket_id": "bucket_1", "token_count": "100"},
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_stripe_handler))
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
        pricing_registry=reg,
        fetch_client=mock_http,
    )

    with TestClient(app) as client:
        # 2. Self-describing Blind-mint GET endpoints, 400 hints, OpenAPI 3.1 requestBody, and /llms.txt install
        for path in ("/api/v1/blind/mint", "/api/v1/blind/mint/fiat-checkout", "/api/v1/blind/mint/fiat-redeem"):
            info = client.get(path).json()
            assert info["denomination_atomic_usdc"] == 10_000
            assert "request_schema" in info and "example_request" in info and len(info["workflow_steps"]) >= 3

        r_bad_checkout = client.post("/api/v1/blind/mint/fiat-checkout", json={})
        assert r_bad_checkout.status_code == 400
        assert r_bad_checkout.json()["example_request"] == {"bucket_id": "bucket_1"}

        oas = client.get("/openapi.json").json()
        for path in ("/api/v1/blind/mint", "/api/v1/blind/mint/fiat-checkout", "/api/v1/blind/mint/fiat-redeem"):
            assert "requestBody" in oas["paths"][path]["post"]
            assert "example" in oas["paths"][path]["post"]["requestBody"]["content"]["application/json"]

        llms = client.get("/llms.txt").text
        assert "pip install ai-agentz-cleanroom" in llms
        assert "npm install ai-agentz-cleanroom" in llms
        assert "100 tokens" in llms and "500 tokens" in llms and "2,500 tokens" in llms

        home = client.get("/").text
        assert 'id="fiat-recover-session"' in home
        assert 'id="fiat-redeem-curl"' in home
        assert "100 Blind-x402 tokens" in home

        # 3. Stripe Checkout creation records 'created' order in fiat_stripe_orders
        r_co = client.post("/api/v1/blind/mint/fiat-checkout", json={"bucket_id": "bucket_1"})
        assert r_co.status_code == 200
        assert r_co.json()["token_count"] == 100
        order_created = ledger.get_stripe_order("cs_live_v212order0001")
        assert order_created is not None and order_created["status"] == "created"

        # 4. Stripe Webhook HMAC-SHA256 verification (bad sig -> 400, stale ts -> 400, valid -> 200 & 'paid')
        wh_payload = json.dumps(
            {
                "id": "evt_v212_001",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": "cs_live_v212order0001",
                        "mode": "payment",
                        "payment_status": "paid",
                        "amount_total": 100,
                        "payment_intent": "pi_v212_001",
                        "metadata": {"bucket_id": "bucket_1"},
                    }
                },
            },
            separators=(",", ":"),
        ).encode("utf-8")

        r_wh_bad = client.post("/api/v1/stripe/webhook", content=wh_payload, headers={"Stripe-Signature": "t=123,v1=deadbeef"})
        assert r_wh_bad.status_code == 400

        stale_ts = int(time.time()) - 900
        stale_sig = hmac.new(b"whsec_v212_test_secret", f"{stale_ts}.".encode("ascii") + wh_payload, hashlib.sha256).hexdigest()
        r_wh_stale = client.post("/api/v1/stripe/webhook", content=wh_payload, headers={"Stripe-Signature": f"t={stale_ts},v1={stale_sig}"})
        assert r_wh_stale.status_code == 400

        now_ts = int(time.time())
        good_sig = hmac.new(b"whsec_v212_test_secret", f"{now_ts}.".encode("ascii") + wh_payload, hashlib.sha256).hexdigest()
        r_wh_ok = client.post(
            "/api/v1/stripe/webhook",
            content=wh_payload,
            headers={"Stripe-Signature": f"t={now_ts},v1={good_sig}"},
        )
        assert r_wh_ok.status_code == 200
        assert r_wh_ok.json()["handled"] is True
        order_paid = ledger.get_stripe_order("cs_live_v212order0001")
        assert order_paid is not None and order_paid["status"] == "paid"
        assert len(ledger.list_unredeemed_paid_stripe_orders()) == 1

        # 5. Wrong bucket_id on fiat-redeem returns expected_bucket_id hint; right bucket_id mints 3 tokens & marks redeemed
        disc = client.get("/.well-known/blind-x402.json").json()
        pub_n, pub_e, kid = jwk_to_blind_public_numbers(disc["jwks"]["keys"][0])
        nonces = [secrets.token_bytes(32) for _ in range(3)]
        blinded_states = [client_blind_message(n, pub_n=pub_n, pub_e=pub_e) for n in nonces]
        blinded_b64 = [base64.urlsafe_b64encode(bm).rstrip(b"=").decode("ascii") for bm, _ in blinded_states]

        r_wrong_bucket = client.post(
            "/api/v1/blind/mint/fiat-redeem",
            json={"session_id": "cs_live_v212order0001", "bucket_id": "bucket_5", "blinded_messages": blinded_b64},
        )
        assert r_wrong_bucket.status_code == 400
        assert r_wrong_bucket.json()["expected_bucket_id"] == "bucket_1"

        r_redeem = client.post(
            "/api/v1/blind/mint/fiat-redeem",
            json={"session_id": "cs_live_v212order0001", "bucket_id": "bucket_1", "blinded_messages": blinded_b64},
        )
        assert r_redeem.status_code == 200, r_redeem.text
        sigs = r_redeem.json()["blind_signatures"]
        assert r_redeem.json()["denomination_atomic_usdc"] == 10_000
        assert ledger.get_stripe_order("cs_live_v212order0001")["status"] == "redeemed"
        assert ledger.list_unredeemed_paid_stripe_orders() == []

        minted_tokens = [
            client_finalize_token(
                msg=nonces[i],
                blind_sig=base64.urlsafe_b64decode(sigs[i] + "=" * ((4 - len(sigs[i]) % 4) % 4)),
                inv_r=blinded_states[i][1],
                pub_n=pub_n,
                pub_e=pub_e,
                kid=kid,
            )
            for i in range(3)
        ]

        # 6. Python SDK from_token_file(persist_on_consume=True) persists to disk & auto-skips burned head token!
        # Pre-burn token #0 directly so the SDK starts with [burned_tok0, fresh_tok1, fresh_tok2]
        r_preburn = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"X-Blind-x402-Token": minted_tokens[0]},
            json={"text": "Contact alice@example.com"},
        )
        assert r_preburn.status_code == 200

        tok_file = tmp_path / "ai-agentz-blind-tokens-bucket_1.json"
        tok_file.write_text(
            json.dumps(
                {
                    "issuer": "https://ai-agentz.com",
                    "bucket_id": "bucket_1",
                    "denomination_usd": "0.0100",
                    "token_count": 3,
                    "tokens": minted_tokens,
                }
            ),
            encoding="utf-8",
        )
        guard = CleanroomGuard.from_token_file(
            tok_file,
            base_url="http://testserver",
            encrypt=True,
            persist_on_consume=True,
            http_client=client,
        )
        # First call hits burned token #0 -> auto-skips & retries with token #1 -> 200 PASS encrypted at $0.010!
        res = guard.scrub_pii("Email bob@acme.io SSN 123-45-6789")
        assert res.verified is True
        assert res.encrypted is True
        assert res.receipt_verified is True
        assert "[REDACTED:SSN]" in res.data["redacted_text"]
        assert guard.remaining_blind_tokens == [minted_tokens[2]]

        persisted = json.loads(tok_file.read_text(encoding="utf-8"))
        assert persisted["bucket_id"] == "bucket_1"
        assert persisted["token_count"] == 1
        assert persisted["tokens"] == [minted_tokens[2]]
        guard.close()


def test_sprint2_v220_b2b_stripe_subscriptions_and_api_credit_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Sprint #2 v2.2.0: $19/$79 Stripe subscriptions, hashed agz_live_ API keys, Zero-Debit-on-Failure, XChaCha20 E2E, Evidence Pack acceptance, Billing Portal, and webhooks."""
    import hashlib
    import hmac
    import sys
    import time

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))
    from ai_agentz_cleanroom import CleanroomGuard

    ledger = SwarmLedger(tmp_path / "ledger_v220.db")
    monkeypatch.setenv("A2A_SIGNING_KEY_PATH", str(tmp_path / "a2a_v220.pem"))
    monkeypatch.setenv("BLIND_X402_KEY_PATH", str(tmp_path / "blind_v220.pem"))
    monkeypatch.setenv("CLEANROOM_X25519_KEY_PATH", str(tmp_path / "x25519_v220.pem"))
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_v220")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_v220_test_secret")

    def _stripe_handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/checkout/sessions":
            return httpx.Response(
                200,
                json={"id": "cs_live_sub_v220_0001", "url": "https://checkout.stripe.com/pay/cs_live_sub_v220_0001"},
            )
        if req.method == "GET" and req.url.path == "/v1/checkout/sessions/cs_live_sub_v220_0001":
            return httpx.Response(
                200,
                json={
                    "id": "cs_live_sub_v220_0001",
                    "mode": "subscription",
                    "status": "complete",
                    "payment_status": "paid",
                    "customer": "cus_v220_0001",
                    "subscription": "sub_v220_0001",
                    "customer_details": {"email": "cto@enterprise.example"},
                    "metadata": {"plan_id": "starter_monthly", "monthly_credits": "5000"},
                },
            )
        if req.method == "GET" and req.url.path == "/v1/checkout/sessions/cs_live_unpaid_0002":
            return httpx.Response(
                200,
                json={
                    "id": "cs_live_unpaid_0002",
                    "mode": "subscription",
                    "status": "open",
                    "payment_status": "unpaid",
                    "metadata": {"plan_id": "starter_monthly"},
                },
            )
        if req.method == "POST" and req.url.path == "/v1/billing_portal/sessions":
            return httpx.Response(200, json={"url": "https://billing.stripe.com/session/bps_v220_0001"})
        return httpx.Response(404, json={"error": "not found"})

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_stripe_handler))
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
        fetch_client=mock_http,
    )

    with TestClient(app) as client:
        # 1. Discover subscription plans + landing page B2B cards
        plans_resp = client.get("/api/v1/billing/plans").json()
        plan_ids = {p["plan_id"]: p for p in plans_resp["plans"]}
        assert plan_ids["starter_monthly"]["price_usd_cents"] == 1900
        assert plan_ids["starter_monthly"]["monthly_credits"] == 5000
        assert plan_ids["team_monthly"]["price_usd_cents"] == 7900
        assert plan_ids["team_monthly"]["monthly_credits"] == 25000
        assert plan_ids["agency_monthly"]["price_usd_cents"] == 34900
        assert plan_ids["agency_monthly"]["monthly_credits"] == 125000

        home = client.get("/").text
        assert 'id="b2b-subscriptions"' in home
        assert 'data-stripe-plan="starter_monthly"' in home
        assert 'id="sub-claim-banner"' in home

        # 2. Subscribe endpoint validates same-origin redirect URLs & creates Checkout session
        r_bad_origin = client.post(
            "/api/v1/billing/subscribe",
            json={"plan_id": "starter_monthly", "success_url": "https://evil.example/steal"},
        )
        assert r_bad_origin.status_code == 400

        r_sub = client.post("/api/v1/billing/subscribe", json={"plan_id": "starter_monthly"})
        assert r_sub.status_code == 200
        assert r_sub.json()["session_id"] == "cs_live_sub_v220_0001"
        assert r_sub.json()["monthly_credits"] == 5000

        r_agency = client.post("/api/v1/billing/subscribe", json={"plan_id": "agency_monthly"})
        assert r_agency.status_code == 200
        assert r_agency.json()["monthly_credits"] == 125000

        # 3. Unpaid session refused (402); paid session issues one-time agz_live_ key; replay returns 409!
        r_unpaid = client.post("/api/v1/billing/claim-key", json={"session_id": "cs_live_unpaid_0002"})
        assert r_unpaid.status_code == 402

        r_claim = client.post("/api/v1/billing/claim-key", json={"session_id": "cs_live_sub_v220_0001"})
        assert r_claim.status_code == 200, r_claim.text
        claim_data = r_claim.json()
        raw_api_key = claim_data["api_key"]
        assert raw_api_key.startswith("agz_live_")
        assert claim_data["credits_remaining"] == 5000

        r_replay = client.post("/api/v1/billing/claim-key", json={"session_id": "cs_live_sub_v220_0001"})
        assert r_replay.status_code == 409

        # Verify raw API key is NOT stored in SQLite (only SHA-256 hash)
        stored_row = ledger.get_api_credit_key_by_hash(hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest())
        assert stored_row is not None
        assert raw_api_key not in json.dumps(stored_row)

        # 4. Authenticated usage & Billing Portal endpoints
        assert client.get("/api/v1/billing/usage").status_code == 401
        assert client.get("/api/v1/billing/usage", headers={"Authorization": "Bearer agz_live_invalid_000000000000"}).status_code == 401

        r_usage = client.get("/api/v1/billing/usage", headers={"Authorization": f"Bearer {raw_api_key}"})
        assert r_usage.status_code == 200
        assert r_usage.json()["credits_remaining"] == 5000

        r_portal_bad = client.post(
            "/api/v1/billing/portal",
            headers={"Authorization": f"Bearer {raw_api_key}"},
            json={"return_url": "https://evil.example/"},
        )
        assert r_portal_bad.status_code == 400

        r_portal = client.post("/api/v1/billing/portal", headers={"Authorization": f"Bearer {raw_api_key}"})
        assert r_portal.status_code == 200
        assert r_portal.json()["portal_url"] == "https://billing.stripe.com/session/bps_v220_0001"

        # 5. Python SDK auto-detects mode="api_key", runs encrypted Cleanroom call, chains ES256 receipt -> Tool #23 Evidence Pack!
        guard = CleanroomGuard(base_url="http://testserver", api_key=raw_api_key, encrypt=True, http_client=client)
        assert guard.mode == "api_key"
        r1 = guard.scrub_pii("Patient alice@acme.io SSN 123-45-6789")
        assert r1.verified is True
        assert r1.encrypted is True
        assert r1.receipt_verified is True
        assert r1.receipt_claims is not None and r1.receipt_claims["payment_scheme"] == "api_key_subscription"
        assert guard.credits_remaining == 4999

        # Zero-Debit-on-Failure: 422 validation failure must NOT decrement credits!
        r_fail = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"Authorization": f"Bearer {raw_api_key}"},
            json={"text": ""},
        )
        assert r_fail.status_code == 422
        assert "no-store" in (r_fail.headers.get("cache-control") or "").lower()
        assert client.get("/api/v1/billing/usage", headers={"Authorization": f"Bearer {raw_api_key}"}).json()["credits_remaining"] == 4999

        # Compile Evidence Pack (Tool #23) from api_key_subscription receipt -> compliance_ready == True!
        ev = guard.build_evidence_pack(framework="eu_ai_act_art12")
        assert ev.verified is True
        assert ev.data["compliance_ready"] is True
        assert len(ev.data["chain_root_sha256"]) == 64
        assert guard.credits_remaining == 4998
        guard.close()

        # 6. Stripe Webhook lifecycle: invoice.payment_failed -> past_due (402); invoice.paid -> refill 5000 (200); subscription.deleted -> canceled (402)
        def _post_wh(evt: dict) -> httpx.Response:
            raw = json.dumps(evt, separators=(",", ":")).encode("utf-8")
            ts = int(time.time())
            sig = hmac.new(b"whsec_v220_test_secret", f"{ts}.".encode("ascii") + raw, hashlib.sha256).hexdigest()
            return client.post("/api/v1/stripe/webhook", content=raw, headers={"Stripe-Signature": f"t={ts},v1={sig}"})

        assert _post_wh({"id": "evt_pf", "type": "invoice.payment_failed", "data": {"object": {"subscription": "sub_v220_0001"}}}).status_code == 200
        assert client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"Authorization": f"Bearer {raw_api_key}"},
            json={"text": "hello@acme.io"},
        ).status_code == 402

        assert _post_wh(
            {
                "id": "evt_ren",
                "type": "invoice.paid",
                "data": {
                    "object": {
                        "id": "in_v220_ren_01",
                        "subscription": "sub_v220_0001",
                        "billing_reason": "subscription_cycle",
                        "amount_paid": 1900,
                    }
                },
            }
        ).status_code == 200
        assert client.get("/api/v1/billing/usage", headers={"Authorization": f"Bearer {raw_api_key}"}).json()["credits_remaining"] == 5000

        assert _post_wh({"id": "evt_del", "type": "customer.subscription.deleted", "data": {"object": {"id": "sub_v220_0001"}}}).status_code == 200
        assert client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"Authorization": f"Bearer {raw_api_key}"},
            json={"text": "hello@acme.io"},
        ).status_code == 402


def test_v242_stripe_webhook_hardening_disputes_and_b2b_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify v2.4.2 webhook metadata priority, USD/month guard, dispute/refund revocation, host-aware plans, and /health B2B telemetry."""
    import hashlib
    import hmac
    import time

    from server.billing import generate_api_key

    ledger = SwarmLedger(tmp_path / "ledger_v242_wh.db")
    monkeypatch.setenv("A2A_SIGNING_KEY_PATH", str(tmp_path / "a2a_v242.pem"))
    monkeypatch.setenv("BLIND_X402_KEY_PATH", str(tmp_path / "blind_v242.pem"))
    monkeypatch.setenv("CLEANROOM_X25519_KEY_PATH", str(tmp_path / "x25519_v242.pem"))
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_v242")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_v242_test_secret")

    captured_form: dict[str, str] = {}

    def _stripe_handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/checkout/sessions":
            from urllib.parse import parse_qsl
            captured_form.clear()
            captured_form.update(dict(parse_qsl(req.content.decode("utf-8"))))
            return httpx.Response(
                200,
                json={"id": "cs_live_v242_agency", "url": "https://checkout.stripe.com/pay/cs_live_v242_agency"},
            )
        return httpx.Response(404, json={"error": "not found"})

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_stripe_handler))
    x402_cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0xf3e5e55b49f7b00c7c40147208ceb49b8333fa6e",
        facilitator_url="https://facilitator.example.test",
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(ledger=ledger, x402_config=x402_cfg, fetch_client=mock_http)

    def _post_wh(client: TestClient, event_dict: dict[str, Any]):
        payload_bytes = json.dumps(event_dict).encode("utf-8")
        ts = str(int(time.time()))
        sig = hmac.new(b"whsec_v242_test_secret", f"{ts}.".encode("utf-8") + payload_bytes, hashlib.sha256).hexdigest()
        return client.post(
            "/api/v1/stripe/webhook",
            content=payload_bytes,
            headers={"Stripe-Signature": f"t={ts},v1={sig}", "Content-Type": "application/json"},
        )

    raw_k1, hash_k1, pref_k1 = generate_api_key()
    ledger.provision_api_credit_key(
        key_hash=hash_k1,
        key_prefix=pref_k1,
        plan_id="starter_monthly",
        monthly_allowance=2500,  # Simulate grandfathered $19/2,500 subscriber
        stripe_checkout_session_id="cs_live_grandfathered_1",
        stripe_customer_id="cus_wh_1",
        stripe_subscription_id="sub_wh_1",
    )

    raw_k2, hash_k2, pref_k2 = generate_api_key()
    ledger.provision_api_credit_key(
        key_hash=hash_k2,
        key_prefix=pref_k2,
        plan_id="team_monthly",
        monthly_allowance=25000,
        stripe_checkout_session_id="cs_live_dispute_2",
        stripe_customer_id="cus_wh_2",
        stripe_subscription_id="sub_wh_2",
    )

    with TestClient(app) as client:
        # 1. Host-aware /api/v1/billing/plans and subscribe brand_host metadata on mcpmultitool.com
        r_plans = client.get("/api/v1/billing/plans", headers={"Host": "mcpmultitool.com"})
        assert r_plans.status_code == 200
        assert r_plans.json()["endpoints"]["subscribe"] == "https://mcpmultitool.com/api/v1/billing/subscribe"

        r_sub = client.post(
            "/api/v1/billing/subscribe",
            headers={"Host": "mcpmultitool.com"},
            json={"plan_id": "agency_monthly"},
        )
        assert r_sub.status_code == 200
        assert captured_form["subscription_data[metadata][brand_host]"] == "mcpmultitool.com"
        assert captured_form["line_items[0][price_data][product_data][name]"].startswith("mcpmultitool.com ")

        # 2. Grandfathered metadata.monthly_credits preserved when non-USD currency tries to collide
        r_gf = _post_wh(
            client,
            {
                "id": "evt_gf_1",
                "type": "customer.subscription.updated",
                "data": {
                    "object": {
                        "id": "sub_wh_1",
                        "status": "active",
                        "metadata": {"plan_id": "starter_monthly", "monthly_credits": "2500"},
                        "items": {
                            "data": [
                                {"price": {"currency": "eur", "unit_amount": 34900, "recurring": {"interval": "month"}}}
                            ]
                        },
                    }
                },
            },
        )
        assert r_gf.status_code == 200 and r_gf.json()["handled"] is True
        k1_after = ledger.get_api_credit_key_by_hash(hash_k1)
        assert k1_after["plan_id"] == "starter_monthly"
        assert k1_after["monthly_allowance"] == 2500

        # 3. Genuine Stripe Billing Portal USD monthly upgrade to Agency ($349/125k) upgrades cleanly
        r_upg = _post_wh(
            client,
            {
                "id": "evt_upg_agency",
                "type": "customer.subscription.updated",
                "data": {
                    "object": {
                        "id": "sub_wh_1",
                        "status": "active",
                        "metadata": {"plan_id": "starter_monthly", "monthly_credits": "2500"},
                        "items": {
                            "data": [
                                {"price": {"currency": "usd", "unit_amount": 34900, "recurring": {"interval": "month"}}}
                            ]
                        },
                    }
                },
            },
        )
        assert r_upg.status_code == 200 and r_upg.json()["handled"] is True
        k1_upg = ledger.get_api_credit_key_by_hash(hash_k1)
        assert k1_upg["plan_id"] == "agency_monthly"
        assert k1_upg["monthly_allowance"] == 125000
        assert k1_upg["credits_remaining"] == 125000

        # 4. Debit Tool #28 (verify_intent_mandate) & verify /health b2b_subscriptions + MRR telemetry
        r_tool = client.post(
            "/api/v1/verify_intent_mandate",
            headers={"Host": "mcpmultitool.com", "Authorization": f"Bearer {raw_k1}"},
            json={
                "intent_mandate": {
                    "mandate_id": "m1",
                    "nonce": "n1",
                    "chain_id": "eip155:8453",
                    "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "max_amount": "50.00",
                    "expires_at": "2028-01-01T00:00:00Z",
                },
                "proposed_action": {
                    "chain_id": "eip155:8453",
                    "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "merchant_domain": "mcpmultitool.com",
                    "amount": "19.00",
                },
                "evaluation_time": "2026-06-01T00:00:00Z",
            },
        )
        assert r_tool.status_code == 200

        h = client.get("/health", headers={"Host": "mcpmultitool.com"}).json()
        assert h["version"] == "2.5.1"
        b2b = h["b2b_subscriptions"]
        assert b2b["active_keys"] == 2
        assert b2b["by_plan"]["agency_monthly"] == 1
        assert b2b["by_plan"]["team_monthly"] == 1
        assert b2b["estimated_mrr_usd_cents"] == 34900 + 7900
        assert b2b["trust_oracle_usage"]["verify_intent_mandate"]["api_calls_24h"] == 1
        assert b2b["trust_oracle_usage"]["verify_intent_mandate"]["credits_24h"] == 3

        # 5. charge.dispute.created revokes cus_wh_2 immediately -> 402 on subsequent tool calls
        r_disp = _post_wh(
            client,
            {
                "id": "evt_disp_2",
                "type": "charge.dispute.created",
                "data": {"object": {"id": "dp_1", "charge": {"id": "ch_2", "customer": "cus_wh_2"}}},
            },
        )
        assert r_disp.status_code == 200 and r_disp.json()["handled"] is True
        assert ledger.get_api_credit_key_by_hash(hash_k2)["status"] == "revoked"
        assert client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"Authorization": f"Bearer {raw_k2}"},
            json={"text": "test@example.com"},
        ).status_code == 402

        # 6. Full charge.refunded revokes cus_wh_1 immediately (partial refund does not)
        r_part = _post_wh(
            client,
            {
                "id": "evt_ref_part",
                "type": "charge.refunded",
                "data": {"object": {"id": "ch_1", "customer": "cus_wh_1", "refunded": False, "amount": 34900, "amount_refunded": 5000}},
            },
        )
        assert r_part.status_code == 200 and r_part.json()["handled"] is False
        assert ledger.get_api_credit_key_by_hash(hash_k1)["status"] == "active"

        r_full = _post_wh(
            client,
            {
                "id": "evt_ref_full",
                "type": "charge.refunded",
                "data": {"object": {"id": "ch_1", "customer": "cus_wh_1", "refunded": True, "amount": 34900, "amount_refunded": 34900}},
            },
        )
        assert r_full.status_code == 200 and r_full.json()["handled"] is True
        assert ledger.get_api_credit_key_by_hash(hash_k1)["status"] == "revoked"


def test_cycle8_rest_alias_normalization_and_universal_402_b2b_cta(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Cycle #8: REST alias normalization prevents 422s before Draft 2020-12 check & all 402 errors surface $19/mo B2B plans."""
    monkeypatch.setenv("X402_LEDGER_DB_PATH", str(tmp_path / "cycle8.db"))
    monkeypatch.setenv("X402_SANDBOX_DAILY_LIMIT", "5")
    monkeypatch.setenv("X402_PUBLIC_BASE_URL", "https://ai-agentz.com")
    monkeypatch.setenv("X402_ALLOW_LOCAL_DEV", "true")

    from server.main import create_app

    app = create_app()
    with TestClient(app) as client:
        # 1. Universal 402 error message surfaces /api/v1/billing/plans ($19/mo) on BOTH non-Cleanroom and Cleanroom routes
        r402_val = client.post(
            "/api/v1/validate_json_schema",
            json={"payload": {"a": 1}, "json_schema": {"type": "object"}},
        )
        assert r402_val.status_code == 402
        assert "$19/mo" in r402_val.json()["error"]
        assert "/api/v1/billing/plans" in r402_val.json()["error"]

        r402_pii = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            json={"text": "alice@example.com"},
        )
        assert r402_pii.status_code == 402
        assert "$19/mo" in r402_pii.json()["error"]
        assert "X-Cleanroom-Sandbox: true" in r402_pii.json()["error"]

        # 2. Cleanroom PII firewall accepts `content` alias on live REST route via keyless sandbox (previously 422!)
        r_alias = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"X-Cleanroom-Sandbox": "true"},
            json={"content": "Reach alice@example.com at 415-555-0199"},
        )
        assert r_alias.status_code == 200, r_alias.text
        data = r_alias.json()["data"]
        assert "[REDACTED:EMAIL]" in data["redacted_text"]
        assert "[REDACTED:PHONE]" in data["redacted_text"]

        # 3. Cleanroom secret scanner accepts `text` alias via keyless sandbox
        r_sec = client.post(
            "/api/v1/x402_cleanroom_secret_scanner",
            headers={"X-Cleanroom-Sandbox": "true"},
            json={"text": "OPENAI_API_KEY=sk-proj-1234567890abcdef1234567890abcdef"},
        )
        assert r_sec.status_code == 200, r_sec.text
        assert r_sec.json()["verified"] is True

        # 4. Unknown keys still strictly rejected with HTTP 422 (additionalProperties=False preserved)
        r_bad = client.post(
            "/api/v1/x402_cleanroom_pii_firewall",
            headers={"X-Cleanroom-Sandbox": "true"},
            json={"text": "hello", "unexpected_garbage_key": 123},
        )
        assert r_bad.status_code == 422


def test_cycle9_rfc9728_mcp_discovery_cleanroom_desc_and_winner_aliases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cycle #9: RFC 9728 /.well-known/oauth-protected-resource/mcp returns 200 OK, 5/5 Cleanroom tools advertise sandbox preview, and expanded REST aliases pass validation."""
    monkeypatch.setenv("X402_LEDGER_DB_PATH", str(tmp_path / "cycle9.db"))
    monkeypatch.setenv("X402_PUBLIC_BASE_URL", "https://ai-agentz.com")
    monkeypatch.setenv("X402_ALLOW_LOCAL_DEV", "true")

    import hashlib
    from server.main import create_app

    ledger = SwarmLedger(tmp_path / "cycle9.db")
    app = create_app(ledger=ledger)
    raw_key = "agz_live_cycle9_test_key_0000000000000001"
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    ledger.provision_api_credit_key(
        key_hash=key_hash,
        key_prefix="agz_live_cyc9",
        plan_id="starter_monthly",
        monthly_allowance=50,
        stripe_checkout_session_id="cs_cyc9",
        stripe_customer_id="cus_cyc9",
        stripe_subscription_id="sub_cyc9",
    )

    with TestClient(app) as client:
        # 1. RFC 9728 Protected Resource Metadata returns 200 OK & host-aware resource on both domains
        for host, expected_base in (("ai-agentz.com", "https://ai-agentz.com"), ("mcpmultitool.com", "https://mcpmultitool.com")):
            for path in ("/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"):
                r = client.get(path, headers={"Host": host})
                assert r.status_code == 200, r.text
                body = r.json()
                assert body["resource"] == f"{expected_base}/mcp"
                assert body["x402_payment_supported"] is True
                assert body["b2b_plans_url"] == f"{expected_base}/api/v1/billing/plans"

        # 2. All 5 sandbox-enabled Cleanroom tools advertise X-Cleanroom-Sandbox: true in /.well-known/mcp.json
        mcp_card = client.get("/.well-known/mcp.json").json()
        by_name = {t["name"]: t["description"] for t in mcp_card["tools"]}
        for tool in (
            "x402_cleanroom_pii_firewall",
            "x402_private_financial_guardrail",
            "x402_cleanroom_hipaa_phi_scrubber",
            "x402_cleanroom_secret_scanner",
            "x402_cleanroom_contract_risk_audit",
        ):
            assert "X-Cleanroom-Sandbox: true" in by_name[tool], f"Missing sandbox hint in {tool}"

        # 3. Expanded REST aliases work on top-quoted deterministic tools (firewall_payload & clean_html_markdown)
        auth = {"Authorization": f"Bearer {raw_key}"}
        r_fw = client.post(
            "/api/v1/firewall_payload",
            headers=auth,
            json={"data": {"order_id": "ORD-1"}, "schema": {"type": "object", "required": ["order_id"]}},
        )
        assert r_fw.status_code == 200, r_fw.text
        assert r_fw.json()["verified"] is True

        r_md = client.post(
            "/api/v1/clean_html_markdown",
            headers=auth,
            json={"content": "<h1>Hello World</h1><p>Cleanroom test</p>"},
        )
        assert r_md.status_code == 200, r_md.text
        assert r_md.json()["verified"] is True

        # 4. Cycle #10: Live POST /mcp tools/list also advertises X-Cleanroom-Sandbox: true on all 5 Cleanroom tools
        r_tools = client.post(
            "/mcp",
            headers={"Host": "ai-agentz.com", "Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
        )
        assert r_tools.status_code == 200, r_tools.text
        mcp_by_name = {t["name"]: t["description"] for t in r_tools.json()["result"]["tools"]}
        for tool in (
            "x402_cleanroom_pii_firewall",
            "x402_private_financial_guardrail",
            "x402_cleanroom_hipaa_phi_scrubber",
            "x402_cleanroom_secret_scanner",
            "x402_cleanroom_contract_risk_audit",
        ):
            assert "X-Cleanroom-Sandbox: true" in mcp_by_name[tool], f"Missing sandbox hint in /mcp tools/list for {tool}"

        # 5. Cycle #11: /.well-known/x402, /.well-known/x402.json, and /api/v1 surface B2B $19-$349/mo plans, Cleanroom sandbox & contact
        wk = client.get("/.well-known/x402").json()
        assert "X-Cleanroom-Sandbox: true" in wk["instructions"]
        assert "$19-$349/mo" in wk["instructions"]
        assert wk["billingPlansUrl"].endswith("/api/v1/billing/plans")
        assert wk["contact"] == "founder@mcpmultitool.com"

        for ep in ("/.well-known/x402.json", "/api/v1"):
            doc = client.get(ep).json()
            assert doc["b2bSubscriptions"]["plansUsdMonthly"] == [19, 79, 349]
            assert doc["cleanroomSandbox"]["header"] == "X-Cleanroom-Sandbox: true"
            assert "x402_cleanroom_pii_firewall" in doc["cleanroomSandbox"]["tools"]
            assert doc["contact"] == "founder@mcpmultitool.com"
            assert len(doc["supportedNetworks"]) >= 1

        # 6. Cycle #12: /.well-known/erc-8004.json reports real non-zero settledCallsTotal (not 0!), plus /agents.json, glama.json & sitemap.xml
        ledger.register_worker("tier1-erc8004-test", "qwen2.5:3b", initial_balance_atomic=10_000)
        ledger.record_settlement(
            tx_id="0xerc8004-settled-1",
            tool_name="validate_json_schema",
            worker_id="tier1-erc8004-test",
            payer="0x2222222222222222222222222222222222222222",
            amount_atomic=1000,
        )
        erc = client.get("/.well-known/erc-8004.json").json()
        assert erc["paymentBackedExecutionStats"]["settledCallsTotal"] >= 1
        assert erc["contact"] == "founder@mcpmultitool.com"
        assert erc["billingPlansUrl"].endswith("/api/v1/billing/plans")

        ag = client.get("/agents.json").json()
        assert ag["b2bSubscriptions"]["plansUsdMonthly"] == [19, 79, 349]
        assert ag["cleanroomSandbox"]["header"] == "X-Cleanroom-Sandbox: true"
        assert ag["contact"] == "founder@mcpmultitool.com"

        gl = client.get("/.well-known/glama.json").json()
        assert gl["contact"] == "founder@mcpmultitool.com"
        assert gl["endpoints"]["billingPlans"].endswith("/api/v1/billing/plans")

        sm = client.get("/sitemap.xml").text
        assert "/api/v1/billing/plans" in sm
        assert "/.well-known/oauth-protected-resource/mcp" in sm
        assert "/.well-known/security.txt" in sm

