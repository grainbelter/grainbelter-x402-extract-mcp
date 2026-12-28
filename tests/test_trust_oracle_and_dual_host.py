"""Adversarial & integration test suite for mcpmultitool.com Pivot (Tools #27, #28, /verify, Dual-Host).

Covers:
  - Tool #27 (`evaluate_agent_deliverable`, $0.050 / 5 credits):
      * COMPLETE & REJECT verdicts BOTH billed via API key (5 credits each), dual ES256 + Ed25519 receipts,
        Keccak-256 + SHA-256 digests, RFC 8785 string-decimal canonicalization (`jcs-rfc8785-v1-strdec`).
      * Exact-Decimal arithmetic invariants (no IEEE-754 `0.1 + 0.2 != 0.3` bugs).
      * Adversarial pre-eval zero-debit rejections (0 credits charged):
        - Duplicate JSON keys -> HTTP 400
        - NaN / Infinity literals -> HTTP 400
        - Huge Decimal exponent (`1e500`) -> HTTP 400
        - Nesting depth > 32 -> HTTP 400
        - Oversized spec (> 128 KB) or deliverable (> 512 KB) -> HTTP 413
        - External `$ref` SSRF (`https://evil.example/schema.json`) -> HTTP 422
        - Catastrophic ReDoS regex `(a+)+$` -> HTTP 422
  - Tool #28 (`verify_intent_mandate`, $0.025 / 3 credits):
      * ALLOW & BLOCK verdicts BOTH billed via API key (3 credits each).
      * Explicit `signature_verification`: `"verified"` (valid Ed25519 sig), `"not_provided"`, `"skipped_policy_only"`.
      * Invalid Ed25519 mandate signature -> BLOCK.
      * Bidi / zero-width spoofing in payee/domain -> BLOCK.
      * Exact-Decimal spend cap, chain_id, token_address, time window (`not_before`/`expires_at`), nonce, action policy.
  - Dual-Host Routing & Security:
      * `Host: mcpmultitool.com` serves 3-pillar storefront, rebranded `/shield`, `/verify`, `/verify.js`,
        `/mcpmultitool.js`, `/.well-known/receipt-jwks.json`, `/.well-known/mcp-registry-auth` (200 direct).
      * `Host: ai-agentz.com` stays byte-stable (`ai-agentz.com` landing page).
      * Unknown spoofed `Host: evil.example` -> HTTP 421 Misdirected Request.
      * `Cache-Control: no-store, private` on Trust Oracle responses.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from finance.ledger import SwarmLedger
from server.audit_receipt import verify_audit_receipt
from server.billing import generate_api_key
from server.main import create_app
from server.x402_middleware import X402Config, build_full_pricing_registry
from swarm.tools_anti_re import _b64u_encode
from swarm.tools_trust_oracle import (
    CANONICALIZATION_VERSION,
    RECEIPT_SCOPE,
    canonicalize_jcs_strdec,
    keccak256_hex,
    verify_trust_oracle_ed25519_receipt,
)


def _make_app_and_key(tmp_path: Path, initial_credits: int = 50):
    db_path = tmp_path / "ledger.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)
    raw_key, key_hash, key_prefix = generate_api_key()
    ledger.provision_api_credit_key(
        key_hash=key_hash,
        key_prefix=key_prefix,
        plan_id="starter_monthly",
        monthly_allowance=initial_credits,
        stripe_checkout_session_id="cs_test_pivot",
        stripe_customer_id="cus_test_pivot",
        stripe_subscription_id="sub_test_pivot",
    )
    # Write a mcpmultitool.com MCP registry auth proof file
    (tmp_path / "mcp_registry_auth_mcpmultitool.txt").write_text(
        "v=MCPv1; k=ed25519; p=TESTPUBLICKEYMCPMULTITOOL",
        encoding="utf-8",
    )
    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to="0x1111111111111111111111111111111111111111",
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(
        ledger=ledger,
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
    )
    return app, ledger, raw_key, key_hash


@pytest.mark.asyncio
async def test_tool27_escrow_evaluator_complete_reject_billing_and_receipts(tmp_path: Path) -> None:
    app, ledger, raw_key, key_hash = _make_app_and_key(tmp_path, initial_credits=50)
    headers = {
        "Host": "mcpmultitool.com",
        "Authorization": f"Bearer {raw_key}",
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://mcpmultitool.com") as client:
        # Fetch pinned JWKS
        r_jwks = await client.get("/.well-known/receipt-jwks.json", headers={"Host": "mcpmultitool.com"})
        assert r_jwks.status_code == 200
        jwks = r_jwks.json()
        ed_keys = [k for k in jwks["keys"] if k.get("crv") == "Ed25519"]
        ec_keys = [k for k in jwks["keys"] if k.get("crv") == "P-256"]
        assert len(ed_keys) == 1 and len(ec_keys) == 1

        # 1. COMPLETE verdict using Exact-Decimal 0.1 + 0.2 == 0.3 (would fail naive binary float!)
        raw_complete = b"""{
          "job_spec": {
            "job_id": "erc8183-001",
            "chain_id": "eip155:8453",
            "output_schema": {
              "type": "object",
              "required": ["a", "b", "sum", "tag"],
              "$defs": {
                "tagStr": {"type": "string", "minLength": 2}
              },
              "properties": {
                "a": {"type": "number"},
                "b": {"type": "number"},
                "sum": {"type": "number"},
                "tag": {"$ref": "#/$defs/tagStr"}
              }
            },
            "numeric_invariants": [
              {"op": "sum_eq", "paths": ["/a", "/b"], "target_path": "/sum", "tolerance": "0"}
            ],
            "required_facts": ["ERC8183-OK"]
          },
          "provider_deliverable": {
            "a": 0.1,
            "b": 0.2,
            "sum": 0.3,
            "tag": "ERC8183-OK"
          }
        }"""
        r_ok = await client.post("/api/v1/evaluate_agent_deliverable", headers=headers, content=raw_complete)
        assert r_ok.status_code == 200, r_ok.text
        assert "no-store" in r_ok.headers.get("cache-control", "")
        body = r_ok.json()
        data = body["data"]
        assert data["verdict"] == "COMPLETE"
        assert data["billing_status"] == "billed"
        assert data["canonicalization_version"] == CANONICALIZATION_VERSION
        assert data["attestation_hash_keccak256"].startswith("0x") and len(data["attestation_hash_keccak256"]) == 66
        assert len(data["attestation_hash_sha256"]) == 64
        assert data["receipt"]["receipt_scope"] == RECEIPT_SCOPE
        assert verify_trust_oracle_ed25519_receipt(data["receipt"], expected_public_key_b64url=ed_keys[0]["x"])
        es_ok, es_claims, _ = verify_audit_receipt(data["receipt"]["es256"]["jws"], jwks=jwks)
        assert es_ok and es_claims["policy_verdict"] == "COMPLETE"
        # Charged 5 credits ($0.050) -> 45 remaining
        assert ledger.get_api_credit_key_by_hash(key_hash)["credits_remaining"] == 45

        # 2. REJECT verdict MUST ALSO BE BILLED (prevents free-fuzzing oracle abuse)
        r_rej = await client.post(
            "/api/v1/evaluate_agent_deliverable",
            headers=headers,
            json={
                "job_spec": {
                    "job_id": "erc8183-002",
                    "numeric_invariants": [{"op": "lte", "path": "/total", "value": "10.00"}],
                    "required_facts": ["MUST-EXIST"],
                },
                "provider_deliverable": {"total": "25.00"},
            },
        )
        assert r_rej.status_code == 200, r_rej.text
        rej_data = r_rej.json()["data"]
        assert rej_data["verdict"] == "REJECT"
        assert rej_data["billing_status"] == "billed"
        assert len(rej_data["failure_reasons"]) == 2
        assert verify_trust_oracle_ed25519_receipt(rej_data["receipt"], expected_public_key_b64url=ed_keys[0]["x"])
        # Charged another 5 credits -> 40 remaining
        assert ledger.get_api_credit_key_by_hash(key_hash)["credits_remaining"] == 40


@pytest.mark.asyncio
async def test_tool27_adversarial_zero_debit_guards(tmp_path: Path) -> None:
    app, ledger, raw_key, key_hash = _make_app_and_key(tmp_path, initial_credits=30)
    headers = {
        "Host": "mcpmultitool.com",
        "Authorization": f"Bearer {raw_key}",
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://mcpmultitool.com") as client:
        # 1. Duplicate JSON key -> HTTP 400, 0 credits charged
        dup_raw = b'{"job_spec":{"job_id":"a","job_id":"b"},"provider_deliverable":{"x":1}}'
        r_dup = await client.post("/api/v1/evaluate_agent_deliverable", headers=headers, content=dup_raw)
        assert r_dup.status_code == 400
        assert "Duplicate" in r_dup.text

        # 2. NaN / Infinity -> HTTP 400, 0 credits charged
        r_nan = await client.post(
            "/api/v1/evaluate_agent_deliverable",
            headers=headers,
            content=b'{"job_spec":{},"provider_deliverable":{"x":NaN}}',
        )
        assert r_nan.status_code == 400

        # 3. Excessive Decimal exponent -> HTTP 400, 0 credits charged
        r_exp = await client.post(
            "/api/v1/evaluate_agent_deliverable",
            headers=headers,
            content=b'{"job_spec":{},"provider_deliverable":{"x":1e500}}',
        )
        assert r_exp.status_code == 400

        # 4. Nesting depth > 32 -> HTTP 400, 0 credits charged
        deep = '{"a":' * 40 + '1' + '}' * 40
        r_deep = await client.post(
            "/api/v1/evaluate_agent_deliverable",
            headers=headers,
            content=f'{{"job_spec":{{}},"provider_deliverable":{deep}}}'.encode("utf-8"),
        )
        assert r_deep.status_code == 400

        # 5. Oversized job_spec (> 128 KB) -> HTTP 413, 0 credits charged
        big_spec = {"job_spec": {"pad": "x" * (135 * 1024)}, "provider_deliverable": {"ok": True}}
        r_big = await client.post("/api/v1/evaluate_agent_deliverable", headers=headers, json=big_spec)
        assert r_big.status_code == 413

        # 6. External $ref SSRF -> HTTP 422, 0 credits charged
        ssrf_req = {
            "job_spec": {
                "output_schema": {
                    "type": "object",
                    "properties": {"x": {"$ref": "https://169.254.169.254/latest/meta-data/"}},
                }
            },
            "provider_deliverable": {"x": "test"},
        }
        r_ssrf = await client.post("/api/v1/evaluate_agent_deliverable", headers=headers, json=ssrf_req)
        assert r_ssrf.status_code == 422
        assert "blocked" in r_ssrf.text.lower() or "external" in r_ssrf.text.lower()

        # 7. Catastrophic ReDoS regex -> HTTP 422, 0 credits charged
        redos_req = {
            "job_spec": {
                "output_schema": {
                    "type": "object",
                    "properties": {"x": {"type": "string", "pattern": "^(a+)+$"}},
                }
            },
            "provider_deliverable": {"x": "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!"},
        }
        r_redos = await client.post("/api/v1/evaluate_agent_deliverable", headers=headers, json=redos_req)
        assert r_redos.status_code == 422

        # Confirm ZERO credits were debited across all 7 adversarial pre-eval rejections
        assert ledger.get_api_credit_key_by_hash(key_hash)["credits_remaining"] == 30


@pytest.mark.asyncio
async def test_tool28_intent_mandate_allow_block_sig_and_bidi_spoofing(tmp_path: Path) -> None:
    app, ledger, raw_key, key_hash = _make_app_and_key(tmp_path, initial_credits=30)
    headers = {
        "Host": "mcpmultitool.com",
        "Authorization": f"Bearer {raw_key}",
        "Content-Type": "application/json",
    }

    # Build a signed Ed25519 IntentMandate
    caller_priv = Ed25519PrivateKey.generate()
    caller_pub_b64u = _b64u_encode(
        caller_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )
    unsigned_mandate = {
        "mandate_id": "ap2-mnd-777",
        "nonce": "nonce-42",
        "chain_id": "eip155:8453",
        "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "max_amount": "50.00",
        "allowed_merchant_domains": ["mcpmultitool.com"],
        "allowed_actions": ["purchase_credits"],
        "not_before": "2026-01-01T00:00:00Z",
        "expires_at": "2027-01-01T00:00:00Z",
    }
    sig_b64u = _b64u_encode(caller_priv.sign(canonicalize_jcs_strdec(unsigned_mandate)))
    signed_mandate = {
        **unsigned_mandate,
        "signature": {
            "alg": "Ed25519",
            "public_key_b64url": caller_pub_b64u,
            "signature_b64url": sig_b64u,
        },
    }

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://mcpmultitool.com") as client:
        # 1. Valid signed mandate -> ALLOW + signature_verification="verified" (3 credits charged -> 27)
        r_allow = await client.post(
            "/api/v1/verify_intent_mandate",
            headers=headers,
            json={
                "intent_mandate": signed_mandate,
                "proposed_action": {
                    "mandate_id": "ap2-mnd-777",
                    "nonce": "nonce-42",
                    "chain_id": "8453",
                    "token_address": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
                    "merchant_domain": "https://MCPMULTITOOL.COM/checkout",
                    "amount": "19.00",
                    "action": "purchase_credits",
                },
                "evaluation_time": "2026-06-01T12:00:00Z",
            },
        )
        assert r_allow.status_code == 200, r_allow.text
        d_allow = r_allow.json()["data"]
        assert d_allow["verdict"] == "ALLOW"
        assert d_allow["signature_verification"] == "verified"
        assert d_allow["billing_status"] == "billed"
        assert ledger.get_api_credit_key_by_hash(key_hash)["credits_remaining"] == 27

        # 2. Bidi / zero-width spoofing in merchant_domain -> BLOCK (still billed 3 credits -> 24)
        r_spoof = await client.post(
            "/api/v1/verify_intent_mandate",
            headers=headers,
            json={
                "intent_mandate": unsigned_mandate,
                "proposed_action": {
                    "chain_id": "eip155:8453",
                    "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "merchant_domain": "mcpmultitool\u202e.com",
                    "amount": "10.00",
                    "action": "purchase_credits",
                },
                "verify_signature": False,
                "evaluation_time": "2026-06-01T12:00:00Z",
            },
        )
        assert r_spoof.status_code == 200, r_spoof.text
        d_spoof = r_spoof.json()["data"]
        assert d_spoof["verdict"] == "BLOCK"
        assert d_spoof["signature_verification"] == "skipped_policy_only"
        assert any(f["code"] == "BIDI_OR_ZERO_WIDTH_SPOOFING" for f in d_spoof["failure_reasons"])
        assert ledger.get_api_credit_key_by_hash(key_hash)["credits_remaining"] == 24

        # 3. Over-cap & expired mandate -> BLOCK + signature_verification="not_provided" (3 credits -> 21)
        r_block = await client.post(
            "/api/v1/verify_intent_mandate",
            headers=headers,
            json={
                "intent_mandate": unsigned_mandate,
                "proposed_action": {
                    "chain_id": "eip155:8453",
                    "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "merchant_domain": "mcpmultitool.com",
                    "amount": "50.01",
                    "action": "purchase_credits",
                },
                "evaluation_time": "2028-01-01T00:00:00Z",
            },
        )
        assert r_block.status_code == 200
        d_block = r_block.json()["data"]
        assert d_block["verdict"] == "BLOCK"
        assert d_block["signature_verification"] == "not_provided"
        codes = {f["code"] for f in d_block["failure_reasons"]}
        assert "AMOUNT_EXCEEDS_MANDATE_CAP" in codes
        assert "MANDATE_EXPIRED" in codes
        assert ledger.get_api_credit_key_by_hash(key_hash)["credits_remaining"] == 21


@pytest.mark.asyncio
async def test_dual_host_storefronts_verify_portal_registry_and_host_allowlist(tmp_path: Path) -> None:
    app, _ledger, _raw_key, _key_hash = _make_app_and_key(tmp_path)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://mcpmultitool.com") as client:
        # 1. mcpmultitool.com serves flagship 3-pillar storefront
        r_mcp = await client.get("/", headers={"Host": "mcpmultitool.com"})
        assert r_mcp.status_code == 200
        assert "The deterministic trust, verification &amp; compliance layer for autonomous agents." in r_mcp.text
        assert "evaluate_agent_deliverable" in r_mcp.text
        assert "verify_intent_mandate" in r_mcp.text
        assert "5,000 credits/mo" in r_mcp.text
        assert "25,000 credits/mo" in r_mcp.text
        assert "125,000 credits/mo" in r_mcp.text
        assert 'id="sub-claim-banner"' in r_mcp.text
        assert '<script src="/mcpmultitool.js?v=2.5.1" defer></script>' in r_mcp.text
        assert "<script>" not in r_mcp.text

        # 2. ai-agentz.com serves updated v2.5.1 Privacy Cleanroom storefront with OG/canonical tags
        r_ai = await client.get("/", headers={"Host": "ai-agentz.com"})
        assert r_ai.status_code == 200
        assert "ai-agentz.com" in r_ai.text
        assert "v2.5.1" in r_ai.text
        assert "v2.3.2" not in r_ai.text
        assert "52/52" not in r_ai.text
        assert 'rel="canonical"' in r_ai.text
        assert 'property="og:title"' in r_ai.text
        assert '<script src="/playground.js?v=2.5.1" defer></script>' in r_ai.text

        # 3. /verify static CSP-safe portal + /verify.js + /mcpmultitool.js
        r_ver = await client.get("/verify", headers={"Host": "mcpmultitool.com"})
        assert r_ver.status_code == 200
        assert '<script src="/verify.js?v=2.5.1" defer></script>' in r_ver.text
        assert "<script>" not in r_ver.text
        assert "innerHTML" not in r_ver.text

        r_vjs = await client.get("/verify.js", headers={"Host": "mcpmultitool.com"})
        assert r_vjs.status_code == 200
        assert "innerHTML" not in r_vjs.text
        assert "verifyEd25519Bytes" in r_vjs.text

        r_mjs = await client.get("/mcpmultitool.js", headers={"Host": "mcpmultitool.com"})
        assert r_mjs.status_code == 200
        assert "innerHTML" not in r_mjs.text
        assert "claimSubSession" in r_mjs.text
        assert "Collapse Directory" in r_mjs.text

        # 4. /.well-known/mcp-registry-auth & RFC 9116 /.well-known/security.txt
        r_reg = await client.get("/.well-known/mcp-registry-auth", headers={"Host": "mcpmultitool.com"})
        assert r_reg.status_code == 200
        assert "TESTPUBLICKEYMCPMULTITOOL" in r_reg.text

        r_sec_mcp = await client.get("/.well-known/security.txt", headers={"Host": "mcpmultitool.com"})
        assert r_sec_mcp.status_code == 200
        assert "Canonical: https://mcpmultitool.com/.well-known/security.txt" in r_sec_mcp.text

        r_sec_ai = await client.get("/.well-known/security.txt", headers={"Host": "ai-agentz.com"})
        assert r_sec_ai.status_code == 200
        assert "Canonical: https://ai-agentz.com/.well-known/security.txt" in r_sec_ai.text

        # 5. Rebranded /shield on mcpmultitool.com (no stale v2.3.2 or ai-agentz anchor leaks)
        r_sh = await client.get("/shield", headers={"Host": "mcpmultitool.com"})
        assert r_sh.status_code == 200
        assert "https://mcpmultitool.com/api/v1/audit_re_exposure" in r_sh.text
        assert "mcpmultitool / shield" in r_sh.text
        assert 'href="/#pricing"' in r_sh.text
        assert "v2.3.2" not in r_sh.text

        # 6. Host-aware 402 quote URLs on mcpmultitool.com vs canonical ai-agentz.com
        r_402_mcp = await client.post(
            "/api/v1/evaluate_agent_deliverable",
            headers={"Host": "mcpmultitool.com"},
            json={"job_spec": {"job_id": "j1"}, "provider_deliverable": {"status": "ok"}},
        )
        assert r_402_mcp.status_code == 402
        body_mcp = r_402_mcp.json()
        assert body_mcp["resource"]["url"] == "https://mcpmultitool.com/api/v1/evaluate_agent_deliverable"
        assert body_mcp["extensions"]["cleanroomAccess"]["monthlyApiKey"]["plansUrl"] == "https://mcpmultitool.com/api/v1/billing/plans"
        assert body_mcp["extensions"]["cleanroomAccess"]["monthlyApiKey"]["plansUsdMonthly"] == [19, 79, 349]

        r_402_ai = await client.post(
            "/api/v1/evaluate_agent_deliverable",
            headers={"Host": "ai-agentz.com"},
            json={"job_spec": {"job_id": "j1"}, "provider_deliverable": {"status": "ok"}},
        )
        assert r_402_ai.status_code == 402
        body_ai = r_402_ai.json()
        assert body_ai["resource"]["url"].startswith("https://")
        assert "mcpmultitool.com" not in body_ai["resource"]["url"]

        # 7. Spoofed Host rejected with HTTP 421 Misdirected Request
        r_bad = await client.get("/health", headers={"Host": "evil.attacker.example"})
        assert r_bad.status_code == 421


def test_tool28_blocks_cross_field_payee_bypass_and_tool29_emits_rule_tx_cap() -> None:
    from swarm.tools_confidential_a2a import run_agent_spend_policy_cosigner
    from swarm.tools_trust_oracle import run_verify_intent_mandate

    # P0 security regression: allowed merchant_domain MUST NOT bypass an unauthorized payee wallet
    res28 = run_verify_intent_mandate(
        intent_mandate={
            "mandate_id": "mnd-sec-01",
            "nonce": "n-sec-01",
            "chain_id": "eip155:8453",
            "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "max_amount": "100.00",
            "allowed_payees": ["0x1111111111111111111111111111111111111111"],
            "allowed_merchant_domains": ["mcpmultitool.com"],
            "expires_at": "2027-06-01T00:00:00Z",
        },
        proposed_action={
            "chain_id": "eip155:8453",
            "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "merchant_domain": "mcpmultitool.com",
            "payee": "0x9999999999999999999999999999999999999999",
            "amount": "25.00",
        },
        evaluation_time="2026-12-28T00:00:00Z",
    )
    assert res28.passed is True
    assert res28.data is not None
    assert res28.data["verdict"] == "BLOCK"
    assert res28.data["policy_checks"]["payee_ok"] is False
    assert any(r["code"] == "PAYEE_NOT_AUTHORIZED" for r in res28.data["failure_reasons"])

    # Tool #29 rule-code normalization: single-tx violation emits canonical RULE_TX_CAP
    res29 = run_agent_spend_policy_cosigner(
        policy={"max_single_tx": "100.00", "allowed_merchant_domains": ["mcpmultitool.com"]},
        proposed_spend={"merchant_domain": "mcpmultitool.com", "amount": "250.00"},
        evaluation_time="2026-12-28T00:00:00Z",
    )
    assert res29.passed is True
    assert res29.data is not None
    assert res29.data["verdict"] == "DENY"
    assert "RULE_TX_CAP" in res29.data["rule_codes"]

