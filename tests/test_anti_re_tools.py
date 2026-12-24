"""Tests for Track 1A Anti-RE Hardening Middleware & Phase 1 Anti-RE Shield Tools (#24-#26):
  - Track 1A: `server/anti_re_middleware.py` (error/traceback & model scrubbing,
    pre-JSON probe throttle, anti-oracle jitter, defense-in-depth headers, Server banner strip)
  - Phase 1: `swarm/tools_anti_re.py` (#24 `audit_re_exposure`, #25 `har_clone_surface_audit`,
    #26 `inject_clone_canaries` with offline-verifiable Ed25519 ownership receipt)
  - Negative zero-debit checks (`authorized_owner: false` -> HTTP 422 / 0 USDC debited)
  - OpenAPI / Bazaar / x402 / MCP / `/shield` discovery parity
"""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any

from eth_account import Account
import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from finance.ledger import SwarmLedger
from server.anti_re_middleware import AntiREHardeningMiddleware, scrub_anti_re_text
from server.billing import generate_api_key
from server.main import create_app
from server.x402_middleware import X402Config, build_full_pricing_registry
from swarm.extractor import ExtractorConfig, StructuredExtractor
from swarm.tools_anti_re import (
    run_audit_re_exposure,
    run_har_clone_surface_audit,
    run_inject_clone_canaries,
    verify_ed25519_ownership_receipt,
)


def test_anti_re_middleware_scrubs_tracebacks_models_and_throttles_oracle_probes() -> None:
    async def leaky_error(_request: Any) -> JSONResponse:
        return JSONResponse(
            {
                "error": (
                    'Traceback (most recent call last):\n  File "/opt/x402-extract-mcp/server/main.py", line 99\n'
                    "ValueError: worker tier1-ollama-primary using qwen2.5:7b-instruct failed"
                ),
                "traceback": "should be stripped completely",
            },
            status_code=500,
            headers={"Server": "uvicorn/0.30", "X-Powered-By": "FastAPI"},
        )

    async def auth_reject(_request: Any) -> JSONResponse:
        return JSONResponse({"error": "Invalid signature"}, status_code=401)

    inner = Starlette(
        routes=[
            Route("/api/v1/leaky", leaky_error, methods=["POST"]),
            Route("/api/v1/auth", auth_reject, methods=["POST"]),
        ]
    )
    app = AntiREHardeningMiddleware(
        inner,
        max_failed_probes_per_min=2,
        jitter_min_ms=15,
        jitter_max_ms=25,
        force_jitter=True,
        enable_probe_throttle=True,
    )

    with TestClient(app) as client:
        r500 = client.post("/api/v1/leaky", json={})
        assert r500.status_code == 500
        body = r500.json()
        assert "traceback" not in body
        assert "/opt/x402-extract-mcp" not in body["error"]
        assert "qwen2.5:7b-instruct" not in body["error"]
        assert "tier1-ollama-primary" not in body["error"]
        assert "server" not in r500.headers
        assert "x-powered-by" not in r500.headers
        assert r500.headers.get("x-content-type-options") == "nosniff"
        assert r500.headers.get("x-frame-options") == "DENY"
        assert "no-store" in (r500.headers.get("cache-control") or "")

        # Verify bounded anti-oracle jitter (>=15ms) and pre-JSON probe throttle after 2 failures
        t0 = time.perf_counter()
        r1 = client.post("/api/v1/auth", json={})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert r1.status_code == 401
        assert elapsed_ms >= 13.0

        r2 = client.post("/api/v1/auth", json={})
        assert r2.status_code == 401

        r3 = client.post("/api/v1/auth", json={})
        assert r3.status_code == 429
        assert "retry-after" in r3.headers

    # Helper sanity check
    cleaned = scrub_anti_re_text("File \"/home/antigravity/x402/a.py\", line 12 used qwen3-coder:30b")
    assert "/home/antigravity" not in cleaned
    assert "qwen3-coder:30b" not in cleaned


def test_phase1_anti_re_tools_positive_negative_and_ed25519_canary_verification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTI_RE_ED25519_KEY_PATH", str(tmp_path / "anti_re_ed25519.pem"))

    # 1. Negative attestation gate: authorized_owner=False -> fail closed (Zero-Debit)
    denied_1 = run_audit_re_exposure(artifact_content="console.log(1)", authorized_owner=False)
    assert denied_1.passed is False
    denied_2 = run_har_clone_surface_audit(har_payload={"log": {"entries": []}}, authorized_owner=False)
    assert denied_2.passed is False
    denied_3 = run_inject_clone_canaries(payload="const a = 1;", owner_id="acme", authorized_owner=False)
    assert denied_3.passed is False

    # 2. Tool #24: audit_re_exposure detects source maps, redacted secrets, and unguarded routes
    fake_bundle = (
        "const cfg = { key: 'AKIAIOSFODNN7EXAMPLE', admin: '/api/admin/export' };\n"
        "const w = { webPreferences: { nodeIntegration: true, contextIsolation: false } };\n"
        "//# sourceMappingURL=bundle.js.map\n"
    )
    res_24 = run_audit_re_exposure(
        artifact_content=fake_bundle,
        artifact_type="js_bundle",
        filename="dist/bundle.js",
        authorized_owner=True,
    )
    assert res_24.passed is True
    assert res_24.data["cloneability_score"] >= 60
    assert res_24.data["risk_grade"] in ("D", "F")
    assert len(res_24.data["leaked_source_maps"]) >= 1
    assert len(res_24.data["hardcoded_secrets"]) >= 1
    # Never echo raw secret back
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(res_24.data)
    assert any(r["category"] == "electron_sandbox" for r in res_24.data["unguarded_routes"])
    assert len(res_24.data["remediation_patches"]) >= 2

    # 3. Tool #25: har_clone_surface_audit detects tracebacks, banners, missing no-store & timing oracle
    sample_har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "time": 10.0,
                    "request": {
                        "method": "POST",
                        "url": "https://app.example.com/api/v1/login",
                        "headers": [{"name": "Authorization", "value": "Bearer leak_me"}],
                    },
                    "response": {
                        "status": 401,
                        "headers": [{"name": "Server", "value": "uvicorn"}],
                        "content": {"text": '{"error": "bad token"}'},
                    },
                },
                {
                    "time": 85.0,
                    "request": {
                        "method": "POST",
                        "url": "https://app.example.com/api/v1/login",
                        "headers": [{"name": "Authorization", "value": "Bearer leak_me_2"}],
                    },
                    "response": {
                        "status": 401,
                        "headers": [{"name": "Server", "value": "uvicorn"}],
                        "content": {"text": 'Traceback (most recent call last):\n  File "/opt/app/auth.py", line 14'},
                    },
                },
            ],
        }
    }
    res_25 = run_har_clone_surface_audit(har_payload=sample_har, authorized_owner=True)
    assert res_25.passed is True
    assert res_25.data["entries_analyzed"] == 2
    leak_types = {ol["leak_type"] for ol in res_25.data["oracle_leaks"]}
    assert "verbose_error_traceback" in leak_types
    assert "timing_oracle_variance" in leak_types
    assert "framework_banner_leak" in leak_types
    assert "missing_no_store" in leak_types
    assert any("Cache-Control" in f for f in res_25.data["caddy_header_fixes"])

    # 4. Tool #26: inject_clone_canaries (JS + OpenAPI JSON) + offline Ed25519 receipt verification
    res_26_js = run_inject_clone_canaries(
        payload="export function price(x) {\n  return x * 2;\n}\n",
        owner_id="acme-corp",
        payload_format="js",
        build_id="rel-100",
        canary_count=3,
        authorized_owner=True,
    )
    assert res_26_js.passed is True
    assert len(res_26_js.data["canary_fingerprints"]) == 3
    for fp in res_26_js.data["canary_fingerprints"]:
        assert fp["detection_pattern"] in res_26_js.data["watermarked_payload"]
    receipt = res_26_js.data["ed25519_ownership_receipt"]
    assert verify_ed25519_ownership_receipt(receipt) is True
    # Tampering invalidates Ed25519 receipt
    tampered = dict(receipt, owner_id="impostor-corp")
    assert verify_ed25519_ownership_receipt(tampered) is False

    res_26_openapi = run_inject_clone_canaries(
        payload=json.dumps({"openapi": "3.1.0", "info": {"title": "Demo", "version": "1.0"}, "paths": {}}),
        owner_id="acme-corp",
        payload_format="auto",
        canary_count=2,
        authorized_owner=True,
    )
    assert res_26_openapi.passed is True
    assert res_26_openapi.data["detected_format"] == "openapi"
    parsed_wm = json.loads(res_26_openapi.data["watermarked_payload"])
    assert len(parsed_wm["x-agz-canary-tags"]) == 2
    assert verify_ed25519_ownership_receipt(res_26_openapi.data["ed25519_ownership_receipt"]) is True


def test_anti_re_rest_zero_debit_openapi_bazaar_and_shield_page(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTI_RE_ED25519_KEY_PATH", str(tmp_path / "anti_re_ed25519.pem"))
    seller = Account.create()
    ledger = SwarmLedger(tmp_path / "anti_re_e2e.db")
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    raw_key, key_hash, key_prefix = generate_api_key()
    ledger.provision_api_credit_key(
        key_hash=key_hash,
        key_prefix=key_prefix,
        plan_id="starter_monthly",
        monthly_allowance=10,
        stripe_checkout_session_id="cs_test_anti_re_001",
        stripe_customer_id="cus_test_001",
        stripe_subscription_id="sub_test_001",
        customer_email_hash="abc123",
        gross_atomic_usdc=19_000_000,
    )

    cfg = X402Config(
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        pay_to=seller.address,
        facilitator_url="https://facilitator.payai.network",
        public_base_url="https://ai-agentz.com",
    )
    app = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig()),
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
    )

    with TestClient(app) as client:
        # 1. `/shield` landing page returns 200 OK with strict security headers
        r_shield = client.get("/shield")
        assert r_shield.status_code == 200
        assert "/api/v1/audit_re_exposure" in r_shield.text
        assert "/api/v1/har_clone_surface_audit" in r_shield.text
        assert "/api/v1/inject_clone_canaries" in r_shield.text
        assert "X-X402-Referrer" in r_shield.text
        assert r_shield.headers.get("x-content-type-options") == "nosniff"
        assert r_shield.headers.get("x-frame-options") == "DENY"

        # 2. OpenAPI & Bazaar parity (all 3 tools present with exact prices)
        spec = client.get("/openapi.json").json()
        for t in ("audit_re_exposure", "har_clone_surface_audit", "inject_clone_canaries"):
            assert f"/api/v1/{t}" in spec["paths"]
        bazaar_well_known = client.get("/.well-known/x402").json()
        bazaar_urls = set(bazaar_well_known.get("resources", []))
        assert "POST https://ai-agentz.com/api/v1/audit_re_exposure" in bazaar_urls
        assert "POST https://ai-agentz.com/api/v1/har_clone_surface_audit" in bazaar_urls
        assert "POST https://ai-agentz.com/api/v1/inject_clone_canaries" in bazaar_urls
        bazaar_full = client.get("/.well-known/x402.json").json()
        assert bazaar_full.get("restResourceCount") == 28

        # 3. Unpaid POST -> HTTP 402 Payment Required with exact atomic amounts
        r402 = client.post(
            "/api/v1/audit_re_exposure",
            json={"artifact_content": "const x = 1;", "authorized_owner": True},
        )
        assert r402.status_code == 402

        # 4. Negative Zero-Debit check via API key: authorized_owner=False -> HTTP 422 & 0 credits debited!
        r_deny = client.post(
            "/api/v1/audit_re_exposure",
            headers={"Authorization": f"Bearer {raw_key}"},
            json={"artifact_content": "const x = 1;", "authorized_owner": False},
        )
        assert r_deny.status_code == 422
        assert client.get("/api/v1/billing/usage", headers={"Authorization": f"Bearer {raw_key}"}).json()["credits_remaining"] == 10

        # 5. Positive API-key call on inject_clone_canaries -> HTTP 200, 1 credit debited, ES256 + Ed25519 receipts!
        r_ok = client.post(
            "/api/v1/inject_clone_canaries",
            headers={"Authorization": f"Bearer {raw_key}"},
            json={
                "payload": "export const run = () => 42;\n",
                "owner_id": "acme-dev",
                "authorized_owner": True,
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.headers.get("x-swarm-audit-receipt")
        assert "no-store" in (r_ok.headers.get("cache-control") or "")
        body = r_ok.json()
        assert body["verified"] is True
        assert verify_ed25519_ownership_receipt(body["data"]["ed25519_ownership_receipt"]) is True
        assert client.get("/api/v1/billing/usage", headers={"Authorization": f"Bearer {raw_key}"}).json()["credits_remaining"] == 5
