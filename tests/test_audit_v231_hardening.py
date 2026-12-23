"""Regression tests covering every P0/P1/P2 finding from the v2.3.0 full-project audit."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pytest

from finance.ledger import SwarmLedger
from server.anti_re_middleware import AntiREHardeningMiddleware, FailedProbeThrottle
from server.billing import generate_api_key, hash_api_key
from server.main import create_app
from server.x402_middleware import X402Config, build_full_pricing_registry
from swarm.extractor import ExtractorConfig, StructuredExtractor
from swarm.tools_anti_re import (
    run_audit_re_exposure,
    run_har_clone_surface_audit,
    run_inject_clone_canaries,
    verify_ed25519_ownership_receipt,
)


def test_standalone_import_tools_anti_re_no_circular_import() -> None:
    """P0-4: Importing swarm.tools_anti_re standalone in a fresh Python interpreter must not circular-import."""
    proc = subprocess.run(
        [sys.executable, "-c", "import swarm.tools_anti_re as m; assert len(m.ANTI_RE_TOOL_NAMES) == 3"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, f"Standalone import failed: {proc.stderr}"


def test_audit_re_exposure_no_redos_on_repeated_invoke_lt() -> None:
    """P0-1: Pathological 'invoke<' repetition must complete in linear time (<0.25s for 20k reps)."""
    payload = "invoke<" * 20_000
    t0 = time.perf_counter()
    res = run_audit_re_exposure(artifact_content=payload, authorized_owner=True)
    elapsed = time.perf_counter() - t0
    assert res.passed is True
    assert elapsed < 0.25, f"ReDoS regression: took {elapsed:.3f}s"


def test_audit_re_exposure_detects_single_space_bearer_and_tight_masking() -> None:
    """P1-3: Single-space Bearer token must be detected and masked tightly (<=6 visible chars)."""
    sample = 'const hdr = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc123def456";'
    res = run_audit_re_exposure(artifact_content=sample, authorized_owner=True)
    assert res.passed is True
    assert res.data is not None
    secrets_found = res.data["hardcoded_secrets"]
    bearer_hits = [s for s in secrets_found if s["secret_type"] == "hardcoded_bearer_token"]
    assert len(bearer_hits) == 1
    preview = bearer_hits[0]["redacted_preview"]
    assert preview.startswith("eyJh") and preview.endswith("56") and "…" in preview
    assert len(preview) <= 8


def test_har_clone_surface_audit_survives_malformed_url_status_and_deep_nesting() -> None:
    """P0-6: Malformed IPv6 URL, non-int status, and deeply nested HAR payloads must fail cleanly without raising."""
    bad_har = {
        "log": {
            "entries": [
                {
                    "request": {"method": "GET", "url": "http://[::1"},
                    "response": {"status": "not_an_int", "headers": []},
                }
            ]
        }
    }
    res = run_har_clone_surface_audit(har_payload=bad_har, authorized_owner=True)
    assert res.passed is True
    assert res.data is not None
    assert res.data["exposed_endpoints"][0]["path"] == "/"

    # Deeply nested object must never raise an unhandled RecursionError
    nested: dict = {}
    cur = nested
    for _ in range(1200):
        nxt: dict = {}
        cur["a"] = nxt
        cur = nxt
    res_deep = run_har_clone_surface_audit(har_payload={"log": {"entries": [nested]}}, authorized_owner=True)
    assert isinstance(res_deep.passed, bool)


def test_inject_clone_canaries_preserves_multiline_js_syntax() -> None:
    """P0-5: Injecting canaries into JS with multiline objects/templates/imports must pass `node --check`."""
    js_src = (
        'import { a,\n  b\n} from "./mod.js";\n'
        "const config = {\n"
        '  api: "https://example.com",\n'
        "  retries: 3,\n"
        "  timeout: 5000,\n"
        "};\n"
        "const tmpl = `line 1\n"
        "line 2\n"
        "line 3`;\n"
        "export function run() {\n"
        "  return config.retries + tmpl.length;\n"
        "}\n"
    )
    res = run_inject_clone_canaries(
        payload=js_src,
        owner_id="acme-corp",
        payload_format="js",
        canary_count=4,
        authorized_owner=True,
    )
    assert res.passed is True
    assert res.data is not None
    watermarked = res.data["watermarked_payload"]
    assert verify_ed25519_ownership_receipt(res.data["ed25519_ownership_receipt"]) is True

    with tempfile.NamedTemporaryFile("w", suffix=".mjs", delete=False) as tf:
        tf.write(watermarked)
        tmp_path = Path(tf.name)
    try:
        proc = subprocess.run(["node", "--check", str(tmp_path)], capture_output=True, text=True, timeout=10)
        assert proc.returncode == 0, f"Watermarked JS broke syntax:\n{watermarked}\nERR: {proc.stderr}"
    finally:
        tmp_path.unlink(missing_ok=True)


def test_failed_probe_throttle_evicts_at_max_keys_and_ignores_spoofed_xff() -> None:
    """P0-3: FailedProbeThrottle must prune/evict when hitting max_keys, and _client_key must ignore spoofed leftmost XFF."""
    thr = FailedProbeThrottle(max_failures=2, window_seconds=60, max_keys=64)
    now = 1000.0
    for i in range(70):
        thr.record_failure(f"10.0.0.{i}", now=now + i * 0.01)
    assert len(thr._buckets) <= 64
    # A brand new key after reaching max_keys must still be tracked & blocked on 2nd failure
    assert thr.record_failure("203.0.113.99", now=now + 2.0) == 1
    assert thr.record_failure("203.0.113.99", now=now + 2.1) == 2
    blocked, _ = thr.check_blocked("203.0.113.99", now=now + 2.2)
    assert blocked is True

    mw = AntiREHardeningMiddleware(app=lambda s, r, sd: None, trusted_proxies={"127.0.0.1"})
    # Untrusted peer cannot spoof X-Real-IP or X-Forwarded-For or X-Payer-Wallet
    scope_untrusted = {
        "type": "http",
        "client": ("198.51.100.7", 12345),
        "headers": [
            (b"x-forwarded-for", b"1.2.3.4"),
            (b"x-real-ip", b"5.6.7.8"),
            (b"x-payer-wallet", b"0xdeadbeef"),
        ],
    }
    assert mw._client_key(scope_untrusted) == "198.51.100.7"

    # Trusted local Caddy peer uses X-Real-IP first, else rightmost X-Forwarded-For hop
    scope_trusted_xff = {
        "type": "http",
        "client": ("127.0.0.1", 54321),
        "headers": [
            (b"x-forwarded-for", b"1.1.1.1, 203.0.113.42"),
            (b"x-payer-wallet", b"0xrotatable"),
        ],
    }
    assert mw._client_key(scope_trusted_xff) == "203.0.113.42"


@pytest.mark.anyio
async def test_api_key_proportional_credits_and_health_and_agent_card(tmp_path: Path) -> None:
    """P0-2, P1-2, P0-5: API keys debit proportional credits (2 for $0.015 Tool #24, 5 for $0.050 Tool #26),
    /health does not leak Ollama model/URL, and /.well-known/agent-card.json publishes Ed25519 key.
    """
    ledger = SwarmLedger(tmp_path / "ledger.db")
    cfg = X402Config(
        public_base_url="https://ai-agentz.com",
        pay_to="0x1111111111111111111111111111111111111111",
    )
    app = create_app(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig(ollama_base_url="http://127.0.0.1:11434", ollama_model="qwen2.5:3b")),
        pricing_registry=build_full_pricing_registry(),
        x402_config=cfg,
    )

    raw_key, khash, prefix = generate_api_key()
    ledger.provision_api_credit_key(
        key_hash=khash,
        key_prefix=prefix,
        plan_id="starter_monthly",
        monthly_allowance=6,
        stripe_checkout_session_id="cs_test_1",
        stripe_customer_id="cus_test",
        stripe_subscription_id="sub_test",
        customer_email_hash="emailhash1",
        gross_atomic_usdc=19_000_000,
    )

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://ai-agentz.com") as client:
        # P1-2: /health must not disclose internal Ollama model or URL
        r_health = await client.get("/health")
        assert r_health.status_code == 200
        hj = r_health.json()
        assert "ollama_model" not in hj
        assert "ollama_base_url" not in hj
        assert hj["version"] == "2.3.0"

        # P0-5: agent-card.json publishes Ed25519 Anti-RE receipt public key
        r_card = await client.get("/.well-known/agent-card.json")
        assert r_card.status_code == 200
        cj = r_card.json()
        assert cj["antiReReceiptPublicKey"]["crv"] == "Ed25519"
        assert cj["antiReReceiptPublicKey"]["kty"] == "OKP"

        # P0-2: Tool #26 ($0.050) must debit 5 credits (leaving 1)
        r_canary = await client.post(
            "/api/v1/inject_clone_canaries",
            headers={"Authorization": f"Bearer {raw_key}"},
            json={"payload": "const x = 1;", "owner_id": "acme", "authorized_owner": True},
        )
        assert r_canary.status_code == 200
        assert r_canary.headers.get("X-API-Credits-Remaining") == "1"
        assert r_canary.json()["_meta"]["x402/billing"]["credits_charged"] == 5

        # With only 1 credit left, Tool #24 ($0.015 = 2 credits) must be rejected with HTTP 402
        r_audit = await client.post(
            "/api/v1/audit_re_exposure",
            headers={"Authorization": f"Bearer {raw_key}"},
            json={"artifact_content": "const y = 2;", "authorized_owner": True},
        )
        assert r_audit.status_code == 402
        assert r_audit.json()["credits_required"] == 2
        assert r_audit.json()["credits_remaining"] == 1


def test_stripe_invoice_paid_replay_does_not_reset_consumed_credits(tmp_path: Path) -> None:
    """P0-7: Replaying an already-processed Stripe invoice_id must NOT reset consumed credits back to full allowance."""
    ledger = SwarmLedger(tmp_path / "ledger.db")
    _raw, khash, prefix = generate_api_key()
    ledger.provision_api_credit_key(
        key_hash=khash,
        key_prefix=prefix,
        plan_id="starter_monthly",
        monthly_allowance=2500,
        stripe_checkout_session_id="cs_replay_1",
        stripe_customer_id="cus_replay",
        stripe_subscription_id="sub_replay",
        customer_email_hash="emailhash2",
        gross_atomic_usdc=19_000_000,
    )
    # First invoice.paid refills cleanly
    ok1 = ledger.refill_api_credit_key_by_subscription(
        stripe_subscription_id="sub_replay",
        monthly_allowance=2500,
        invoice_id="in_test_001",
        gross_atomic_usdc=19_000_000,
    )
    assert ok1 is True

    # Subscriber consumes 500 credits
    debited, rem = ledger.debit_api_credit_key(key_hash=khash, tool_name="x402_cleanroom_pii_firewall", credits=500)
    assert debited is True and rem == 2000

    # Replaying the exact same invoice_id must NOT reset credits_remaining to 2500
    ok2 = ledger.refill_api_credit_key_by_subscription(
        stripe_subscription_id="sub_replay",
        monthly_allowance=2500,
        invoice_id="in_test_001",
        gross_atomic_usdc=19_000_000,
    )
    assert ok2 is True
    row = ledger.get_api_credit_key_by_hash(khash)
    assert row is not None
    assert int(row["credits_remaining"]) == 2000


def test_python_sdk_v020_exports_and_ed25519_verify() -> None:
    """P2-1: Python SDK v0.2.0 exports AUTHORIZATION_HEADER, API_CREDITS_REMAINING_HEADER, REFERRER_HEADER,
    verify_ed25519_ownership_receipt, and Anti-RE Shield helpers.
    """
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk" / "python"))
    import ai_agentz_cleanroom as sdk

    assert sdk.__version__ == "0.2.0"
    assert sdk.AUTHORIZATION_HEADER == "Authorization"
    assert sdk.API_CREDITS_REMAINING_HEADER == "X-API-Credits-Remaining"
    assert sdk.REFERRER_HEADER == "X-X402-Referrer"

    res = run_inject_clone_canaries(
        payload="const ok = true;",
        owner_id="sdk-test",
        authorized_owner=True,
    )
    assert res.passed and res.data is not None
    assert sdk.verify_ed25519_ownership_receipt(res.data["ed25519_ownership_receipt"]) is True
    tampered = dict(res.data["ed25519_ownership_receipt"], owner_id="attacker")
    assert sdk.verify_ed25519_ownership_receipt(tampered) is False
