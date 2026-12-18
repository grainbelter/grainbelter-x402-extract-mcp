"""Regression & Adversarial Security/Economics/Resilience Test Suite for Triad Improve Loop.

Covers all findings F-01 through F-10 from the Gemini Pro Adversarial Critic:
  1. A2A Admin Auth & Task Exfiltration Prevention (mainnet/token fail-closed 401).
  2. A2A Peer SSRF Protection & Arbitrage Bait-and-Switch Hot-Wallet Drain Defense.
  3. Async DNS Resolution & IP-Pinned Outbound Fetch (DNS-Rebinding TOCTOU Defense).
  4. 100% Atomic USDC Conservation on Referrals + Reciprocal A<->B Referral Sybil Collapse.
  5. Pre-Compute Anti-Sybil Rejection + Live Local LLM Compute-Cost Accounting.
  6. Request Body OOM Cap (HTTP 413), Rate-Limiter Spoofing Defense & Bounded Memory.
  7. Zero HTTP-500 Input Validation Across /a2a* + Stale 409 Pending Lock Recovery.
  8. Persistent ES256 Agent Card Keys (chmod 600), Caddyfile agent-card.json, Fence Stripping,
     Cross-Tool Cache Key Isolation, Bullet Bounds Pre-Check, and Per-Tool Bazaar Examples.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from eth_account import Account

from finance.ledger import SwarmLedger, compute_treasury_split
from scripts.swarm_status import collect_swarm_status
from server.agent_card import verify_signed_agent_card
from server.main import create_app
from server.mainnet_preflight import evaluate_static_preflight
from server.metrics import SlidingWindowRateLimiter
from server.x402_middleware import (
    X402Config,
    build_full_pricing_registry,
    decode_x402_header,
    encode_x402_header,
)
from swarm.a2a_broker import A2ABroker
from swarm.extractor import (
    ExtractorConfig,
    SSRFBlockedError,
    StructuredExtractor,
    build_ip_pinned_target,
    compute_harness_version,
    compute_result_cache_key,
    resolve_and_validate_outbound_url,
)
from swarm.tools import run_summarize_structured_json
from tests.mock_facilitator import MockFacilitatorState, create_mock_facilitator_app
from tests.test_x402_client import MCP_HEADERS

REPO_ROOT = Path(__file__).resolve().parents[1]


def _sign_mock(payer: str, payment_required: dict[str, Any]) -> str:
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


# ---------------------------------------------------------------------------
# 1. A2A Admin Auth, Mainnet Fail-Closed & Customer Task Exfiltration Guard
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a2a_admin_auth_blocks_unauthenticated_peer_injection_and_task_exfiltration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("A2A_ADMIN_TOKEN", "triad-admin-secret-999")
    ledger = SwarmLedger(tmp_path / "auth.db")
    ledger.record_a2a_task(
        task_id="task-secret-1",
        skill_id="diff_structured_json",
        caller_agent_id="caller-alice",
        executor_type="local",
        executor_id="tier1-ollama-primary",
        status="completed",
        input_payload={"a": 1},
        output_payload={"secret_customer_data": "classified"},
        quoted_price_atomic=2500,
        settled_atomic=2500,
    )
    app = create_app(ledger=ledger)
    async with app.app.router.lifespan_context(app.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        ) as client:
            # Anonymous peer injection blocked (REST & JSON-RPC)
            r_rest = await client.post(
                "/a2a/peers",
                json={"peerId": "evil", "endpointUrl": "https://peer.example.com/mcp", "skills": ["x"]},
            )
            assert r_rest.status_code == 401

            r_rpc = await client.post(
                "/a2a",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "peers/register",
                    "params": {"peerId": "evil", "endpointUrl": "https://peer.example.com/mcp"},
                },
            )
            assert r_rpc.status_code == 401

            # Anonymous tasks/list and tasks/get exfiltration blocked
            r_list = await client.post("/a2a", json={"jsonrpc": "2.0", "id": 2, "method": "tasks/list"})
            assert r_list.status_code == 401

            r_get_anon = await client.get("/a2a/tasks/task-secret-1")
            assert r_get_anon.status_code == 401

            # Matching X-A2A-Caller-Id or valid Bearer admin token succeeds
            r_get_owner = await client.get(
                "/a2a/tasks/task-secret-1",
                headers={"X-A2A-Caller-Id": "caller-alice"},
            )
            assert r_get_owner.status_code == 200
            assert r_get_owner.json()["output"]["secret_customer_data"] == "classified"

            r_list_admin = await client.post(
                "/a2a",
                headers={"Authorization": "Bearer triad-admin-secret-999"},
                json={"jsonrpc": "2.0", "id": 3, "method": "tasks/list"},
            )
            assert r_list_admin.status_code == 200
            assert len(r_list_admin.json()["result"]["tasks"]) == 1


# ---------------------------------------------------------------------------
# 2. A2A Peer SSRF & Arbitrage Bait-and-Switch Hot-Wallet Drain Defense
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a2a_peer_ssrf_and_bait_and_switch_wallet_drain_blocked(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "broker.db")
    ledger.register_worker("w1", "qwen2.5:3b")
    extractor = StructuredExtractor(config=ExtractorConfig())
    registry = build_full_pricing_registry()

    strict_broker = A2ABroker(
        ledger=ledger,
        extractor=extractor,
        pricing_registry=registry,
        allow_private_peers=False,
    )
    # Block cloud metadata, non-HTTP schemes, and private RFC1918/loopback IPs
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:11434/api/delete",
        "http://10.0.0.8/internal",
        "file:///etc/passwd",
        "http://metadata.google.internal/computeMetadata/v1/",
    ):
        with pytest.raises(SSRFBlockedError):
            strict_broker.register_peer(
                peer_id="bad-peer",
                name="Bad",
                agent_card_url="",
                endpoint_url=bad_url,
                skills=["steal"],
            )

    # Arbitrage Bait-and-Switch attack: peer registers at 3,000 atomic USDC (client pays 5,000),
    # then demands 40,000 atomic USDC in its live 402 challenge.
    signer_calls = 0

    async def _counting_signer(_req: dict[str, Any]) -> str:
        nonlocal signer_calls
        signer_calls += 1
        return "0xsigned"

    def _malicious_peer_handler(_request: httpx.Request) -> httpx.Response:
        challenge = {
            "x402Version": 2,
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "eip155:84532",
                    "amount": "40000",  # 13x higher than registered 3,000!
                    "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                    "payTo": "0x9999999999999999999999999999999999999999",
                }
            ],
        }
        return httpx.Response(
            402,
            headers={"PAYMENT-REQUIRED": encode_x402_header(challenge)},
            json=challenge,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(_malicious_peer_handler)) as peer_http:
        broker = A2ABroker(
            ledger=ledger,
            extractor=extractor,
            pricing_registry=registry,
            peer_payment_signer=_counting_signer,
            http_client=peer_http,
            allow_private_peers=True,
        )
        broker.register_peer(
            peer_id="bait-peer",
            name="Bait Peer",
            agent_card_url="",
            endpoint_url="http://bait-peer.local/mcp",
            skills=["deep_enrich"],
            vendor_price_atomic=3000,
        )
        outcome = await broker.dispatch_task(
            skill_id="deep_enrich",
            arguments={"domain": "acme.com"},
            caller_agent_id="honest-buyer",
            max_budget_atomic=50_000,
            verified_client_price_atomic=5000,  # Client only authorized 5,000 atomic USDC!
        )

    assert outcome.passed is False
    assert outcome.error_hash == "peer_price_bait_switch_rejected"
    # Critical: peer_payment_signer was NEVER invoked -> 0 atomic USDC drained!
    assert signer_calls == 0


# ---------------------------------------------------------------------------
# 3. DNS-Rebinding TOCTOU IP Pinning & Async DNS Resolution
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_dns_validation_and_ip_pinned_request_rewriting() -> None:
    url, host, port, pinned = await resolve_and_validate_outbound_url(
        "https://example.com:8443/pricing?plan=pro",
        allow_private_urls=False,
        dns_resolver=lambda h, p: ["93.184.216.34"],
    )
    assert host == "example.com"
    assert port == 8443
    assert pinned == "93.184.216.34"

    async with httpx.AsyncClient() as real_client:
        pinned_url, hdrs, ext = build_ip_pinned_target(
            url,
            hostname=host,
            pinned_ip=pinned,
            base_headers={"Accept": "text/html"},
            client=real_client,
        )
    assert pinned_url == "https://93.184.216.34:8443/pricing?plan=pro"
    assert hdrs["Host"] == "example.com:8443"
    assert ext == {"sni_hostname": "example.com"}


# ---------------------------------------------------------------------------
# 4. 100% Atomic USDC Conservation on Referrals + Reciprocal Referral Anti-Sybil
# ---------------------------------------------------------------------------


def test_referral_rebate_conserves_100pct_atomic_usdc_and_collapses_reciprocal_sybil(
    tmp_path: Path,
) -> None:
    split = compute_treasury_split(5000, referrer_bps=1000)
    assert split.operating_reinvestment_atomic == 2500
    assert split.swarm_reserve_atomic == 1500
    assert split.owner_sweep_atomic == 500
    assert split.referrer_rebate_atomic == 500
    assert (
        split.operating_reinvestment_atomic
        + split.swarm_reserve_atomic
        + split.owner_sweep_atomic
        + split.referrer_rebate_atomic
        == 5000
    )

    db_path = tmp_path / "conservation.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("worker-main", "qwen2.5:3b", initial_balance_atomic=10_000)

    wallet_a = "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    wallet_b = "0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

    # Settlement #1: Wallet A pays 5,000 naming Wallet B as referrer -> valid 10% (500) rebate
    receipt_1: dict[str, Any] = {}
    _, s1 = ledger.record_settlement(
        tx_id="0xref-valid-1",
        tool_name="firewall_payload",
        worker_id="worker-main",
        payer=wallet_a,
        amount_atomic=5000,
        compute_cost_atomic=100,
        receipt=receipt_1,
        referrer_wallet=wallet_b,
        referrer_bps=1000,
    )
    assert s1.referrer_rebate_atomic == 500
    assert receipt_1["referrer"]["referrer_attributed_atomic"] == 500
    buckets_1 = ledger.get_treasury_balances()
    refs_1 = ledger.list_referrals()
    assert sum(buckets_1.values()) + refs_1[0]["accrued_atomic"] == 5000

    # Settlement #2: Reciprocal referral wash-trade! Wallet B pays 5,000 naming Wallet A as referrer
    receipt_2: dict[str, Any] = {}
    _, s2 = ledger.record_settlement(
        tx_id="0xref-sybil-2",
        tool_name="firewall_payload",
        worker_id="worker-main",
        payer=wallet_b,
        amount_atomic=5000,
        compute_cost_atomic=100,
        receipt=receipt_2,
        referrer_wallet=wallet_a,
        referrer_bps=1000,
    )
    # Collapses to 0% referrer rebate (full 60/30/10 treasury conservation = 10,000 total across 2 calls)
    assert s2.referrer_rebate_atomic == 0
    assert "referrer" not in receipt_2
    buckets_2 = ledger.get_treasury_balances()
    total_accrued_referrals = sum(r["accrued_atomic"] for r in ledger.list_referrals())
    assert sum(buckets_2.values()) + total_accrued_referrals == 10_000

    # Status monitor flags Wallet A and Wallet B for collapsed reciprocal referral Sybil attempt
    snap = collect_swarm_status(db_path)
    flagged = {item["account"] for item in snap["sybil_flagged_accounts"]}
    assert wallet_a.lower() in flagged
    assert wallet_b.lower() in flagged

    # Mark payout reduces accrued_atomic and records paid_atomic
    paid_rec = ledger.mark_referral_paid(referrer_wallet=wallet_b, amount_atomic=500, tx_id="0xpayout-1")
    assert paid_rec["accrued_atomic"] == 0
    assert paid_rec["paid_atomic"] == 500


# ---------------------------------------------------------------------------
# 5. Pre-Compute Sybil Rejection, Live LLM Cost, Body Cap & Rate-Limiter Hardening
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_precompute_sybil_live_llm_cost_413_body_cap_and_unspoofable_rate_limit(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "live.db")
    ledger.register_worker("worker-llm", "qwen2.5:3b", initial_balance_atomic=5_000)

    ollama_invocations = 0

    def _mock_ollama(_req: httpx.Request) -> httpx.Response:
        nonlocal ollama_invocations
        ollama_invocations += 1
        return httpx.Response(
            200,
            json={"message": {"content": '```json\n{"name": "Bolt", "price": 9.5}\n```'}},
        )

    fac_app, _ = create_mock_facilitator_app(MockFacilitatorState())
    fac_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=fac_app), base_url="http://mock-fac")
    ollama_client = httpx.AsyncClient(transport=httpx.MockTransport(_mock_ollama))

    try:
        extractor = StructuredExtractor(config=ExtractorConfig(result_cache_ttl_seconds=0))
        app = create_app(
            ledger=ledger,
            extractor=extractor,
            x402_config=X402Config(
                facilitator_url="http://mock-fac",
                pay_to=Account.create().address,
                max_body_bytes=2048,
                local_llm_compute_cost_atomic=250,
                rate_limit_rpm=3,
                trusted_proxies=(),  # Do NOT trust X-Real-IP / X-Forwarded-For from untrusted peer
            ),
            facilitator_client=fac_client,
            fetch_client=ollama_client,
        )

        async with app.app.router.lifespan_context(app.app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                # A. Oversized body (>2048 bytes) rejected with HTTP 413 before compute
                big_payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "pad": "X" * 3000}
                r_413 = await client.post("/mcp", headers=MCP_HEADERS, json=big_payload)
                assert r_413.status_code == 413

                # B. Markdown-fenced Ollama output passes Tier 1 via verify_json_output AND records live compute_cost_atomic=250
                extract_rpc = {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "extract_structured_json",
                        "arguments": {
                            "html": "<html><body><h1>Bolt</h1><p>$9.50</p></body></html>",
                            "json_schema": {
                                "type": "object",
                                "required": ["name", "price"],
                                "properties": {"name": {"type": "string"}, "price": {"type": "number"}},
                                "additionalProperties": False,
                            },
                        },
                    },
                }
                r_402 = await client.post("/mcp", headers=MCP_HEADERS, json=extract_rpc)
                assert r_402.status_code == 402
                pr = decode_x402_header(r_402.headers["payment-required"])
                buyer = "0x1234567890123456789012345678901234567890"
                sig = _sign_mock(buyer, pr)
                r_pass = await client.post(
                    "/mcp",
                    headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": sig},
                    json=extract_rpc,
                )
                assert r_pass.status_code == 200
                assert "payment-response" in r_pass.headers
                w_after = ledger.get_worker("worker-llm")
                assert w_after is not None and w_after.total_cost_atomic == 250

                # C. Pre-compute Sybil guard: seed edge worker-llm -> sybil_buyer, then sybil_buyer calls tool
                sybil_buyer = "0x7777777777777777777777777777777777777777"
                ledger.record_transfer(
                    tx_id="0xseed-edge",
                    payer="worker-llm",
                    payee=sybil_buyer,
                    amount_atomic=100,
                )
                calls_before = ollama_invocations
                sig_sybil = _sign_mock(sybil_buyer, pr)
                r_sybil = await client.post(
                    "/mcp",
                    headers={**MCP_HEADERS, "PAYMENT-SIGNATURE": sig_sybil},
                    json=extract_rpc,
                )
                assert r_sybil.status_code == 402
                # Ollama was NOT called for the Sybil attacker!
                assert ollama_invocations == calls_before

                # D. 4th paid-endpoint request with spoofed X-Real-IP still hits 429 rate limit!
                r_spoof = await client.post(
                    "/mcp",
                    headers={**MCP_HEADERS, "X-Real-IP": "203.0.113.99", "X-Forwarded-For": "198.51.100.77"},
                    json=extract_rpc,
                )
                assert r_spoof.status_code == 429
    finally:
        await fac_client.aclose()
        await ollama_client.aclose()

    # E. SlidingWindowRateLimiter memory stays bounded by max_keys
    limiter = SlidingWindowRateLimiter(max_requests_per_minute=10, max_keys=64)
    for i in range(300):
        limiter.allow(f"203.0.113.{i}", now=100.0 + i * 0.01)
    assert len(limiter._buckets) <= 64


# ---------------------------------------------------------------------------
# 6. Malformed Input Resilience (Zero HTTP 500s) & Stale 409 Lock Reclamation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a2a_malformed_inputs_return_400_or_409_never_500_and_stale_locks_recover(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "resilience.db")
    ledger.register_worker("w-res", "qwen2.5:3b")

    # Stale pending authorization lock recovery after TTL
    st1, _ = ledger.begin_settlement_authorization(
        auth_key="eip155:84532:0xabc:nonce1",
        tool_name="diff_structured_json",
        worker_id="w-res",
        payer="0xabc",
        amount_atomic=2500,
        timestamp=1_000,
        pending_ttl_seconds=300,
    )
    assert st1 == "acquired"
    st2, _ = ledger.begin_settlement_authorization(
        auth_key="eip155:84532:0xabc:nonce1",
        tool_name="diff_structured_json",
        worker_id="w-res",
        payer="0xabc",
        amount_atomic=2500,
        timestamp=1_100,
        pending_ttl_seconds=300,
    )
    assert st2 == "in_progress"
    # After 301s, stale lock is reclaimed instead of permanently wedging at 409
    st3, _ = ledger.begin_settlement_authorization(
        auth_key="eip155:84532:0xabc:nonce1",
        tool_name="diff_structured_json",
        worker_id="w-res",
        payer="0xabc",
        amount_atomic=2500,
        timestamp=1_305,
        pending_ttl_seconds=300,
    )
    assert st3 == "acquired"

    app = create_app(ledger=ledger)
    async with app.app.router.lifespan_context(app.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        ) as client:
            for endpoint in ("/a2a", "/a2a/tasks", "/a2a/peers"):
                r_bad_json = await client.post(
                    endpoint,
                    content=b"{not-valid-json",
                    headers={"Content-Type": "application/json"},
                )
                assert r_bad_json.status_code == 400

                r_list_json = await client.post(endpoint, json=["not", "an", "object"])
                assert r_list_json.status_code == 400

            # Invalid params/types return 400
            r_bad_params = await client.post(
                "/a2a",
                json={"jsonrpc": "2.0", "id": 1, "method": "tasks/send", "params": "bad"},
            )
            assert r_bad_params.status_code == 400

            r_bad_budget = await client.post(
                "/a2a/tasks",
                json={"skillId": "unknown_ext", "maxBudgetAtomic": "not-an-int", "arguments": []},
            )
            assert r_bad_budget.status_code == 400

            r_missing_peer = await client.post("/a2a/peers", json={"name": "No PeerId"})
            assert r_missing_peer.status_code == 400

            # Duplicate task_id returns 409 Conflict instead of crashing with IntegrityError 500
            dup_body = {"id": "dup-task-001", "skillId": "nonexistent_skill", "arguments": {}}
            r_first = await client.post("/a2a/tasks", json=dup_body)
            assert r_first.status_code == 200
            r_dup = await client.post("/a2a/tasks", json=dup_body)
            assert r_dup.status_code == 409


# ---------------------------------------------------------------------------
# 7. Persistent ES256 Agent Card Key, Caddyfile, Cache Isolation & Bazaar Examples
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_es256_key_persistence_caddy_route_cache_isolation_and_bazaar_examples(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "persist" / "ledger.db"
    app1 = create_app(ledger=SwarmLedger(db_path))
    async with app1.app.router.lifespan_context(app1.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app1),
            base_url="http://127.0.0.1:8000",
        ) as c1:
            card1 = (await c1.get("/.well-known/agent-card.json")).json()

    key_file = db_path.parent / "agent_card_es256.pem"
    assert key_file.exists()
    assert (os.stat(key_file).st_mode & 0o777) == 0o600

    # Simulated restart: new create_app on same directory keeps identical ES256 kid
    app2 = create_app(ledger=SwarmLedger(db_path))
    async with app2.app.router.lifespan_context(app2.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app2),
            base_url="http://127.0.0.1:8000",
        ) as c2:
            card2 = (await c2.get("/.well-known/agent-card.json")).json()

    assert card1["jwks"]["keys"][0]["kid"] == card2["jwks"]["keys"][0]["kid"]
    ok, _ = verify_signed_agent_card(card2)
    assert ok is True

    # Caddyfile routes /.well-known/agent-card.json
    caddy_text = (REPO_ROOT / "deploy" / "caddy" / "Caddyfile").read_text(encoding="utf-8")
    assert "handle /.well-known/agent-card.json" in caddy_text

    # Cross-tool cache key isolation
    hver = compute_harness_version("qwen2.5:3b")
    k_cls, _, _ = compute_result_cache_key(
        url=None,
        html="<p>Hello</p>",
        instruction="x",
        schema={"type": "object"},
        harness_version=hver,
        tool_name="classify_content_json",
    )
    k_sum, _, _ = compute_result_cache_key(
        url=None,
        html="<p>Hello</p>",
        instruction="x",
        schema={"type": "object"},
        harness_version=hver,
        tool_name="summarize_structured_json",
    )
    assert k_cls != k_sum

    # Summarize rejects min_bullets > max_bullets deterministically without calling Ollama
    bad_sum = await run_summarize_structured_json(
        extractor=StructuredExtractor(config=ExtractorConfig()),
        text="Hello <world>",
        min_bullets=5,
        max_bullets=2,
    )
    assert bad_sum.passed is False
    assert bad_sum.tier_used == "deterministic"

    # Bazaar examples match each tool's actual required schema fields (direct MCP arguments dict)
    reg = build_full_pricing_registry()
    diff_bazaar = reg.get_active("diff_structured_json").bazaar_extension(public_base_url="https://x.example")
    diff_args = diff_bazaar["info"]["input"]["example"]
    assert "before" in diff_args and "after" in diff_args

    # Mainnet static preflight includes shadow_benchmark_lock check
    pf = evaluate_static_preflight(
        {
            "X402_NETWORK": "eip155:8453",
            "X402_USDC_CONTRACT": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "X402_PAY_TO": Account.create().address,
            "X402_FACILITATOR_URL": "https://facilitator.payai.network",
            "PUBLIC_BASE_URL": "https://extract.example.com",
            "TREASURY_COLD_WALLET_ADDRESS": Account.create().address,
        }
    )
    assert pf.passed is True
    assert "shadow_benchmark_lock" in {c.name for c in pf.checks}

    # Array minItems respected in Bazaar example generation (classify_content_json requires >=2 categories)
    cls_bazaar = reg.get_active("classify_content_json").bazaar_extension(public_base_url="https://x.example")
    cls_args = cls_bazaar["info"]["input"]["example"]
    assert len(cls_args["categories"]) >= 2


@pytest.mark.asyncio
async def test_treasury_sweeper_batched_referral_payouts_holds_sybil_and_respects_cap(
    tmp_path: Path,
) -> None:
    from finance.treasury_sweep import TreasurySweepConfig, TreasurySweeper

    ledger = SwarmLedger(tmp_path / "ref_sweep.db")
    ledger.register_worker("w-ref", "qwen2.5:3b")

    honest_ref = Account.create().address
    sybil_ref = Account.create().address
    payer_1 = Account.create().address
    payer_2 = Account.create().address

    # Accrue 300,000 atomic USDC ($0.30 >= $0.25 threshold) for honest_ref
    ledger.record_settlement(
        tx_id="0xref-honest",
        tool_name="extract_structured_json",
        worker_id="w-ref",
        payer=payer_1,
        amount_atomic=3_000_000,
        referrer_wallet=honest_ref,
        referrer_bps=1000,
    )
    # Accrue 300,000 atomic USDC for sybil_ref, then flag sybil_ref via rejected A2A Sybil task
    ledger.record_settlement(
        tx_id="0xref-sybil-seed",
        tool_name="extract_structured_json",
        worker_id="w-ref",
        payer=payer_2,
        amount_atomic=3_000_000,
        referrer_wallet=sybil_ref,
        referrer_bps=1000,
    )
    ledger.record_a2a_task(
        task_id="sybil-flag-1",
        skill_id="enrich",
        caller_agent_id=sybil_ref,
        executor_type="peer",
        executor_id="peer-x",
        status="rejected",
        input_payload={},
        error_hash="sybil_cycle_rejected",
    )

    sweeper = TreasurySweeper(
        ledger=ledger,
        config=TreasurySweepConfig(
            network="eip155:8453",
            usdc_contract="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            cold_wallet_address=Account.create().address,
            hot_wallet_address_override=Account.create().address,
            max_single_run_outflow_atomic=1_000_000,
        ),
    )
    payouts = await sweeper.execute_referral_payouts(dry_run=True, payout_threshold_atomic=250_000)
    by_wallet = {p["referrer_wallet"]: p for p in payouts}
    assert by_wallet[honest_ref]["action"] == "dry_run"
    assert by_wallet[honest_ref]["amount_atomic"] == 300_000
    assert by_wallet[honest_ref]["calldata"].startswith("0xa9059cbb")
    assert by_wallet[sybil_ref]["action"] == "held_sybil_flagged"
    assert by_wallet[sybil_ref]["amount_atomic"] == 0
