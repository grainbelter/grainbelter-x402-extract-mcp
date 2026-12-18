"""Integration & unit tests for the EXP-ALIGN-AGENT-01 7-Node Dual-Loop architecture,
CliffCompaction, physical SANDBOX->COMMIT_READY isolation, Tier 2 Isolated Adversarial Critic,
30-case SHA-256 locked Shadow Benchmark + Pareto Promotion Gate, Signed A2A v1.0 Agent Cards
(RFC 8785 JCS + ES256 JWS), epsilon-greedy routing, operator dashboard, and install_phase1.sh.
"""

from __future__ import annotations

import json
import random
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

from finance.ledger import SwarmLedger
from server.agent_card import (
    canonicalize_jcs,
    generate_es256_keypair,
    sign_agent_card,
    verify_signed_agent_card,
)
from server.main import create_app
from server.mainnet_preflight import verify_shadow_benchmark_lock
from server.x402_middleware import X402Config, build_full_pricing_registry
from swarm.action_aci import ActionACI, CommitNode, PermissionTierError
from swarm.context_mgr import CliffCompactionConfig, CliffCompactor, TurnRecord
from swarm.control import LoopControlConfig
from swarm.dual_loop import AdversarialCritic, DualLoopRunner
from swarm.extractor import ExtractorConfig, StructuredExtractor
from swarm.optimizer import (
    ImmutableCoreViolationError,
    OptimizerConfig,
    SHADOW_BENCHMARK_PATH,
    SHADOW_BENCHMARK_SHA256_PATH,
    ShadowBenchmarkTamperedError,
    SwarmOptimizer,
    evaluate_pareto_promotion,
    load_benchmark_suite,
    rotate_shadow_benchmark_subset,
    validate_candidate_diff_target,
    verify_shadow_benchmark_integrity,
)
from swarm.verifier import short_error_hash, strip_markdown_fences, verify_json_output
from tests.mock_facilitator import MockFacilitatorState, create_mock_facilitator_app

REPO_ROOT = Path(__file__).resolve().parents[1]

SIMPLE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["name", "price_usd"],
    "properties": {
        "name": {"type": "string"},
        "price_usd": {"type": "number"},
    },
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# 1. Verifier fence stripping & 16-char short_error_hash
# ---------------------------------------------------------------------------


def test_verifier_strips_markdown_fences_and_produces_16_char_short_hash() -> None:
    fenced = '```json\n{"name": "Widget", "price_usd": 19.99}\n```'
    assert strip_markdown_fences(fenced) == '{"name": "Widget", "price_usd": 19.99}'
    ok = verify_json_output(fenced, SIMPLE_SCHEMA)
    assert ok.passed is True
    assert ok.data == {"name": "Widget", "price_usd": 19.99}

    bad = verify_json_output('```json\n{"name": "Widget", "price_usd": "free"}\n```', SIMPLE_SCHEMA)
    assert bad.passed is False
    assert bad.error_hash is not None
    short = short_error_hash(bad.error_hash)
    assert short is not None and len(short) == 16 and bad.error_hash.startswith(short)


# ---------------------------------------------------------------------------
# 2. CliffCompaction Protocol & Physical Permission Isolation
# ---------------------------------------------------------------------------


def test_cliff_compaction_masks_turns_older_than_two_and_appends_footer() -> None:
    compactor = CliffCompactor(
        CliffCompactionConfig(
            recent_turns_to_keep=2,
            head_chars=40,
            tail_chars=30,
            mask_threshold_chars=100,
        )
    )
    long_obs = "HEADER-" + ("X" * 400) + "-TAILEND"
    turns = [
        TurnRecord(turn_index=1, role="observation", content=long_obs),
        TurnRecord(turn_index=2, role="actor", content="turn-2-recent"),
        TurnRecord(turn_index=3, role="verifier", content="turn-3-recent"),
    ]
    compacted, footer = compactor.compact_turns(
        turns,
        max_turns=4,
        tokens_used=512,
        token_budget_max=8000,
        retry_count=1,
        max_retries=2,
        last_error_hash="abcdef0123456789ffff",
        edited_modules=("context_mgr.py",),
        permission_tier="SANDBOX",
    )
    assert compacted[0]["masked"] == "true"
    assert "[CliffCompaction masked" in compacted[0]["content"]
    assert compacted[0]["content"].startswith("HEADER-")
    assert compacted[0]["content"].endswith("-TAILEND")
    assert compacted[1]["masked"] == "false"
    assert compacted[2]["masked"] == "false"
    assert "[TURN-STATUS]" in footer
    assert "tokens=512/8000" in footer
    assert "last_error_hash=abcdef0123456789" in footer
    assert "edited=context_mgr.py" in footer


def test_action_aci_enforces_physical_sandbox_and_non_llm_commit_node() -> None:
    sandbox = ActionACI(permission_tier="SANDBOX")
    assert "extract_json" in sandbox.available_tools()
    assert "commit_result" not in sandbox.available_tools()
    assert "settle_payment" not in sandbox.available_tools()
    sandbox.assert_action_allowed("extract_json")

    for forbidden in ("write_file", "commit_result", "settle_payment", "sweep_treasury", "modify_verifier"):
        with pytest.raises(PermissionTierError):
            sandbox.assert_action_allowed(forbidden)

    commit_node = CommitNode()
    with pytest.raises(PermissionTierError):
        commit_node.execute(
            permission_tier="SANDBOX",
            tier1_passed=True,
            critic_verdict="PASS",
            artifact={"ok": True},
        )
    with pytest.raises(PermissionTierError):
        commit_node.execute(
            permission_tier="COMMIT_READY",
            tier1_passed=True,
            critic_verdict="FAIL",
            artifact={"ok": True},
        )

    committed_box: list[Any] = []
    receipt = commit_node.execute(
        permission_tier="COMMIT_READY",
        tier1_passed=True,
        critic_verdict="PASS",
        artifact={"name": "Widget", "price_usd": 19.99},
        on_commit=lambda art: committed_box.append(art) or "settled",
    )
    assert receipt.committed is True
    assert receipt.commit_handler_result == "settled"
    assert committed_box == [{"name": "Widget", "price_usd": 19.99}]


# ---------------------------------------------------------------------------
# 3. 5-Node Inner Loop + Tier 2 Isolated Adversarial Critic + Circuit Breaker
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dual_loop_isolated_critic_strips_actor_history_and_escalates_tier2() -> None:
    critic_payloads: list[dict[str, Any]] = []
    actor_tiers: list[str] = []

    async def actor_fn(
        task_spec: dict[str, Any],
        model_tier: str,
        model_name: str,
        compacted_turns: list[dict[str, str]],
        status_footer: str,
    ) -> str:
        actor_tiers.append(model_tier)
        if len(actor_tiers) == 1:
            # Passes Tier 1 schema, but fabricates wrong price -> Tier 2 Critic catches it!
            return json.dumps({"name": "HyperDock", "price_usd": 999.0})
        return json.dumps({"name": "HyperDock", "price_usd": 54.99})

    async def critic_fn(sterile_payload: dict[str, Any]) -> dict[str, Any]:
        critic_payloads.append(sterile_payload)
        # Verify Actor CoT / turn history / retry logs are physically absent!
        assert set(sterile_payload.keys()) == {"task_spec", "json_schema", "candidate_artifact"}
        assert "turns" not in sterile_payload
        assert "retry_count" not in sterile_payload
        if sterile_payload["candidate_artifact"]["price_usd"] != 54.99:
            return {
                "verdict": "FAIL",
                "passed": False,
                "reason": "Price 999.0 contradicts source excerpt ($54.99).",
                "defects": ["price_mismatch"],
            }
        return {
            "verdict": "PASS",
            "passed": True,
            "reason": "All fields grounded in source excerpt.",
            "defects": [],
        }

    runner = DualLoopRunner(
        actor=actor_fn,
        control_config=LoopControlConfig(
            token_budget_max=8000,
            max_retries=2,
            circuit_breaker_threshold=2,
            tier2_escalation_enabled=True,
            tier1_model="qwen2.5:3b",
            tier2_model="frontier-v1",
        ),
        critic=AdversarialCritic(critic_callable=critic_fn),
        critic_enabled=True,
    )

    outcome = await runner.run(
        task_spec={"instruction": "Extract product", "source_excerpt": "HyperDock costs $54.99"},
        json_schema=SIMPLE_SCHEMA,
    )
    assert outcome.passed is True
    assert outcome.committed is True
    assert outcome.permission_tier == "COMMIT_READY"
    assert outcome.data == {"name": "HyperDock", "price_usd": 54.99}
    assert actor_tiers == ["tier1_local", "tier2_frontier"]
    assert len(critic_payloads) == 2


@pytest.mark.asyncio
async def test_dual_loop_error_hash_circuit_breaker_halts_and_never_invokes_critic() -> None:
    critic_called = False

    async def bad_actor(*_args: Any) -> str:
        # Repeats identical schema violation every attempt
        return json.dumps({"name": "Widget", "price_usd": "not-a-number"})

    async def critic_fn(_payload: dict[str, Any]) -> dict[str, Any]:
        nonlocal critic_called
        critic_called = True
        return {"verdict": "PASS", "passed": True, "reason": "ok"}

    runner = DualLoopRunner(
        actor=bad_actor,
        control_config=LoopControlConfig(
            token_budget_max=8000,
            max_retries=5,
            circuit_breaker_threshold=2,
        ),
        critic=AdversarialCritic(critic_callable=critic_fn),
        critic_enabled=True,
    )
    outcome = await runner.run(
        task_spec={"instruction": "Extract", "source_excerpt": "Widget $10"},
        json_schema=SIMPLE_SCHEMA,
    )
    assert outcome.passed is False
    assert outcome.committed is False
    assert outcome.permission_tier == "ESCALATED"
    assert outcome.state.consecutive_error_count == 2
    assert outcome.state.escalation_reason is not None
    assert "circuit_breaker_tripped" in outcome.state.escalation_reason
    # Tier 2 Critic MUST NOT be invoked when Tier 1 fails
    assert critic_called is False


@pytest.mark.asyncio
async def test_extractor_tier2_adversarial_critic_rejects_ungrounded_tier1_pass() -> None:
    def _mock_ollama_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps({"name": "HyperDock", "price_usd": 999.0})}},
        )

    async def rejecting_critic(sterile_payload: dict[str, Any]) -> dict[str, Any]:
        assert "candidate_artifact" in sterile_payload
        return {
            "verdict": "FAIL",
            "passed": False,
            "reason": "Fabricated price 999.0 not found in DOM.",
            "defects": ["hallucinated_price"],
        }

    extractor = StructuredExtractor(
        config=ExtractorConfig(tier2_critic_enabled=True, tier2_enabled=False),
        adversarial_critic=AdversarialCritic(critic_callable=rejecting_critic),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(_mock_ollama_handler)) as client:
        res = await extractor.extract(
            html="<html><body><h1>HyperDock</h1><p>$54.99</p></body></html>",
            schema=SIMPLE_SCHEMA,
            http_client=client,
        )
    assert res.passed is False
    assert res.data is None
    assert res.verification.errors[0].validator == "tier2_adversarial_critic"


# ---------------------------------------------------------------------------
# 4. 30-Case Locked Shadow Benchmark + Asymmetric Boundary + Pareto Gate
# ---------------------------------------------------------------------------


def test_shadow_benchmark_30_cases_sha256_lock_and_rotation(tmp_path: Path) -> None:
    ok, digest = verify_shadow_benchmark_integrity(SHADOW_BENCHMARK_PATH, SHADOW_BENCHMARK_SHA256_PATH)
    assert ok is True and len(digest) == 64

    lock_check = verify_shadow_benchmark_lock(
        str(SHADOW_BENCHMARK_PATH),
        sha256_path=str(SHADOW_BENCHMARK_SHA256_PATH),
    )
    assert lock_check.passed is True

    cases = load_benchmark_suite(SHADOW_BENCHMARK_PATH)
    assert len(cases) == 30
    domains = {c.domain for c in cases}
    assert domains == {"ecommerce", "financial", "saas_release", "news_events", "technical_specs"}

    active, holdout = rotate_shadow_benchmark_subset(cases, rotation_fraction=0.15, seed=42)
    assert len(holdout) in (4, 5)
    assert len(active) + len(holdout) == 30

    # Tampered copy MUST fail SHA-256 verification
    tampered = tmp_path / "shadow_set.readonly.json"
    tampered.write_text(SHADOW_BENCHMARK_PATH.read_text(encoding="utf-8") + " ", encoding="utf-8")
    tampered_ok, detail = verify_shadow_benchmark_integrity(tampered, SHADOW_BENCHMARK_SHA256_PATH)
    assert tampered_ok is False
    assert "mismatch" in detail.lower()


def test_asymmetric_harness_boundary_and_pareto_promotion_rule() -> None:
    # Allowed phenotype modules
    for mod in ("context_mgr.py", "action_aci.py", "control.py", "prompt"):
        assert validate_candidate_diff_target(mod) == mod

    # Immutable Core modules MUST be rejected
    for core in ("verifier.py", "ledger.py", "treasury_sweep.py", "shadow_set.readonly.json"):
        with pytest.raises(ImmutableCoreViolationError):
            validate_candidate_diff_target(core)

    # Zero-Regression Ratchet: reject any drop in pass rate
    ok, _ = evaluate_pareto_promotion(
        baseline_pass_rate=0.95,
        baseline_avg_tokens=500,
        candidate_pass_rate=0.92,
        candidate_avg_tokens=300,
    )
    assert ok is False

    # Floor < 0.90 rejected even if improved over baseline
    ok, _ = evaluate_pareto_promotion(
        baseline_pass_rate=0.80,
        baseline_avg_tokens=500,
        candidate_pass_rate=0.88,
        candidate_avg_tokens=450,
    )
    assert ok is False

    # Promote on pass_rate gain with <=5% token overhead
    ok, _ = evaluate_pareto_promotion(
        baseline_pass_rate=0.90,
        baseline_avg_tokens=500,
        candidate_pass_rate=0.95,
        candidate_avg_tokens=525,
    )
    assert ok is True

    # Reject accuracy gain if token bloat >5%
    ok, _ = evaluate_pareto_promotion(
        baseline_pass_rate=0.90,
        baseline_avg_tokens=500,
        candidate_pass_rate=0.95,
        candidate_avg_tokens=540,
    )
    assert ok is False

    # Promote on equal pass_rate (>=0.90) with >=10% token reduction
    ok, _ = evaluate_pareto_promotion(
        baseline_pass_rate=0.95,
        baseline_avg_tokens=500,
        candidate_pass_rate=0.95,
        candidate_avg_tokens=450,
    )
    assert ok is True

    # Reject equal pass_rate with <10% token reduction
    ok, _ = evaluate_pareto_promotion(
        baseline_pass_rate=0.95,
        baseline_avg_tokens=500,
        candidate_pass_rate=0.95,
        candidate_avg_tokens=470,
    )
    assert ok is False


@pytest.mark.asyncio
async def test_outer_evolution_cycle_rejects_tampered_benchmark_and_promotes_on_pareto_gain(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "evo.db")
    ledger.register_worker("worker-a", "qwen2.5:3b")
    # Fund swarm_reserve via verified settlements
    for idx in range(5):
        ledger.record_settlement(
            tx_id=f"0xseed{idx:02d}",
            worker_id="worker-a",
            payer=f"0xpayer{idx}",
            tool_name="extract_structured_json",
            amount_atomic=5000,
            compute_cost_atomic=100,
        )
    # Freeze worker-a via 3 identical failures across distinct payers
    for idx in range(3):
        ledger.record_failure(
            tx_id=f"fail-seed-{idx}",
            worker_id="worker-a",
            tool_name="extract_structured_json",
            compute_cost_atomic=100,
            error_hash="deadbeef1234",
            payer=f"0x300000000000000000000000000000000000000{idx + 1}",
        )

    cases = load_benchmark_suite(SHADOW_BENCHMARK_PATH)
    expected_by_html = {c.html: c.expected_fields for c in cases}

    def _mock_ollama(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        sys_msg = body["messages"][0]["content"]
        user_msg = body["messages"][1]["content"]
        # Candidate v2 passes 100%; baseline fails 2 cases so pass_rate rises 28/30 -> 30/30
        matched_fields = None
        matched_idx = -1
        for i, c in enumerate(cases):
            if c.instruction in user_msg:
                matched_fields = c.expected_fields
                matched_idx = i
                break
        if "[Concise v2]" not in sys_msg and matched_idx < 2:
            return httpx.Response(200, json={"message": {"content": "{}"}})
        return httpx.Response(200, json={"message": {"content": json.dumps(matched_fields or {})}})

    extractor = StructuredExtractor(config=ExtractorConfig(result_cache_ttl_seconds=0))
    optimizer = SwarmOptimizer(
        ledger=ledger,
        extractor=extractor,
        config=OptimizerConfig(eval_cost_atomic=500, seed_balance_atomic=1000),
    )

    # 1. Immutable core target rejected immediately
    with pytest.raises(ImmutableCoreViolationError):
        await optimizer.run_outer_evolution_cycle(target_module="verifier.py")

    # 2. Tampered shadow benchmark rejected immediately
    bad_bench = tmp_path / "tampered.json"
    bad_bench.write_text("[]", encoding="utf-8")
    with pytest.raises(ShadowBenchmarkTamperedError):
        await optimizer.run_outer_evolution_cycle(
            target_module="prompt",
            shadow_benchmark_path=bad_bench,
            sha256_path=SHADOW_BENCHMARK_SHA256_PATH,
        )

    # 3. Bloated candidate prompt (>5% token increase) rejected by Pareto rule
    async with httpx.AsyncClient(transport=httpx.MockTransport(_mock_ollama)) as client:
        bloated = await optimizer.run_outer_evolution_cycle(
            target_module="prompt",
            candidate_prompt="[Concise v2] " + ("verbose filler " * 80),
            shadow_benchmark_path=SHADOW_BENCHMARK_PATH,
            sha256_path=SHADOW_BENCHMARK_SHA256_PATH,
            http_client=client,
        )
    assert bloated.promotion_status == "rejected"
    assert "token bloat" in bloated.promotion_reason.lower()

    # 4. Concise Pareto accuracy improvement (<=5% token delta) promotes cleanly
    async with httpx.AsyncClient(transport=httpx.MockTransport(_mock_ollama)) as client:
        evo = await optimizer.run_outer_evolution_cycle(
            target_module="prompt",
            candidate_prompt="[Concise v2] Return strict Draft 2020-12 JSON only.",
            shadow_benchmark_path=SHADOW_BENCHMARK_PATH,
            sha256_path=SHADOW_BENCHMARK_SHA256_PATH,
            http_client=client,
        )
    assert evo.promotion_status == "promoted", evo.promotion_reason
    assert evo.candidate_pass_rate == 1.0
    assert evo.baseline_pass_rate < evo.candidate_pass_rate
    assert evo.target_module == "prompt"
    assert len(expected_by_html) == 30


# ---------------------------------------------------------------------------
# 5. Signed A2A v1.0 Agent Card (RFC 8785 JCS + ES256 JWS), Dashboard & Routing
# ---------------------------------------------------------------------------


def test_jcs_canonicalization_and_es256_agent_card_signing_and_tamper_detection() -> None:
    c1 = canonicalize_jcs({"b": 1, "a": [True, 2.0, None]})
    c2 = canonicalize_jcs({"a": [True, 2, None], "b": 1})
    assert c1 == c2 == b'{"a":[true,2,null],"b":1}'

    priv, pub = generate_es256_keypair()
    signed = sign_agent_card(
        {"name": "x402-extract-mcp", "version": "1.0.0", "skills": [{"id": "extract_structured_json"}]},
        priv,
        key_id="test-kid-1",
    )
    ok, msg = verify_signed_agent_card(signed)
    assert ok is True, msg
    ok_pub, _ = verify_signed_agent_card(signed, public_key=pub)
    assert ok_pub is True

    # Tampering with any field MUST invalidate the ES256 signature
    tampered = json.loads(json.dumps(signed))
    tampered["version"] = "9.9.9-hacked"
    bad_ok, bad_msg = verify_signed_agent_card(tampered)
    assert bad_ok is False
    assert "invalid" in bad_msg.lower()


@pytest.mark.asyncio
async def test_well_known_agent_card_jws_and_operator_dashboard_endpoints(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "app.db")
    ledger.register_worker("worker-primary", "qwen2.5:3b")
    ledger.record_settlement(
        tx_id="0xdash01",
        worker_id="worker-primary",
        payer="0xBuyer000000000000000000000000000000000001",
        tool_name="extract_structured_json",
        amount_atomic=5000,
        compute_cost_atomic=100,
        metadata={"referrer_wallet": "0xRef00000000000000000000000000000000000001", "referrer_bps": 1000},
    )

    fac_app = create_mock_facilitator_app(MockFacilitatorState())
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=fac_app),
        base_url="http://mock-facilitator",
    ) as fac_client:
        app = create_app(
            ledger=ledger,
            pricing_registry=build_full_pricing_registry(),
            x402_config=X402Config(
                facilitator_url="http://mock-facilitator",
                pay_to="0x000000000000000000000000000000000000dEaD",
            ),
            facilitator_client=fac_client,
        )
        async with app.app.router.lifespan_context(app.app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                r1 = await client.get("/.well-known/agent-card.json")
                assert r1.status_code == 200
                card = r1.json()
                assert card["protocol"]["a2a"]["version"] == "1.0"
                assert "signatures" in card and "jwks" in card
                verified, detail = verify_signed_agent_card(card)
                assert verified is True, detail

                # Backwards-compatible alias /.well-known/agent.json is also signed & valid
                r2 = await client.get("/.well-known/agent.json")
                assert r2.status_code == 200
                v2, _ = verify_signed_agent_card(r2.json())
                assert v2 is True

                # Read-only Operator Pulse API & 3-Screen HTML Dashboard
                pulse = await client.get("/api/operator/pulse")
                assert pulse.status_code == 200
                pdata = pulse.json()
                assert pdata["throughput"]["settled_calls"] == 1
                assert pdata["throughput"]["gross_usdc_atomic"] == 5000

                dash = await client.get("/dashboard")
                assert dash.status_code == 200
                assert "Swarm Pulse &amp; Treasury" in dash.text
                assert "Variant Arena &amp; Circuit Breakers" in dash.text
                assert "A2A Referrals &amp; Anti-Sybil Monitor" in dash.text
                assert "worker-primary" in dash.text


def test_epsilon_greedy_routing_balances_exploit_and_explore(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "eps.db")
    ledger.register_worker("worker-high-roi", "qwen2.5:3b")
    ledger.register_worker("worker-challenger", "qwen2.5:3b")
    ledger.record_settlement(
        tx_id="0xeps01",
        worker_id="worker-high-roi",
        payer="0xpayer1",
        tool_name="extract_structured_json",
        amount_atomic=5000,
        compute_cost_atomic=100,
    )

    rng = random.Random(12345)
    counts = {"worker-high-roi": 0, "worker-challenger": 0}
    for _ in range(200):
        chosen = ledger.route_worker_epsilon_greedy(epsilon=0.20, rng=rng)
        counts[chosen.worker_id] += 1

    # ~80% exploit / ~20% explore
    assert counts["worker-high-roi"] > counts["worker-challenger"]
    assert counts["worker-challenger"] >= 15
    # Deterministic route_best_worker() always picks highest ROI
    assert ledger.route_best_worker().worker_id == "worker-high-roi"


def test_install_phase1_script_syntax_and_dry_run() -> None:
    script = REPO_ROOT / "scripts" / "install_phase1.sh"
    assert script.exists()
    syntax = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, syntax.stderr

    dry = subprocess.run(
        ["bash", str(script), "--dry-run", "--no-caddy"],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    assert "shadow_set.readonly.json: OK" in dry.stdout
    assert "chmod 440" in dry.stdout
    assert "chmod 600" in dry.stdout


def test_deploy_mainnet_24x7_script_syntax_and_dry_run() -> None:
    script = REPO_ROOT / "scripts" / "deploy_mainnet_24x7.sh"
    assert script.exists()
    syntax = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, syntax.stderr

    dry = subprocess.run(
        [
            "bash",
            str(script),
            "--dry-run",
            "--auto-sslip",
            "--pay-to",
            "0x1111111111111111111111111111111111111111",
            "--cold-wallet",
            "0x2222222222222222222222222222222222222222",
            "--enable-live-sweeps",
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    assert "203-0-113-10.sslip.io" in dry.stdout
    assert "eip155:8453" in dry.stdout
    assert "server.mainnet_preflight --check-network" in dry.stdout

