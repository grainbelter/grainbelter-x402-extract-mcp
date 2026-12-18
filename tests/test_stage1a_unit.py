"""Stage 1A unit and local-Ollama verification suite for verifier, extractor, and SQLite WAL ledger."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest

from finance.ledger import (
    ATOMIC_USDC_PER_USDC,
    NoActiveWorkersError,
    SwarmLedger,
    SybilWashTradingError,
    compute_treasury_split,
)
from swarm.extractor import (
    ExtractorConfig,
    StructuredExtractor,
    check_ollama_ready,
    clean_dom,
)
from swarm.verifier import (
    verify_json_text,
    verify_payload,
)

PRODUCT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "name": {"type": "string", "minLength": 1},
        "price_usd": {"type": "number", "minimum": 0},
        "in_stock": {"type": "boolean"},
    },
    "required": ["name", "price_usd", "in_stock"],
    "additionalProperties": False,
}

UNSATISFIABLE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "impossible_value": {
            "type": "number",
            "minimum": 100,
            "maximum": 10,
        }
    },
    "required": ["impossible_value"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# 1. swarm/verifier.py — Draft 2020-12 Hard Gate & SHA-256 error_hash
# ---------------------------------------------------------------------------


def test_verifier_passes_valid_draft_2020_12_payload() -> None:
    payload = {"name": "GPU Rig", "price_usd": 1999.95, "in_stock": True}
    res = verify_payload(payload, PRODUCT_SCHEMA)
    assert res.passed is True
    assert res.data == payload
    assert res.errors == []
    assert res.error_hash is None


def test_verifier_fails_missing_required_and_wrong_type() -> None:
    res = verify_payload({"name": "Widget", "price_usd": "free"}, PRODUCT_SCHEMA)
    assert res.passed is False
    assert res.data is None
    assert res.error_hash is not None
    assert len(res.error_hash) == 64
    validators = {e.validator for e in res.errors}
    assert "required" in validators
    assert "type" in validators


@pytest.mark.parametrize("candidate", [5, 50, 100, 10, 250, -1])
def test_verifier_rejects_unsatisfiable_schema_deterministically(candidate: int) -> None:
    res = verify_payload({"impossible_value": candidate}, UNSATISFIABLE_SCHEMA)
    assert res.passed is False
    assert res.data is None
    assert res.error_hash is not None
    assert len(res.error_hash) == 64


def test_verifier_error_hash_is_deterministic_across_instances() -> None:
    r1 = verify_payload({"name": "Alpha", "in_stock": True}, PRODUCT_SCHEMA)
    r2 = verify_payload({"name": "Beta", "in_stock": False}, PRODUCT_SCHEMA)
    r_diff = verify_payload({"price_usd": 12.5, "in_stock": True}, PRODUCT_SCHEMA)

    assert r1.passed is False and r2.passed is False and r_diff.passed is False
    assert r1.error_hash == r2.error_hash
    assert r1.error_hash != r_diff.error_hash


def test_verifier_rejects_malformed_json_and_invalid_schema() -> None:
    bad_json = verify_json_text("{not valid json", PRODUCT_SCHEMA)
    assert bad_json.passed is False
    assert bad_json.error_hash is not None
    assert bad_json.errors[0].validator == "json_decode"

    bad_schema = verify_payload({"a": 1}, {"type": "not-a-valid-json-schema-type"})
    assert bad_schema.passed is False
    assert bad_schema.error_hash is not None
    assert bad_schema.errors[0].validator == "invalid_schema"


# ---------------------------------------------------------------------------
# 2. swarm/extractor.py — DOM Cleaner, Tier 1 Contract, Tier 2 Hook, Live Ollama
# ---------------------------------------------------------------------------


def test_clean_dom_strips_noise_and_preserves_semantic_content() -> None:
    html = """
    <html>
      <head>
        <title>Widget Store</title>
        <meta name="description" content="Best widgets on Base" />
        <style>body { color: red; }</style>
        <script>console.log("secret_tracker_noise");</script>
      </head>
      <body>
        <nav>Home | Cart | Login</nav>
        <!-- hidden html comment -->
        <main>
          <h1>Quantum Widget</h1>
          <p>Price: $49.50 — Currently In Stock.</p>
          <table>
            <tr><th>Spec</th><th>Value</th></tr>
            <tr><td>Weight</td><td>250g</td></tr>
          </table>
        </main>
        <footer>Copyright 2026</footer>
      </body>
    </html>
    """
    cleaned = clean_dom(html, max_chars=2000)
    assert "Title: Widget Store" in cleaned
    assert "Description: Best widgets on Base" in cleaned
    assert "Quantum Widget" in cleaned
    assert "Weight | 250g" in cleaned
    assert "secret_tracker_noise" not in cleaned
    assert "hidden html comment" not in cleaned
    assert "color: red" not in cleaned
    assert "Copyright 2026" not in cleaned


@pytest.mark.asyncio
async def test_extractor_sends_format_schema_and_temp_zero_to_ollama() -> None:
    captured_request: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/page":
            return httpx.Response(
                200,
                text="<html><body><h1>Node Sensor</h1><p>$19.99 In stock</p></body></html>",
            )
        if request.url.path == "/api/chat":
            captured_request.update(json.loads(request.content.decode("utf-8")))
            return httpx.Response(
                200,
                json={
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {"name": "Node Sensor", "price_usd": 19.99, "in_stock": True}
                        ),
                    }
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    cfg = ExtractorConfig(
        ollama_base_url="http://ollama.local",
        ollama_model="qwen2.5:3b",
        tier2_enabled=False,
        allow_private_urls=True,
    )
    extractor = StructuredExtractor(config=cfg)

    async with httpx.AsyncClient(transport=transport) as client:
        result = await extractor.extract(
            url="http://site.local/page",
            schema=PRODUCT_SCHEMA,
            instruction="Extract product details.",
            http_client=client,
        )

    assert result.passed is True
    assert result.tier_used == "tier1"
    assert result.data == {"name": "Node Sensor", "price_usd": 19.99, "in_stock": True}
    assert captured_request["model"] == "qwen2.5:3b"
    assert captured_request["format"] == PRODUCT_SCHEMA
    assert captured_request["options"]["temperature"] == 0.0
    assert captured_request["stream"] is False


@pytest.mark.asyncio
async def test_extractor_tier2_escalation_hook_only_when_enabled() -> None:
    def failing_tier1_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"message": {"role": "assistant", "content": json.dumps({"name": "Broken"})}},
        )

    async def tier2_hook(cleaned_dom: str, schema: dict[str, Any], instruction: str | None, t1: Any) -> dict[str, Any]:
        assert t1.passed is False
        return {"name": "Recovered Widget", "price_usd": 42.0, "in_stock": True}

    transport = httpx.MockTransport(failing_tier1_handler)

    # Disabled: should fail at Tier 1 without escalating
    disabled_ext = StructuredExtractor(
        config=ExtractorConfig(ollama_base_url="http://ollama.local", tier2_enabled=False),
        tier2_hook=tier2_hook,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        r_disabled = await disabled_ext.extract(
            html="<p>Recovered Widget $42 in stock</p>",
            schema=PRODUCT_SCHEMA,
            http_client=client,
        )
    assert r_disabled.passed is False
    assert r_disabled.escalated is False
    assert r_disabled.verification.error_hash is not None

    # Enabled: should escalate to Tier 2 and pass hard gate
    enabled_ext = StructuredExtractor(
        config=ExtractorConfig(ollama_base_url="http://ollama.local", tier2_enabled=True),
        tier2_hook=tier2_hook,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        r_enabled = await enabled_ext.extract(
            html="<p>Recovered Widget $42 in stock</p>",
            schema=PRODUCT_SCHEMA,
            http_client=client,
        )
    assert r_enabled.passed is True
    assert r_enabled.escalated is True
    assert r_enabled.tier_used == "tier2"
    assert r_enabled.data == {"name": "Recovered Widget", "price_usd": 42.0, "in_stock": True}


@pytest.mark.asyncio
async def test_live_ollama_tier1_extraction_passes_draft_2020_12_gate() -> None:
    """Verify the active local Ollama daemon + qwen2.5:3b model performs valid structured extraction."""
    base_url = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    model = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")

    status = await check_ollama_ready(base_url=base_url, model=model)
    assert status["reachable"] is True
    assert status["model_available"] is True, f"Expected {model} in {status['installed_models']}"

    sample_html = """
    <html>
      <head><title>Aether Compute Module</title></head>
      <body>
        <main>
          <h1>Aether Compute Module</h1>
          <p>Retail price: 249.50 USD</p>
          <p>Availability: In stock and ready to ship.</p>
        </main>
      </body>
    </html>
    """
    extractor = StructuredExtractor(
        config=ExtractorConfig(ollama_base_url=base_url, ollama_model=model, ollama_timeout_seconds=120)
    )
    result = await extractor.extract(
        html=sample_html,
        schema=PRODUCT_SCHEMA,
        instruction="Extract the product name, USD price as a number, and boolean stock status.",
    )
    assert result.passed is True, f"Live Ollama extraction failed: {result.verification.errors}"
    assert result.tier_used == "tier1"
    assert isinstance(result.data, dict)
    assert "Aether" in result.data["name"]
    assert pytest.approx(result.data["price_usd"], rel=1e-3) == 249.5
    assert result.data["in_stock"] is True


# ---------------------------------------------------------------------------
# 3. finance/ledger.py — SQLite WAL, Atomic USDC, ROI, Circuit Breaker,
#    Bankruptcy Culling, 60/30/10 Split, Anti-Sybil Wash-Trading Graph
# ---------------------------------------------------------------------------


def test_ledger_uses_wal_mode_and_enforces_integer_atomic_usdc(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db")
    assert ledger.get_journal_mode() == "wal"
    assert ATOMIC_USDC_PER_USDC == 1_000_000

    ledger.register_worker("worker-alpha", "qwen2.5:3b", initial_balance_atomic=50_000)

    with pytest.raises(TypeError):
        ledger.record_settlement(
            tx_id="tx-float",
            tool_name="extract_structured_json",
            worker_id="worker-alpha",
            payer="0xclient1",
            amount_atomic=0.005,  # type: ignore[arg-type]
        )


def test_treasury_split_60_30_10_conservation_and_accounting(tmp_path: Path) -> None:
    split_5000 = compute_treasury_split(5000)
    assert split_5000.operating_reinvestment_atomic == 3000
    assert split_5000.swarm_reserve_atomic == 1500
    assert split_5000.owner_sweep_atomic == 500
    assert (
        split_5000.operating_reinvestment_atomic
        + split_5000.swarm_reserve_atomic
        + split_5000.owner_sweep_atomic
        == 5000
    )

    # Odd amount conservation (zero rounding dust lost)
    split_odd = compute_treasury_split(1001)
    assert (
        split_odd.operating_reinvestment_atomic
        + split_odd.swarm_reserve_atomic
        + split_odd.owner_sweep_atomic
        == 1001
    )

    ledger = SwarmLedger(tmp_path / "ledger.db")
    ledger.register_worker("worker-1", "qwen2.5:3b", initial_balance_atomic=10_000)
    worker, split = ledger.record_settlement(
        tx_id="tx-settle-1",
        tool_name="extract_structured_json",
        worker_id="worker-1",
        payer="0xpayerA",
        amount_atomic=5000,
        compute_cost_atomic=200,
    )
    assert split.operating_reinvestment_atomic == 3000
    assert worker.balance_atomic == 10_000 + 3000 - 200
    assert worker.total_revenue_atomic == 5000
    assert worker.total_cost_atomic == 200
    assert worker.success_count == 1

    buckets = ledger.get_treasury_balances()
    assert buckets == {
        "operating_reinvestment": 3000,
        "swarm_reserve": 1500,
        "owner_sweep": 500,
    }


def test_roi_fitness_routing_selects_highest_roi_active_worker(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db")
    ledger.register_worker("worker-low-roi", "qwen2.5:3b", initial_balance_atomic=50_000)
    ledger.register_worker("worker-high-roi", "qwen2.5:3b", initial_balance_atomic=50_000)

    # worker-low-roi: 5000 revenue / 2500 cost => ROI = 1.0
    ledger.record_settlement(
        tx_id="tx-low",
        tool_name="extract_structured_json",
        worker_id="worker-low-roi",
        payer="0xclientA",
        amount_atomic=5000,
        compute_cost_atomic=2500,
    )
    # worker-high-roi: 5000 revenue / 500 cost => ROI = 9.0
    ledger.record_settlement(
        tx_id="tx-high",
        tool_name="extract_structured_json",
        worker_id="worker-high-roi",
        payer="0xclientB",
        amount_atomic=5000,
        compute_cost_atomic=500,
    )

    best = ledger.route_best_worker()
    assert best.worker_id == "worker-high-roi"


def test_circuit_breaker_freezes_worker_on_3x_identical_error_hash(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db", circuit_breaker_threshold=3)
    ledger.register_worker("worker-cb", "qwen2.5:3b", initial_balance_atomic=50_000)
    ledger.register_worker("worker-backup", "qwen2.5:3b", initial_balance_atomic=50_000)

    err_a = verify_payload({"impossible_value": 50}, UNSATISFIABLE_SCHEMA).error_hash
    err_b = verify_payload({"name": "Missing Price", "in_stock": True}, PRODUCT_SCHEMA).error_hash
    assert err_a is not None and err_b is not None and err_a != err_b

    # 2 failures with err_a from distinct payers, then 1 failure with err_b resets consecutive counter
    w = ledger.record_failure(
        tx_id="f1", tool_name="extract_structured_json", worker_id="worker-cb", error_hash=err_a,
        payer="0x1111111111111111111111111111111111111111",
    )
    assert w.status == "active" and w.consecutive_error_count == 1
    w = ledger.record_failure(
        tx_id="f2", tool_name="extract_structured_json", worker_id="worker-cb", error_hash=err_a,
        payer="0x2222222222222222222222222222222222222222",
    )
    assert w.status == "active" and w.consecutive_error_count == 2
    w = ledger.record_failure(
        tx_id="f3", tool_name="extract_structured_json", worker_id="worker-cb", error_hash=err_b,
        payer="0x3333333333333333333333333333333333333333",
    )
    assert w.status == "active" and w.consecutive_error_count == 1

    # Now 3 consecutive failures with err_a across >=2 distinct payers trip the circuit breaker
    w = ledger.record_failure(
        tx_id="f4", tool_name="extract_structured_json", worker_id="worker-cb", error_hash=err_a,
        payer="0x4444444444444444444444444444444444444444",
    )
    assert w.status == "active" and w.consecutive_error_count == 1
    w = ledger.record_failure(
        tx_id="f5", tool_name="extract_structured_json", worker_id="worker-cb", error_hash=err_a,
        payer="0x5555555555555555555555555555555555555555",
    )
    assert w.status == "active" and w.consecutive_error_count == 2
    w = ledger.record_failure(
        tx_id="f6", tool_name="extract_structured_json", worker_id="worker-cb", error_hash=err_a,
        payer="0x6666666666666666666666666666666666666666",
    )
    assert w.status == "frozen"
    assert w.frozen_reason == f"circuit_breaker:{err_a}"

    # Frozen worker is excluded from ROI routing
    routed = ledger.route_best_worker()
    assert routed.worker_id == "worker-backup"


def test_bankruptcy_culling_excludes_insolvent_workers(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db", bankruptcy_threshold_atomic=0)
    ledger.register_worker("worker-broke", "qwen2.5:3b", initial_balance_atomic=1000)

    w = ledger.record_compute_cost(
        tx_id="cost-1",
        worker_id="worker-broke",
        cost_atomic=1000,
        tool_name="extract_structured_json",
    )
    assert w.balance_atomic == 0
    assert w.status == "bankrupt"
    assert w.frozen_reason == "bankrupt"

    with pytest.raises(NoActiveWorkersError):
        ledger.route_best_worker()


def test_anti_sybil_rejects_self_loops_reciprocal_and_ring_wash_trading(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db", sybil_window_seconds=3600)
    ledger.register_worker("agent-a", "qwen2.5:3b", initial_balance_atomic=10_000)
    ledger.register_worker("agent-b", "qwen2.5:3b", initial_balance_atomic=10_000)
    ledger.register_worker("agent-c", "qwen2.5:3b", initial_balance_atomic=10_000)

    # 1. Self-loop rejected
    with pytest.raises(SybilWashTradingError):
        ledger.record_transfer(tx_id="self-1", payer="agent-a", payee="agent-a", amount_atomic=5000)

    # 2. Direct reciprocal wash-trading (A -> B then B -> A) rejected
    ledger.record_settlement(
        tx_id="ab-1",
        tool_name="extract_structured_json",
        worker_id="agent-b",
        payer="agent-a",
        amount_atomic=5000,
    )
    with pytest.raises(SybilWashTradingError):
        ledger.record_settlement(
            tx_id="ba-1",
            tool_name="extract_structured_json",
            worker_id="agent-a",
            payer="agent-b",
            amount_atomic=5000,
        )

    # Verify rejected wash trade did NOT credit agent-a
    agent_a = ledger.get_worker("agent-a")
    assert agent_a is not None and agent_a.total_revenue_atomic == 0

    # 3. 3-hop Sybil ring (A -> B -> C -> A) rejected
    ledger.record_settlement(
        tx_id="bc-1",
        tool_name="extract_structured_json",
        worker_id="agent-c",
        payer="agent-b",
        amount_atomic=5000,
    )
    with pytest.raises(SybilWashTradingError):
        ledger.record_settlement(
            tx_id="ca-1",
            tool_name="extract_structured_json",
            worker_id="agent-a",
            payer="agent-c",
            amount_atomic=5000,
        )

    # 4. Non-cyclic DAG edge (A -> C) is still permitted
    ledger.record_settlement(
        tx_id="ac-1",
        tool_name="extract_structured_json",
        worker_id="agent-c",
        payer="agent-a",
        amount_atomic=5000,
    )
    agent_c = ledger.get_worker("agent-c")
    assert agent_c is not None and agent_c.total_revenue_atomic == 10_000
