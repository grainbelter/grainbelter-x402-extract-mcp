"""Tests for Unsatisfiable-Schema Circuit-Breaker Guard (Per-Payer Dampening & Quorum).

Verifies:
1. Single-payer unsatisfiable-schema spam across live LLM REST tools (extract_structured_json,
   classify_content_json, summarize_structured_json) is dampened, keeps worker active, debits 0 USDC,
   and records full audit trails in ledger_entries + circuit_breaker_failures.
2. Multi-payer quorum freeze (>= 2 distinct payers within CB_ERROR_WINDOW_SECONDS reaching
   CIRCUIT_BREAKER_THRESHOLD) transitions worker status to 'frozen'.
3. Missing/unknown payer wallets normalize into a single 'anonymous' bucket (cannot self-quorum).
4. Successful settlement resets consecutive_error_count and purges circuit_breaker_failures
   for that worker_id without touching other workers.
5. Sliding window expiration prevents stale failures outside CB_ERROR_WINDOW_SECONDS from
   contributing to quorum.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from finance.ledger import (
    CB_ERROR_WINDOW_SECONDS,
    CB_MIN_DISTINCT_PAYERS,
    CB_PAYER_COOLDOWN_SECONDS,
    SwarmLedger,
    _normalize_wallet,
)
from server.x402_middleware import decode_x402_header
from tests.test_rest_api_and_discovery import _build_test_app, _sign_mock_payment

PAYER_A = "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
PAYER_B = "0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
PAYER_C = "0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"


def test_cb_single_payer_dampening_and_multi_payer_quorum_freeze(tmp_path: Path) -> None:
    """Verify per-payer cooldown dampening + >=2 distinct-payer quorum freeze semantics."""
    ledger = SwarmLedger(
        tmp_path / "cb_quorum.db",
        circuit_breaker_threshold=3,
        cb_min_distinct_payers=CB_MIN_DISTINCT_PAYERS,
        cb_payer_cooldown_seconds=CB_PAYER_COOLDOWN_SECONDS,
        cb_error_window_seconds=CB_ERROR_WINDOW_SECONDS,
    )
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)
    err_hash = "deadbeef" * 8
    t0 = 1_800_000_000

    # 1. Single payer spams 5 consecutive failures within cooldown (every 10s):
    #    First hit increments consec=1; hits 2..5 are dampened -> consec stays 1, status stays 'active'.
    for idx in range(5):
        w = ledger.record_failure(
            tx_id=f"spam-{idx}",
            tool_name="extract_structured_json",
            worker_id="tier1-ollama-primary",
            error_hash=err_hash,
            payer=PAYER_A,
            timestamp=t0 + (idx * 10),
        )
        assert w.status == "active"
        assert w.consecutive_error_count == 1

    cb_rows = ledger.get_circuit_breaker_failures("tier1-ollama-primary")
    assert len(cb_rows) == 1
    assert cb_rows[0]["payer_wallet"] == PAYER_A.lower()
    assert cb_rows[0]["hit_count"] == 5

    # 2. Payer A fails again AFTER cooldown (t0 + 400s, still inside 3600s window):
    #    consec increments to 2, but distinct_payers is still 1 (< 2) -> remains active!
    w = ledger.record_failure(
        tx_id="payer-a-post-cooldown-1",
        tool_name="extract_structured_json",
        worker_id="tier1-ollama-primary",
        error_hash=err_hash,
        payer=PAYER_A,
        timestamp=t0 + 400,
    )
    assert w.status == "active"
    assert w.consecutive_error_count == 2

    # Even if Payer A fails a 3rd time after another cooldown (consec=3), quorum is STILL 1 -> stays active!
    w = ledger.record_failure(
        tx_id="payer-a-post-cooldown-2",
        tool_name="extract_structured_json",
        worker_id="tier1-ollama-primary",
        error_hash=err_hash,
        payer=PAYER_A,
        timestamp=t0 + 800,
    )
    assert w.status == "active"
    assert w.consecutive_error_count == 3

    # 3. Now distinct Payer B fails with the same error_hash within CB_ERROR_WINDOW_SECONDS:
    #    consec >= 3 AND distinct_payers == 2 >= CB_MIN_DISTINCT_PAYERS -> FREEZE!
    w = ledger.record_failure(
        tx_id="payer-b-quorum",
        tool_name="extract_structured_json",
        worker_id="tier1-ollama-primary",
        error_hash=err_hash,
        payer=PAYER_B,
        timestamp=t0 + 810,
    )
    assert w.status == "frozen"
    assert w.frozen_reason == f"circuit_breaker:{err_hash}"


def test_cb_two_payers_exact_2_plus_1_quorum_and_success_reset(tmp_path: Path) -> None:
    """Payer A fails 2x (across cooldown) + Payer B fails 1x -> consec=3, distinct=2 -> frozen;
    success on another worker purges only that worker's circuit_breaker_failures rows."""
    ledger = SwarmLedger(tmp_path / "cb_reset.db", circuit_breaker_threshold=3)
    ledger.register_worker("worker-1", "qwen2.5:3b", initial_balance_atomic=50_000)
    ledger.register_worker("worker-2", "qwen2.5:3b", initial_balance_atomic=50_000)
    err_hash = "cafebabe" * 8
    t0 = 1_800_000_000

    # Seed worker-2 with 1 failure so we can verify worker-1 success does NOT delete worker-2's row
    ledger.record_failure(
        tx_id="w2-f1",
        tool_name="extract_structured_json",
        worker_id="worker-2",
        error_hash=err_hash,
        payer=PAYER_A,
        timestamp=t0,
    )

    # worker-1: Payer A fails once, then passes -> resets consec_error_count & purges worker-1 CB rows
    w1 = ledger.record_failure(
        tx_id="w1-pre-f1",
        tool_name="extract_structured_json",
        worker_id="worker-1",
        error_hash=err_hash,
        payer=PAYER_A,
        timestamp=t0,
    )
    assert w1.consecutive_error_count == 1
    assert len(ledger.get_circuit_breaker_failures("worker-1")) == 1

    ledger.record_settlement(
        tx_id="0xw1-pass-1",
        tool_name="extract_structured_json",
        worker_id="worker-1",
        payer=PAYER_C,
        amount_atomic=5_000,
        timestamp=t0 + 5,
    )
    w1_after_pass = ledger.get_worker("worker-1")
    assert w1_after_pass is not None
    assert w1_after_pass.consecutive_error_count == 0
    assert w1_after_pass.consecutive_error_hash is None
    assert ledger.get_circuit_breaker_failures("worker-1") == []
    # worker-2's tracked failure row remains untouched
    assert len(ledger.get_circuit_breaker_failures("worker-2")) == 1

    # Now Payer A fails 2x (spaced > 300s apart within 3600s window) + Payer B fails 1x -> consec=3, distinct=2 -> frozen
    w1 = ledger.record_failure(
        tx_id="w1-q1",
        tool_name="extract_structured_json",
        worker_id="worker-1",
        error_hash=err_hash,
        payer=PAYER_A,
        timestamp=t0 + 100,
    )
    assert w1.status == "active" and w1.consecutive_error_count == 1

    w1 = ledger.record_failure(
        tx_id="w1-q2",
        tool_name="extract_structured_json",
        worker_id="worker-1",
        error_hash=err_hash,
        payer=PAYER_A,
        timestamp=t0 + 450,
    )
    assert w1.status == "active" and w1.consecutive_error_count == 2

    w1 = ledger.record_failure(
        tx_id="w1-q3",
        tool_name="extract_structured_json",
        worker_id="worker-1",
        error_hash=err_hash,
        payer=PAYER_B,
        timestamp=t0 + 460,
    )
    assert w1.status == "frozen"
    assert w1.consecutive_error_count == 3
    assert w1.frozen_reason == f"circuit_breaker:{err_hash}"


def test_cb_anonymous_normalization_and_window_expiry(tmp_path: Path) -> None:
    """Missing/unknown payers map to a single 'anonymous' bucket (cannot quorum),
    and failures outside CB_ERROR_WINDOW_SECONDS do not count toward quorum."""
    assert _normalize_wallet(None) == "anonymous"
    assert _normalize_wallet("") == "anonymous"
    assert _normalize_wallet("0xunknown") == "anonymous"
    assert _normalize_wallet("  0xAbCd  ") == "0xabcd"

    ledger = SwarmLedger(tmp_path / "cb_anon.db", circuit_breaker_threshold=3)
    ledger.register_worker("worker-anon", "qwen2.5:3b", initial_balance_atomic=50_000)
    err_hash = "11223344" * 8
    t0 = 1_800_000_000

    # 5 anonymous failures spaced > 300s apart: consec grows, but distinct_payers stays 1 -> never freezes
    for idx, raw_payer in enumerate([None, "", "0xunknown", "unknown", "anonymous"]):
        w = ledger.record_failure(
            tx_id=f"anon-{idx}",
            tool_name="extract_structured_json",
            worker_id="worker-anon",
            error_hash=err_hash,
            payer=raw_payer,
            timestamp=t0 + (idx * 400),
        )
        assert w.status == "active"

    # Window expiry test on a fresh worker: Payer A fails at t0, Payer B fails 4000s later (> 3600s window)
    ledger.register_worker("worker-exp", "qwen2.5:3b", initial_balance_atomic=50_000)
    ledger.record_failure(
        tx_id="exp-1",
        tool_name="extract_structured_json",
        worker_id="worker-exp",
        error_hash=err_hash,
        payer=PAYER_A,
        timestamp=t0,
    )
    ledger.record_failure(
        tx_id="exp-2",
        tool_name="extract_structured_json",
        worker_id="worker-exp",
        error_hash=err_hash,
        payer=PAYER_B,
        timestamp=t0 + 4000,
    )
    w_exp = ledger.record_failure(
        tx_id="exp-3",
        tool_name="extract_structured_json",
        worker_id="worker-exp",
        error_hash=err_hash,
        payer=PAYER_B,
        timestamp=t0 + 4400,
    )
    # Payer A's failure at t0 expired (> 3600s before t0 + 4400) -> only Payer B in window -> active!
    assert w_exp.status == "active"
    assert w_exp.consecutive_error_count == 3


@pytest.mark.asyncio
async def test_live_rest_single_payer_unsatisfiable_schema_spam_never_freezes_worker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end ASGI test: a single attacker submitting 5 consecutive unsatisfiable-schema
    requests to extract_structured_json / classify_content_json / summarize_structured_json
    executes tier1, debits 0 USDC, is dampened, and NEVER freezes tier1-ollama-primary."""
    from swarm.extractor import StructuredExtractor

    async def _mock_ollama_unsatisfiable(self: StructuredExtractor, **_kwargs: Any) -> str:
        # Valid JSON that always fails the caller's unsatisfiable schema (minimum=100, maximum=10)
        return json.dumps({"score": 50})

    monkeypatch.setattr(StructuredExtractor, "_invoke_ollama", _mock_ollama_unsatisfiable)

    app, ledger, fac_state, fac_client = _build_test_app(tmp_path / "unsat_rest")
    unsat_schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {"score": {"type": "integer", "minimum": 100, "maximum": 10}},
        "required": ["score"],
        "additionalProperties": False,
    }

    async with fac_client:
        async with app.app.router.lifespan_context(app.app):  # type: ignore[attr-defined]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8000",
            ) as client:
                # 5 consecutive calls to extract_structured_json from single attacker wallet
                r402 = await client.post("/api/v1/extract_structured_json", json={})
                pr = decode_x402_header(r402.headers["payment-required"])
                for _ in range(5):
                    sig = _sign_mock_payment(payer=PAYER_A, payment_required=pr)
                    resp = await client.post(
                        "/api/v1/extract_structured_json",
                        headers={"PAYMENT-SIGNATURE": sig},
                        json={"html": "<p>Score is 50</p>", "json_schema": unsat_schema},
                    )
                    assert resp.status_code == 422
                    assert resp.json()["tier_used"] == "tier1"
                    assert "payment-response" not in {k.lower() for k in resp.headers.keys()}

                # Also verify classify_content_json & summarize_structured_json spam from same attacker
                for tool_name, payload in [
                    (
                        "classify_content_json",
                        {"text": "Quarterly update", "categories": ["alpha", "beta"]},
                    ),
                    (
                        "summarize_structured_json",
                        {"text": "Quarterly update on Base Mainnet", "min_bullets": 1, "max_bullets": 2},
                    ),
                ]:
                    r402_t = await client.post(f"/api/v1/{tool_name}", json={})
                    pr_t = decode_x402_header(r402_t.headers["payment-required"])
                    for _ in range(3):
                        sig_t = _sign_mock_payment(payer=PAYER_A, payment_required=pr_t)
                        resp_t = await client.post(
                            f"/api/v1/{tool_name}",
                            headers={"PAYMENT-SIGNATURE": sig_t},
                            json=payload,
                        )
                        assert resp_t.status_code == 422

    # 0 USDC settled across all 11 spam requests; worker remains active and dampened!
    assert len(fac_state.settle_calls) == 0
    worker = ledger.get_worker("tier1-ollama-primary")
    assert worker is not None
    assert worker.status == "active"
    assert worker.frozen_reason is None
    cb_rows = ledger.get_circuit_breaker_failures("tier1-ollama-primary")
    assert len(cb_rows) >= 1
    assert all(row["payer_wallet"] == PAYER_A.lower() for row in cb_rows)
    assert any(row["hit_count"] == 5 for row in cb_rows)
