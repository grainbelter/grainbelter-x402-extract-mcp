"""Stage 2 verification suite: evolutionary prompt optimizer, two-phase ACID treasury sweep,
and systemd/Caddy production deployment configs.
"""

from __future__ import annotations

import configparser
import json
import os
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from eth_abi import decode as abi_decode
from eth_account import Account

from finance.ledger import SwarmLedger
from finance.treasury_sweep import (
    ERC20_TRANSFER_SELECTOR,
    SweepValidationError,
    TreasurySweepConfig,
    TreasurySweeper,
    encode_erc20_transfer,
    validate_sweep_addresses,
)
from swarm.extractor import ExtractorConfig, StructuredExtractor
from swarm.optimizer import (
    DEFAULT_BENCHMARK_PATH,
    OptimizerConfig,
    SwarmOptimizer,
    load_benchmark_suite,
)

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# 1. swarm/optimizer.py — Benchmark Suite, Evolution, Reserve Budget, Live Ollama
# ---------------------------------------------------------------------------


def test_benchmark_suite_loads_and_validates_draft_2020_12() -> None:
    cases = load_benchmark_suite(DEFAULT_BENCHMARK_PATH)
    assert len(cases) >= 3
    case_ids = {c.case_id for c in cases}
    assert {"product_card_v1", "pricing_table_v1", "release_metadata_v1"}.issubset(case_ids)


@pytest.mark.asyncio
async def test_optimizer_recovers_frozen_worker_and_conserves_swarm_reserve(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db", circuit_breaker_threshold=3)
    ledger.register_worker("worker-v1", "qwen2.5:3b", initial_balance_atomic=10_000)

    # Freeze worker-v1 via 3x identical error_hash circuit breaker
    err_hash = "a" * 64
    for i in range(3):
        w = ledger.record_failure(
            tx_id=f"fail-{i}",
            tool_name="extract_structured_json",
            worker_id="worker-v1",
            error_hash=err_hash,
            payer=f"0x100000000000000000000000000000000000000{i + 1}",
        )
    assert w.status == "frozen"

    cases = load_benchmark_suite(DEFAULT_BENCHMARK_PATH)
    expected_by_snippet = {
        "Helios Micro-Router": {"product_name": "Helios Micro-Router", "price_usd": 129.95, "in_stock": True},
        "API Pricing": {"tier": "Pro", "monthly_usd": 49, "requests_per_min": 600},
        "x402-core": {"package": "x402-core", "version": "2.1.0", "is_lts": False},
    }

    def mock_ollama_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        sys_msg = body["messages"][0]["content"]
        user_msg = body["messages"][1]["content"]
        # Baseline prompt fails schema; evolved [Strategy v2] prompt passes all benchmark cases
        if "[Strategy v2]" not in sys_msg:
            return httpx.Response(200, json={"message": {"content": json.dumps({"broken": True})}})
        for snippet, payload in expected_by_snippet.items():
            if snippet in user_msg:
                return httpx.Response(200, json={"message": {"content": json.dumps(payload)}})
        return httpx.Response(200, json={"message": {"content": "{}"}})

    extractor = StructuredExtractor(
        config=ExtractorConfig(ollama_base_url="http://ollama.local", ollama_model="qwen2.5:3b")
    )
    opt_cfg = OptimizerConfig(
        eval_cost_atomic=500,
        seed_balance_atomic=1000,
        min_promotion_pass_rate=1.0,
        min_score_improvement=0.1,
    )
    optimizer = SwarmOptimizer(ledger=ledger, extractor=extractor, config=opt_cfg)

    # 1. With 0 swarm_reserve, optimizer must skip without overspending
    async with httpx.AsyncClient(transport=httpx.MockTransport(mock_ollama_handler)) as client:
        skipped = await optimizer.run_cycle(dry_run=False, cases=cases, http_client=client)
    assert skipped.action == "skipped_insufficient_reserve"

    # 2. Fund swarm_reserve via 2 settlements (2 * 5000 = 10000 -> 30% swarm_reserve = 3000)
    ledger.register_worker("worker-earner", "qwen2.5:3b", initial_balance_atomic=10_000)
    ledger.record_settlement(
        tx_id="settle-opt-1",
        tool_name="extract_structured_json",
        worker_id="worker-earner",
        payer="0xclient_opt_1",
        amount_atomic=10_000,
    )
    assert ledger.get_treasury_balances()["swarm_reserve"] == 3000

    # 3. Run optimizer cycle -> promotes worker-v1-v2-... funded atomically from swarm_reserve
    async with httpx.AsyncClient(transport=httpx.MockTransport(mock_ollama_handler)) as client:
        report = await optimizer.run_cycle(dry_run=False, cases=cases, http_client=client)

    assert report.action == "promoted"
    assert report.target_worker_id == "worker-v1"
    assert report.promoted_worker is not None
    assert report.promoted_strategy is not None
    assert report.promoted_worker.status == "active"
    assert report.promoted_worker.balance_atomic == 1000
    assert report.promoted_strategy.prompt_version == 2
    assert report.promoted_strategy.parent_worker_id == "worker-v1"
    assert report.promoted_strategy.benchmark_score == 1.0
    assert "[Strategy v2]" in report.promoted_strategy.system_prompt
    assert report.reserve_spent_atomic == 1500
    # Strict integer conservation: 3000 - 500 (eval) - 1000 (seed) == 1500
    assert ledger.get_treasury_balances()["swarm_reserve"] == 1500
    # Frozen worker stays quarantined for audit
    frozen = ledger.get_worker("worker-v1")
    assert frozen is not None and frozen.status == "frozen"


@pytest.mark.asyncio
async def test_optimizer_rejects_candidate_failing_draft_2020_12_gate(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db", circuit_breaker_threshold=3)
    ledger.register_worker("worker-bad", "qwen2.5:3b", initial_balance_atomic=10_000)
    ledger.record_settlement(
        tx_id="settle-fund",
        tool_name="extract_structured_json",
        worker_id="worker-bad",
        payer="0xclient_fund",
        amount_atomic=10_000,
    )
    for i in range(3):
        ledger.record_failure(
            tx_id=f"bad-f-{i}",
            tool_name="extract_structured_json",
            worker_id="worker-bad",
            error_hash="b" * 64,
            payer=f"0x400000000000000000000000000000000000000{i + 1}",
        )

    def always_bad_ollama(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": {"content": json.dumps({"invalid": 123})}})

    optimizer = SwarmOptimizer(
        ledger=ledger,
        extractor=StructuredExtractor(config=ExtractorConfig(ollama_base_url="http://ollama.local")),
        config=OptimizerConfig(eval_cost_atomic=500, seed_balance_atomic=1000),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(always_bad_ollama)) as client:
        report = await optimizer.run_cycle(dry_run=False, http_client=client)

    assert report.action == "rejected"
    assert report.promoted_worker is None
    assert report.reserve_spent_atomic == 500  # Eval charged, seed NOT spent
    assert ledger.get_treasury_balances()["swarm_reserve"] == 2500
    assert len(ledger.list_workers()) == 1


@pytest.mark.asyncio
async def test_optimizer_live_ollama_benchmark_dry_run(tmp_path: Path) -> None:
    """Run Stage 2 optimizer dry-run against live local Ollama (qwen2.5:3b) on the benchmark suite."""
    ledger = SwarmLedger(tmp_path / "ledger.db")
    ledger.register_worker("tier1-ollama-primary", os.getenv("OLLAMA_MODEL", "qwen2.5:3b"))

    optimizer = SwarmOptimizer(
        ledger=ledger,
        extractor=StructuredExtractor(
            config=ExtractorConfig(
                ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
                ollama_model=os.getenv("OLLAMA_MODEL", "qwen2.5:3b"),
                ollama_timeout_seconds=120.0,
            )
        ),
        config=OptimizerConfig(min_promotion_pass_rate=1.0, min_score_improvement=0.0),
    )
    report = await optimizer.run_cycle(dry_run=True, force=True)
    assert report.action == "dry_run", f"Live optimizer dry-run failed: {report.reason}"
    assert report.candidate_eval is not None
    assert report.candidate_eval.schema_pass_rate == 1.0
    assert report.candidate_eval.composite_score >= 0.90
    assert report.reserve_spent_atomic == 0


# ---------------------------------------------------------------------------
# 2. finance/treasury_sweep.py — Safety Guards, Dry-Run, Live EIP-1559 & Rollback
# ---------------------------------------------------------------------------


def test_treasury_sweep_encodes_erc20_transfer_and_blocks_unsafe_destinations() -> None:
    hot = Account.create().address
    cold = Account.create().address

    calldata = encode_erc20_transfer(cold, 5000)
    assert calldata.startswith("0x" + ERC20_TRANSFER_SELECTOR.hex())
    decoded_to, decoded_amt = abi_decode(["address", "uint256"], bytes.fromhex(calldata[10:]))
    assert decoded_to.lower() == cold.lower()
    assert decoded_amt == 5000

    with pytest.raises(SweepValidationError):
        validate_sweep_addresses("0x0000000000000000000000000000000000000000", hot)
    with pytest.raises(SweepValidationError):
        validate_sweep_addresses("0x000000000000000000000000000000000000dEaD", hot)
    with pytest.raises(SweepValidationError):
        validate_sweep_addresses(hot, hot)


@pytest.mark.asyncio
async def test_treasury_sweep_threshold_skip_dry_run_live_confirm_and_rollback(
    tmp_path: Path,
) -> None:
    ledger = SwarmLedger(tmp_path / "ledger.db")
    ledger.register_worker("worker-1", "qwen2.5:3b", initial_balance_atomic=10_000)

    hot_acct = Account.create()
    cold_addr = Account.create().address

    cfg = TreasurySweepConfig(
        network="eip155:84532",
        usdc_contract="0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        cold_wallet_address=cold_addr,
        hot_wallet_private_key=hot_acct.key.hex(),
        min_sweep_atomic_usdc=1000,
        receipt_poll_attempts=2,
        receipt_poll_interval_seconds=0.01,
    )

    # 1. Below threshold -> skipped
    ledger.record_settlement(
        tx_id="s-small",
        tool_name="extract_structured_json",
        worker_id="worker-1",
        payer="0xpayer1",
        amount_atomic=5000,  # 10% owner_sweep = 500 (< 1000)
    )
    sweeper = TreasurySweeper(ledger=ledger, config=cfg)
    r_skip = await sweeper.execute_sweep(dry_run=True)
    assert r_skip.action == "skipped"
    assert ledger.get_treasury_balances()["owner_sweep"] == 500

    # Add another settlement so owner_sweep = 1500 (>= 1000)
    ledger.record_settlement(
        tx_id="s-more",
        tool_name="extract_structured_json",
        worker_id="worker-1",
        payer="0xpayer2",
        amount_atomic=10_000,  # +1000 owner_sweep -> total 1500
    )
    assert ledger.get_treasury_balances()["owner_sweep"] == 1500

    # 2. Dry-run preview preserves bucket balance and records dry_run audit
    r_dry = await sweeper.execute_sweep(dry_run=True)
    assert r_dry.action == "dry_run"
    assert r_dry.amount_atomic == 1500
    assert r_dry.calldata is not None and r_dry.calldata.startswith("0xa9059cbb")
    assert ledger.get_treasury_balances()["owner_sweep"] == 1500

    # 3. Live broadcast revert -> atomic rollback restores exact 1500 atomic USDC!
    async def failing_rpc(method: str, params: list[Any]) -> Any:
        if method == "eth_getTransactionCount":
            return "0x1"
        if method == "eth_maxPriorityFeePerGas":
            return "0xf4240"
        if method == "eth_getBlockByNumber":
            return {"baseFeePerGas": "0x3b9aca00"}
        if method == "eth_estimateGas":
            return "0x10000"
        if method == "eth_sendRawTransaction":
            return "0x" + "11" * 32
        if method == "eth_getTransactionReceipt":
            return {"status": "0x0"}  # Reverted on-chain
        raise AssertionError(f"Unexpected RPC {method}")

    failing_sweeper = TreasurySweeper(ledger=ledger, config=cfg, rpc_caller=failing_rpc)
    r_fail = await failing_sweeper.execute_sweep(dry_run=False)
    assert r_fail.action == "failed_rolled_back"
    assert r_fail.sweep_record is not None and r_fail.sweep_record.status == "failed"
    assert ledger.get_treasury_balances()["owner_sweep"] == 1500  # Zero atomic USDC lost!

    # 4. Live broadcast confirmed -> debits owner_sweep to 0 and logs confirmed tx_hash
    broadcasted_raw_txs: list[str] = []
    expected_tx_hash = "0x" + "ab" * 32

    async def confirming_rpc(method: str, params: list[Any]) -> Any:
        if method == "eth_getTransactionCount":
            return "0x2"
        if method == "eth_maxPriorityFeePerGas":
            return "0xf4240"
        if method == "eth_getBlockByNumber":
            return {"baseFeePerGas": "0x3b9aca00"}
        if method == "eth_estimateGas":
            return "0x10000"
        if method == "eth_sendRawTransaction":
            broadcasted_raw_txs.append(params[0])
            return expected_tx_hash
        if method == "eth_getTransactionReceipt":
            return {"status": "0x1", "transactionHash": expected_tx_hash}
        raise AssertionError(f"Unexpected RPC {method}")

    live_sweeper = TreasurySweeper(ledger=ledger, config=cfg, rpc_caller=confirming_rpc)
    r_live = await live_sweeper.execute_sweep(dry_run=False)
    assert r_live.action == "confirmed"
    assert r_live.tx_hash == expected_tx_hash
    assert len(broadcasted_raw_txs) == 1 and broadcasted_raw_txs[0].startswith("0x")
    assert ledger.get_treasury_balances()["owner_sweep"] == 0
    assert ledger.get_summary()["confirmed_sweeps"] == 1
    sweep_entries = ledger.list_entries(entry_type="treasury_sweep")
    assert len(sweep_entries) == 1 and sweep_entries[0]["amount_atomic"] == -1500


# ---------------------------------------------------------------------------
# 3. deploy/systemd/* & deploy/caddy/Caddyfile — Production Config Verification
# ---------------------------------------------------------------------------


def test_systemd_units_and_timers_are_valid_hardened_and_secret_free() -> None:
    systemd_dir = ROOT / "deploy" / "systemd"
    expected_files = [
        "x402-extract-mcp.service",
        "x402-optimizer.service",
        "x402-optimizer.timer",
        "x402-treasury-sweep.service",
        "x402-treasury-sweep.timer",
    ]
    hex_key_re = re.compile(r"0x[0-9a-fA-F]{64}")

    for filename in expected_files:
        path = systemd_dir / filename
        assert path.exists(), f"Missing systemd unit: {path}"
        content = path.read_text(encoding="utf-8")
        assert not hex_key_re.search(content), f"Hardcoded 64-hex key found in {filename}"

        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(content)
        assert "Unit" in parser

        if filename.endswith(".service"):
            assert "Service" in parser
            svc = parser["Service"]
            assert svc["WorkingDirectory"] == "/opt/x402-extract-mcp"
            assert svc["EnvironmentFile"] == "/opt/x402-extract-mcp/.env"
            assert svc["NoNewPrivileges"] == "true"
            assert svc["ProtectSystem"] == "strict"
            assert "/opt/x402-extract-mcp/finance" in svc["ReadWritePaths"]
            if filename == "x402-treasury-sweep.service":
                assert "--dry-run" in svc["ExecStart"]
        else:
            assert "Timer" in parser and "Install" in parser
            assert parser["Timer"]["Persistent"] == "true"


def test_caddyfile_routes_mcp_discovery_and_exposes_x402_headers() -> None:
    caddy_path = ROOT / "deploy" / "caddy" / "Caddyfile"
    assert caddy_path.exists()
    text = caddy_path.read_text(encoding="utf-8")

    assert "{$X402_DOMAIN:extract.example.com}" in text
    assert "127.0.0.1:{$PORT:8000}" in text
    assert "handle /health" in text
    assert "handle /.well-known/agent.json" in text
    assert "handle /mcp" in text
    assert "PAYMENT-REQUIRED" in text
    assert "PAYMENT-SIGNATURE" in text
    assert "PAYMENT-RESPONSE" in text
    assert "flush_interval -1" in text
    assert text.count("{") == text.count("}")
