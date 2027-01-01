"""Unit & integration tests for the Daily Symbiotic Growth & Multi-Stakeholder Reward Loop."""

from __future__ import annotations

import configparser
from pathlib import Path

import httpx
import pytest

from finance.ledger import MAX_DEMAND_SIGNALS_PER_CHANNEL, SwarmLedger
from scripts.swarm_status import collect_swarm_status, format_swarm_status
from server.agent_card import verify_signed_agent_card
from server.main import create_app
from server.x402_middleware import ToolPricingRegistry, X402Config, build_full_pricing_registry
from swarm.growth_strategist import GrowthStrategist, _cli as growth_cli
from swarm.optimizer import (
    IMMUTABLE_CORE_MODULES,
    ImmutableCoreViolationError,
    validate_candidate_diff_target,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


def test_demand_signals_sanitization_per_channel_quota_and_multihit_protection(tmp_path: Path) -> None:
    ledger = SwarmLedger(tmp_path / "demand.db")

    # Reject XSS, SQL/control chars, oversized identifiers, and unknown channels pre-DB
    assert ledger.record_demand_signal("mcp_unmet", "<script>alert(1)</script>") is False
    assert ledger.record_demand_signal("mcp_unmet", "bad space name") is False
    assert ledger.record_demand_signal("mcp_unmet", "x" * 81) is False
    assert ledger.record_demand_signal("unknown_channel", "valid_tool") is False
    assert ledger.list_demand_signals() == []

    # Multi-hit organic demand signal (hit_count = 3)
    for ts in (1000, 1001, 1002):
        assert ledger.record_demand_signal("mcp_unmet", "extract_pdf_invoice", now=ts) is True

    # Fill remaining 63 slots in mcp_unmet with single-hit probes
    for idx in range(MAX_DEMAND_SIGNALS_PER_CHANNEL - 1):
        assert ledger.record_demand_signal("mcp_unmet", f"probe_tool_{idx:03d}", now=2000 + idx) is True

    assert len(ledger.list_demand_signals(channel="mcp_unmet", limit=200)) == MAX_DEMAND_SIGNALS_PER_CHANNEL

    # A 65th single-hit probe evicts the oldest single-hit probe, NEVER the 3-hit organic signal
    assert ledger.record_demand_signal("mcp_unmet", "probe_overflow_new", now=5000) is True
    mcp_signals = ledger.list_demand_signals(channel="mcp_unmet", limit=200)
    assert len(mcp_signals) == MAX_DEMAND_SIGNALS_PER_CHANNEL
    assert mcp_signals[0].target_name == "extract_pdf_invoice"
    assert mcp_signals[0].hit_count == 3

    # Separate channel (a2a_unmet) has isolated quota
    assert ledger.record_demand_signal("a2a_unmet", "enrich_sec_filing", now=5001) is True
    assert len(ledger.list_demand_signals(channel="a2a_unmet")) == 1


def test_growth_strategist_protected_in_immutable_core() -> None:
    assert "growth_strategist.py" in IMMUTABLE_CORE_MODULES
    with pytest.raises(ImmutableCoreViolationError):
        validate_candidate_diff_target("swarm/growth_strategist.py")


def test_growth_strategist_cold_start_and_populated_multi_stakeholder_loop(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "growth_economy.db"
    ledger = SwarmLedger(db_path, circuit_breaker_threshold=3)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=100_000)

    # 1. Cold-start brief (0 settled calls, persist=False read-only)
    strategist = GrowthStrategist(
        db_path=db_path,
        public_base_url="https://203-0-113-10.sslip.io",
        use_llm_note=False,
    )
    cold_brief = strategist.generate_brief(persist=False, now=1_800_000_000)
    assert cold_brief.persisted is False
    assert 0.0 < cold_brief.flywheel_score <= 100.0
    assert len(cold_brief.owner_suggestions) >= 1
    assert len(cold_brief.ai_team_suggestions) >= 1
    assert len(cold_brief.partner_suggestions) >= 1
    assert len(cold_brief.market_leadership_suggestions) >= 1
    assert ledger.get_latest_growth_brief() is None  # Strictly read-only when persist=False

    # 2. Populate realistic multi-stakeholder activity:
    #    - 12 HTTP 402 challenges on extract_structured_json with only 2 settlements (<25% conversion)
    #    - Referrer wallet approaching $0.25 payout threshold
    #    - Deterministic failure cluster (zero-debit compute drain)
    #    - Unmet MCP tool & unmet A2A skill demand
    now_ts = 1_800_050_000
    referrer = "0x9999999999999999999999999999999999999999"
    buyer = "0x8888888888888888888888888888888888888888"

    for idx in range(12):
        ledger.record_demand_signal("mcp_402_challenge", "extract_structured_json", now=now_ts - 600 + idx)

    for idx in range(2):
        ledger.record_settlement(
            tx_id=f"0xgrowth-settle-{idx}",
            tool_name="extract_structured_json",
            worker_id="tier1-ollama-primary",
            payer=buyer,
            payee="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
            amount_atomic=750_000,  # 10% referral = 75,000 x 2 = 150,000 (APPROACHING 250,000)
            compute_cost_atomic=100,
            referrer_wallet=referrer,
            referrer_bps=1000,
            metadata={"cache_hit": False, "tier_used": "tier1"},
        )

    ledger.record_failure(
        tx_id="fail-growth-1",
        tool_name="extract_table_json",
        worker_id="tier1-ollama-primary",
        error_hash="errhash_table_missing_cols_01",
        compute_cost_atomic=100,
        payer=buyer,
    )
    ledger.record_demand_signal("mcp_unmet", "parse_invoice_pdf", now=now_ts - 30)
    ledger.record_demand_signal("mcp_unmet", "parse_invoice_pdf", now=now_ts - 10)
    ledger.record_demand_signal("a2a_unmet", "live_patent_search", now=now_ts - 20)

    # Run CLI --once --json and write markdown output
    md_path = tmp_path / "daily_growth_brief_latest.md"
    rc = growth_cli(
        [
            "--db",
            str(db_path),
            "--once",
            "--json",
            "--write-markdown",
            str(md_path),
        ]
    )
    assert rc == 0
    out_json = capsys.readouterr().out
    assert '"persisted": true' in out_json
    assert "owner-402-funnel-conversion" in out_json
    assert "ai-team-eliminate-zero-debit-clusters" in out_json
    assert "partners-payout-milestone-acceleration" in out_json
    assert "partners-a2a-specialist-peer-onboarding" in out_json
    assert "leadership-unmet-mcp-tool-demand" in out_json

    assert md_path.exists()
    md_text = md_path.read_text(encoding="utf-8")
    assert "Increasing Rewards for You (Owner)" in md_text
    assert "Increasing Rewards for the A.I. Team" in md_text
    assert "Increasing Rewards for Human & A.I. Partners" in md_text

    persisted = ledger.get_latest_growth_brief()
    assert persisted is not None
    assert persisted.flywheel_score > 0.0

    # swarm_status CLI includes section [6]
    snap = collect_swarm_status(db_path)
    rendered = format_swarm_status(snap)
    assert "[6] DAILY GROWTH & STAKEHOLDER REWARD LOOP" in rendered
    assert snap["unmet_demand"]["mcp"][0]["target_name"] == "parse_invoice_pdf"
    assert snap["unmet_demand"]["a2a"][0]["target_name"] == "live_patent_search"


@pytest.mark.asyncio
async def test_http_partner_discovery_unmet_demand_capture_and_operator_growth_api(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("METRICS_AUTH_TOKEN", "secret-operator-growth-token")
    monkeypatch.setenv("A2A_ADMIN_TOKEN", "secret-operator-growth-token")

    ledger = SwarmLedger(tmp_path / "http_growth.db")
    registry: ToolPricingRegistry = build_full_pricing_registry()
    app = create_app(
        ledger=ledger,
        pricing_registry=registry,
        x402_config=X402Config(
            facilitator_url="http://mock-facilitator",
            pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
            public_base_url="https://203-0-113-10.sslip.io",
        ),
    )

    auth_headers = {"Authorization": "Bearer secret-operator-growth-token"}

    async with app.app.router.lifespan_context(app.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        ) as client:
            # 1. Public /.well-known/x402.json and ES256-signed /.well-known/agent.json advertise partnerProgram
            r_x402 = await client.get("/.well-known/x402.json")
            assert r_x402.status_code == 200
            pp = r_x402.json()["partnerProgram"]
            assert pp["referralRebate"]["rebateBps"] == 1000
            assert pp["referralRebate"]["argumentName"] == "referrer_wallet"
            assert pp["a2aPeerBrokerage"]["enabled"] is True

            r_card = await client.get("/.well-known/agent.json")
            assert r_card.status_code == 200
            card = r_card.json()
            assert card["partnerProgram"]["referralRebate"]["rebateBps"] == 1000
            ok_sig, detail = verify_signed_agent_card(card)
            assert ok_sig is True, detail

            # 2. Probing an active tool without payment records mcp_402_challenge
            r_402 = await client.post(
                "/mcp",
                headers=MCP_HEADERS,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "diff_structured_json", "arguments": {"before": {}, "after": {}}},
                },
            )
            assert r_402.status_code == 402

            # 3. Probing unknown MCP tool & unknown A2A skill records unmet demand signals safely
            await client.post(
                "/mcp",
                headers=MCP_HEADERS,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "ocr_receipt_vision", "arguments": {}},
                },
            )
            await client.post(
                "/a2a",
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tasks/send",
                    "params": {"skillId": "translate_contract_es", "arguments": {}},
                },
            )

            # 4. /api/operator/growth-brief enforces Bearer auth
            r_unauth = await client.get("/api/operator/growth-brief")
            assert r_unauth.status_code == 401

            # GET is strictly read-only (does not persist when table is empty)
            r_get = await client.get("/api/operator/growth-brief", headers=auth_headers)
            assert r_get.status_code == 200
            body_get = r_get.json()
            assert body_get["persisted"] is False
            assert body_get["metrics_snapshot"]["unmet_demand"]["mcp"][0]["target_name"] == "ocr_receipt_vision"
            assert body_get["metrics_snapshot"]["unmet_demand"]["a2a"][0]["target_name"] == "translate_contract_es"
            assert ledger.get_latest_growth_brief() is None

            # POST computes and persists the daily brief (HTTP 201)
            r_post = await client.post("/api/operator/growth-brief", headers=auth_headers)
            assert r_post.status_code == 201
            assert r_post.json()["persisted"] is True
            assert ledger.get_latest_growth_brief() is not None

            # 5. Operator HTML /dashboard renders Section 4 with unmet signals cleanly
            r_dash = await client.get("/dashboard", headers=auth_headers)
            assert r_dash.status_code == 200
            html = r_dash.text
            assert "4. Daily Growth &amp; Stakeholder Reward Loop" in html
            assert "ocr_receipt_vision" in html
            assert "translate_contract_es" in html


def test_growth_strategist_systemd_units_are_hardened() -> None:
    systemd_dir = REPO_ROOT / "deploy" / "systemd"
    svc_path = systemd_dir / "x402-growth-strategist.service"
    tmr_path = systemd_dir / "x402-growth-strategist.timer"
    assert svc_path.exists() and tmr_path.exists()

    svc_parser = configparser.ConfigParser(interpolation=None)
    svc_parser.read_string(svc_path.read_text(encoding="utf-8"))
    svc = svc_parser["Service"]
    assert svc["User"] == "x402swarm"
    assert svc["Group"] == "x402swarm"
    assert svc["WorkingDirectory"] == "/opt/x402-extract-mcp"
    assert svc["EnvironmentFile"] == "/opt/x402-extract-mcp/.env"
    assert svc["NoNewPrivileges"] == "true"
    assert svc["ProtectSystem"] == "strict"
    assert "/opt/x402-extract-mcp/finance" in svc["ReadWritePaths"]
    assert "swarm.growth_strategist --once" in svc["ExecStart"]

    tmr_parser = configparser.ConfigParser(interpolation=None)
    tmr_parser.read_string(tmr_path.read_text(encoding="utf-8"))
    assert tmr_parser["Timer"]["Persistent"] == "true"


@pytest.mark.asyncio
async def test_f01_a2a_net_spread_accounting_preserves_worker_solvency_and_peer_signer(
    tmp_path: Path,
) -> None:
    from eth_account import Account

    from scripts.bazaar_manifest import build_bazaar_manifest
    from server.x402_middleware import decode_x402_header
    from swarm.a2a_broker import A2ABroker, build_eip3009_peer_payment_signer
    from swarm.extractor import ExtractorConfig, StructuredExtractor

    ledger = SwarmLedger(tmp_path / "f01_net_spread.db")
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    referrer = Account.create().address
    for idx in range(40):
        payer = f"0x{(idx + 1):040x}"
        worker, split = ledger.record_settlement(
            tx_id=f"0xa2a-spread-{idx}",
            tool_name="premium_enrichment",
            worker_id="tier1-ollama-primary",
            payer=payer,
            payee="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
            amount_atomic=13_500,
            compute_cost_atomic=10_000,
            passthrough_vendor_cost_atomic=10_000,
            referrer_wallet=referrer,
            referrer_bps=1000,
        )
        # Only the 3,500 net spread is split across treasury + referral
        assert split.gross_atomic == 3_500
        assert (
            split.operating_reinvestment_atomic
            + split.swarm_reserve_atomic
            + split.owner_sweep_atomic
            + split.referrer_rebate_atomic
            == 3_500
        )

    assert worker.status == "active"
    assert worker.balance_atomic > 50_000  # Never bankrupted by pass-through vendor payouts!
    assert worker.total_revenue_atomic == 40 * 13_500
    assert worker.total_cost_atomic == 40 * 10_000
    assert worker.net_profit_atomic == 40 * 3_500

    buckets = ledger.get_treasury_balances()
    ref_accrued = sum(int(r["accrued_atomic"]) for r in ledger.list_referrals())
    assert sum(buckets.values()) + ref_accrued == 40 * 3_500

    # Verify build_eip3009_peer_payment_signer & missing-signer guard
    extractor = StructuredExtractor(config=ExtractorConfig())
    reg = build_full_pricing_registry()
    broker_no_signer = A2ABroker(
        ledger=ledger,
        extractor=extractor,
        pricing_registry=reg,
        peer_payment_signer=None,
        allow_private_peers=True,
    )
    broker_no_signer.register_peer(
        peer_id="peer-paid-01",
        name="Paid Peer",
        agent_card_url="http://127.0.0.1:9999/.well-known/agent.json",
        endpoint_url="http://127.0.0.1:9999/mcp",
        skills=["paid_remote_skill"],
        vendor_price_atomic=4_000,
    )
    rejected_quote = await broker_no_signer.quote_delegated_skill(
        skill_id="paid_remote_skill",
        caller_agent_id="buyer-1",
    )
    assert rejected_quote is not None
    assert rejected_quote.rejected_reason == "peer_payment_signer_not_configured"

    buyer_acct = Account.create()
    signer = build_eip3009_peer_payment_signer(buyer_acct.key.hex())
    signed_b64 = await signer(
        {
            "x402Version": 2,
            "resource": {"url": "https://peer.example.com/mcp#paid_remote_skill"},
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "amount": "4000",
                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "payTo": Account.create().address,
                    "maxTimeoutSeconds": 300,
                    "extra": {"name": "USD Coin", "version": "2"},
                }
            ],
        }
    )
    decoded_sig = decode_x402_header(signed_b64)
    assert decoded_sig["payload"]["authorization"]["from"].lower() == buyer_acct.address.lower()
    assert decoded_sig["payload"]["authorization"]["value"] == "4000"

    manifest = build_bazaar_manifest(
        x402_config=X402Config(
            network="eip155:8453",
            asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
            public_base_url="https://203-0-113-10.sslip.io",
            referrer_bps=500,
        )
    )
    assert manifest["partnerProgram"]["referralRebate"]["rebateBps"] == 500
    assert manifest["partnerProgram"]["referralRebate"]["headerName"] == "X-X402-Referrer"


def test_f02_case_insensitive_referrals_prevent_split_brain(tmp_path: Path) -> None:
    db_path = tmp_path / "f02_refs.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("w1", "qwen2.5:3b", initial_balance_atomic=50_000)

    mixed = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01"
    lower = mixed.lower()
    upper = "0x" + mixed[2:].upper()

    for idx, variant in enumerate((mixed, lower, upper)):
        ledger.record_settlement(
            tx_id=f"0xref-case-{idx}",
            tool_name="validate_json_schema",
            worker_id="w1",
            payer=f"0x{(idx + 10):040x}",
            amount_atomic=100_000,
            referrer_wallet=variant,
            referrer_bps=1000,
        )

    refs = ledger.list_referrals()
    assert len(refs) == 1
    assert refs[0]["accrued_atomic"] == 30_000
    assert refs[0]["settled_count"] == 3

    brief = GrowthStrategist(db_path=db_path, use_llm_note=False).generate_brief(persist=False)
    assert brief.metrics_snapshot["partners"]["active_referrers"] == 1


@pytest.mark.asyncio
async def test_f03_post_broadcast_timeout_preserves_reservation_reconciles_and_shares_outflow_cap(
    tmp_path: Path,
) -> None:
    from eth_account import Account

    from finance.treasury_sweep import SweepValidationError, TreasurySweepConfig, TreasurySweeper

    db_path = tmp_path / "f03_sweep.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("w-sweep", "qwen2.5:3b", initial_balance_atomic=50_000)

    hot_acct = Account.create()
    cold_acct = Account.create()
    ref_acct = Account.create()

    # Accrue 400,000 owner_sweep (10%) and 400,000 referral rebate (10%) from 4,000,000 gross
    ledger.record_settlement(
        tx_id="0xsweep-seed-1",
        tool_name="extract_structured_json",
        worker_id="w-sweep",
        payer=Account.create().address,
        amount_atomic=4_000_000,
        referrer_wallet=ref_acct.address,
        referrer_bps=1000,
    )

    state = {"send_calls": 0, "receipt": None}

    async def _mock_rpc(method: str, params: list[object]) -> object:
        if method == "eth_getTransactionCount":
            return hex(state["send_calls"])
        if method == "eth_maxPriorityFeePerGas":
            return "0xf4240"
        if method == "eth_getBlockByNumber":
            return {"baseFeePerGas": "0x3b9aca00"}
        if method == "eth_estimateGas":
            return "0x11170"
        if method == "eth_sendRawTransaction":
            state["send_calls"] += 1
            return f"0x{'ab' * 31}{state['send_calls']:02x}"
        if method == "eth_getTransactionReceipt":
            return state["receipt"]
        raise AssertionError(f"Unexpected RPC {method}")

    cfg = TreasurySweepConfig(
        network="eip155:8453",
        usdc_contract="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        cold_wallet_address=cold_acct.address,
        hot_wallet_private_key=hot_acct.key.hex(),
        hot_wallet_address_override=hot_acct.address,
        min_sweep_atomic_usdc=1_000,
        max_single_run_outflow_atomic=600_000,  # Shared cap < (400k owner + 400k ref = 800k)!
        receipt_poll_attempts=2,
        receipt_poll_interval_seconds=0.0,
    )
    sweeper = TreasurySweeper(ledger=ledger, config=cfg, rpc_caller=_mock_rpc)

    # 1. Combined run with receipt=None (post-broadcast timeout):
    #    - Owner sweep broadcasts 400,000 and stays pending_confirmation (bucket NOT rolled back!)
    #    - Shared outflow cap leaves only 200,000 (< 250,000 threshold), so referral payout is deferred!
    combined = await sweeper.execute_combined_sweep_run(
        dry_run=False,
        sweep_referrals=True,
        payout_threshold_atomic=250_000,
    )
    assert combined["action"] == "pending_confirmation"
    assert combined["tx_hash"] is not None
    assert state["send_calls"] == 1
    assert ledger.get_treasury_balances()["owner_sweep"] == 0
    assert combined["referral_payouts"][0]["action"] == "deferred_outflow_cap"

    # 2. Next run after receipt mines (0x1) reconciles pending sweep WITHOUT re-broadcasting owner sweep,
    #    then broadcasts referral payout cleanly!
    state["receipt"] = {"status": "0x1"}
    combined_2 = await sweeper.execute_combined_sweep_run(
        dry_run=False,
        sweep_referrals=True,
        payout_threshold_atomic=250_000,
    )
    assert combined_2["action"] == "skipped"  # Already swept & reconciled to confirmed!
    assert len(ledger.list_treasury_sweeps(status="confirmed")) == 1
    assert combined_2["referral_payouts"][0]["action"] == "confirmed"
    assert combined_2["referral_payouts"][0]["amount_atomic"] == 400_000
    assert state["send_calls"] == 2  # Strictly 1 owner tx + 1 referral tx total!

    # 3. Mismatched SWARM_RECEIVER_PRIVATE_KEY vs X402_PAY_TO fails hard before broadcast
    bad_sweeper = TreasurySweeper(
        ledger=ledger,
        config=TreasurySweepConfig(
            network="eip155:8453",
            usdc_contract="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            cold_wallet_address=cold_acct.address,
            hot_wallet_private_key=hot_acct.key.hex(),
            hot_wallet_address_override=Account.create().address,
        ),
        rpc_caller=_mock_rpc,
    )
    with pytest.raises(SweepValidationError, match="mismatching configured X402_PAY_TO"):
        bad_sweeper._resolve_hot_wallet_address(live=True)


@pytest.mark.asyncio
async def test_f04_subnet_deduplication_64_slot_lfu_antifreeze_and_zero_settlement_bot_guard(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "f04_antidos.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("w1", "qwen2.5:3b", initial_balance_atomic=50_000)

    # 1. Fill all 64 slots in mcp_unmet with hit_count == 2 synthetic probes (1 verified buyer signal among them)
    assert ledger.record_demand_signal(
        "mcp_unmet", "verified_buyer_tool", now=1000, is_verified_buyer=True
    ) is True
    assert ledger.record_demand_signal(
        "mcp_unmet", "verified_buyer_tool", now=1001, is_verified_buyer=True
    ) is True
    for idx in range(MAX_DEMAND_SIGNALS_PER_CHANNEL - 1):
        tname = f"synthetic_2hit_{idx:03d}"
        assert ledger.record_demand_signal("mcp_unmet", tname, now=2000 + idx) is True
        assert ledger.record_demand_signal("mcp_unmet", tname, now=2100 + idx) is True

    # 65th new organic demand signal MUST NOT be locked out! It evicts oldest unverified 2-hit probe.
    assert ledger.record_demand_signal("mcp_unmet", "new_organic_demand", now=3000) is True
    names = {s.target_name for s in ledger.list_demand_signals(channel="mcp_unmet", limit=100)}
    assert "new_organic_demand" in names
    assert "verified_buyer_tool" in names
    assert "synthetic_2hit_000" not in names

    # 2. Zero-settlement 402 bot flood (50 challenges, 0 settlements) must NOT trigger owner-402-funnel-conversion
    for idx in range(50):
        ledger.record_demand_signal("mcp_402_challenge", "diff_structured_json", now=4000 + idx)
    brief = GrowthStrategist(db_path=db_path, use_llm_note=False).generate_brief(persist=False, now=5000)
    owner_ids = {s.suggestion_id for s in brief.owner_suggestions}
    assert "owner-402-funnel-conversion" not in owner_ids

    # 3. ASGI middleware deduplicates repeat probes across an entire /24 subnet within 1h
    app = create_app(
        ledger=ledger,
        pricing_registry=build_full_pricing_registry(),
        x402_config=X402Config(
            facilitator_url="http://mock-facilitator",
            pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
            public_base_url="https://198-51-100-7.sslip.io",
        ),
    )
    async with app.app.router.lifespan_context(app.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        ) as client:
            for host_last_octet in (10, 42, 200):
                await client.post(
                    "/mcp",
                    headers={**MCP_HEADERS, "X-Real-IP": f"203.0.113.{host_last_octet}"},
                    json={
                        "jsonrpc": "2.0",
                        "id": host_last_octet,
                        "method": "tools/call",
                        "params": {"name": "subnet_dedup_probe_tool", "arguments": {}},
                    },
                )
    matches = [
        s
        for s in ledger.list_demand_signals(channel="mcp_unmet", limit=100)
        if s.target_name == "subnet_dedup_probe_tool"
    ]
    assert len(matches) == 1
    assert matches[0].hit_count == 1


@pytest.mark.asyncio
async def test_f05_f06_f09_f10_optimizer_outer_loop_caddy_cors_basic_auth_and_md_sync(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import base64
    import os
    import subprocess
    import sys

    # F-05: systemd unit & CLI --shadow-outer-loop
    opt_svc = (REPO_ROOT / "deploy" / "systemd" / "x402-optimizer.service").read_text(encoding="utf-8")
    assert "--once --shadow-outer-loop" in opt_svc
    opt_proc = subprocess.run(
        [sys.executable, "-m", "swarm.optimizer", "--dry-run", "--shadow-outer-loop"],
        cwd=str(REPO_ROOT),
        env={**os.environ, "LEDGER_DB_PATH": str(tmp_path / "opt_cli.db")},
        capture_output=True,
        text=True,
        check=True,
    )
    assert '"promotion_status"' in opt_proc.stdout

    # F-06: Caddyfile CORS headers & install_phase1.sh caddy.service.d drop-in
    caddy_text = (REPO_ROOT / "deploy" / "caddy" / "Caddyfile").read_text(encoding="utf-8")
    assert 'Access-Control-Allow-Origin "*"' in caddy_text
    assert "X-X402-Referrer" in caddy_text
    assert "Authorization" in caddy_text
    assert "X-A2A-Delegation-Depth" in caddy_text
    dry_install = subprocess.run(
        ["bash", str(REPO_ROOT / "scripts" / "install_phase1.sh"), "--dry-run", "--domain", "mcp.example.com"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "caddy.service.d/x402.conf" in dry_install.stdout

    # F-09 & F-10: Basic auth on /dashboard, dynamic IP hint, 1500 R&D cycle denominator, and POST markdown sync
    monkeypatch.setenv("METRICS_AUTH_TOKEN", "basic-secret-token")
    db_path = tmp_path / "f10_dash.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("w1", "qwen2.5:3b", initial_balance_atomic=50_000)
    # 10,000 gross -> 3,000 swarm_reserve -> 3000 // (500 + 1000) == 2 funded evolution cycles
    ledger.record_settlement(
        tx_id="0xcycle-1",
        tool_name="validate_json_schema",
        worker_id="w1",
        payer="0x1234567890123456789012345678901234567890",
        amount_atomic=10_000,
    )
    strategist = GrowthStrategist(
        db_path=db_path,
        public_base_url="https://198-51-100-99.sslip.io",
        use_llm_note=False,
    )
    brief = strategist.generate_brief(persist=False)
    assert brief.metrics_snapshot["treasury"]["funded_evolution_cycles"] == 2
    assert "198.51.100.99" in brief.market_leadership_suggestions[0].recommended_action

    app = create_app(
        ledger=ledger,
        pricing_registry=build_full_pricing_registry(),
        x402_config=X402Config(
            facilitator_url="http://mock-facilitator",
            pay_to="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
            public_base_url="https://198-51-100-99.sslip.io",
        ),
    )
    async with app.app.router.lifespan_context(app.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        ) as client:
            r_401 = await client.get("/dashboard")
            assert r_401.status_code == 401
            assert "Basic" in r_401.headers.get("www-authenticate", "")

            basic_b64 = base64.b64encode(b"operator:basic-secret-token").decode("ascii")
            r_basic = await client.get("/dashboard", headers={"Authorization": f"Basic {basic_b64}"})
            assert r_basic.status_code == 200

            r_post = await client.post(
                "/api/operator/growth-brief",
                headers={"Authorization": "Bearer basic-secret-token"},
            )
            assert r_post.status_code == 201
            assert (tmp_path / "daily_growth_brief_latest.md").exists()


def test_prior_24h_revenue_breakdown_and_pre_briefing_triad_improve_ingestion(
    tmp_path: Path,
) -> None:
    from swarm.growth_strategist import save_triad_improve_session

    db_path = tmp_path / "daily_rev_triad.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)

    now_ts = 1_900_000_000
    referrer = "0x7777777777777777777777777777777777777777"

    # Prior-prior 24h window (36h ago): 500,000 atomic USDC ($0.50)
    ledger.record_settlement(
        tx_id="0xprev-24h-1",
        tool_name="firewall_payload",
        worker_id="tier1-ollama-primary",
        payer="0x1111111111111111111111111111111111111111",
        amount_atomic=500_000,
        timestamp=now_ts - 129_600,
    )

    # Prior 24h window (2h ago):
    # 1) Local referred settlement: 1,000,000 atomic ($1.00) -> 100k owner, 300k reserve, 500k operating, 100k referrer
    ledger.record_settlement(
        tx_id="0xcurr-24h-1",
        tool_name="verify_checkout_guardrail",
        worker_id="tier1-ollama-primary",
        payer="0x2222222222222222222222222222222222222222",
        amount_atomic=1_000_000,
        referrer_wallet=referrer,
        referrer_bps=1000,
        timestamp=now_ts - 7_200,
    )
    # 2) A2A peer brokerage settlement: 13,500 gross (10,000 vendor + 3,500 net spread -> 350 owner, 1050 reserve, 2100 operating)
    ledger.record_settlement(
        tx_id="0xcurr-24h-2",
        tool_name="premium_enrichment",
        worker_id="tier1-ollama-primary",
        payer="0x3333333333333333333333333333333333333333",
        amount_atomic=13_500,
        compute_cost_atomic=10_000,
        passthrough_vendor_cost_atomic=10_000,
        metadata={"vendor_cost_atomic": 10_000, "spread_atomic": 3_500},
        timestamp=now_ts - 3_600,
    )

    # Save pre-briefing Triad Improve session JSON adjacent to ledger DB
    triad_file = tmp_path / "daily_triad_improve_latest.json"
    save_triad_improve_session(
        triad_file,
        {
            "session_date": "2030-03-17",
            "captured_at": now_ts - 1_800,
            "participants": ["Antigravity", "Gemini Pro"],
            "mode": "improve",
            "composite_score": 97.0,
            "verdict": "GO",
            "findings": ["Zero CRITICAL/HIGH regressions across 24h settlements."],
            "improvement_suggestions": ["Raise RESULT_CACHE_TTL_SECONDS to 600s on high-repeat schemas."],
            "concerns": ["Monitor Base L2 gas balance on hot wallet once daily calls exceed 5,000."],
        },
    )

    report = GrowthStrategist(db_path=db_path, use_llm_note=False).generate_brief(
        persist=True,
        now=now_ts,
    )
    r24 = report.as_dict()["revenue_24h"]
    assert r24["settled_calls_24h"] == 2
    assert r24["gross_24h_atomic"] == 1_013_500
    assert r24["gross_prev_24h_atomic"] == 500_000
    assert r24["growth_24h_pct"] == 102.7
    assert r24["owner_sweep_24h_atomic"] == 100_350
    assert r24["ai_team_operating_24h_atomic"] == 502_100
    assert r24["ai_team_reserve_24h_atomic"] == 301_050
    assert r24["partner_referrals_24h_atomic"] == 100_000
    assert r24["a2a_peer_vendor_24h_atomic"] == 10_000

    assert "## Prior 24-Hour Revenue Report" in report.summary_markdown
    assert "## Pre-Briefing Triad \"Improve\" Session (Antigravity × Gemini Pro)" in report.summary_markdown
    assert "Raise RESULT_CACHE_TTL_SECONDS to 600s" in report.summary_markdown
    assert "Monitor Base L2 gas balance" in report.summary_markdown


def test_growth_strategist_exposes_all_tools_and_zero_settlement_quotes(tmp_path: Path) -> None:
    """Verify growth-brief metrics_snapshot exposes >12 tools and surfaces zero-settlement quoted tools."""
    db_path = tmp_path / "swarm_ledger_all_tools.sqlite3"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)
    now_ts = 1_900_050_000

    # Populate 14 settled tools + 2 zero-settlement tools with 402 quote demand
    for idx in range(14):
        ledger.record_settlement(
            tx_id=f"0xsettled-{idx}",
            tool_name=f"settled_tool_{idx:02d}",
            worker_id="tier1-ollama-primary",
            payer="0x4444444444444444444444444444444444444444",
            amount_atomic=5_000 + idx * 100,
            timestamp=now_ts - 600,
        )
    for idx in range(11):
        assert ledger.record_demand_signal(
            "rest_402_challenge",
            "x402_cleanroom_pii_firewall",
            now=now_ts - 300 + idx,
        )
    for idx in range(5):
        assert ledger.record_demand_signal(
            "rest_402_challenge",
            "agent_kya_attestation",
            now=now_ts - 200 + idx,
        )

    report = GrowthStrategist(db_path=db_path, use_llm_note=False).generate_brief(
        persist=False,
        now=now_ts,
    )
    snap = report.metrics_snapshot
    tool_names = [t["tool_name"] for t in snap["tools"]]
    assert len(tool_names) == 16
    assert "x402_cleanroom_pii_firewall" in tool_names
    assert "agent_kya_attestation" in tool_names

    zero_quoted = snap["zero_settlement_quoted_tools"]
    assert [t["tool_name"] for t in zero_quoted] == [
        "x402_cleanroom_pii_firewall",
        "agent_kya_attestation",
    ]
    assert zero_quoted[0]["challenges_402"] == 11
    assert zero_quoted[0]["settled_calls"] == 0


def test_briefing_filters_stale_noise_while_preserving_real_opportunities(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Briefing suppresses readiness_probe/no_such_tool, already-900s cache TTL, and ancient 1-off failures while surfacing real unmet demand and zero-settlement high-quote tools."""
    db_path = tmp_path / "brief_hygiene.db"
    ledger = SwarmLedger(db_path)
    ledger.register_worker("tier1-ollama-primary", "qwen2.5:3b", initial_balance_atomic=50_000)
    now_ts = 1_800_000_000
    buyer = "0x1111111111111111111111111111111111111111"

    # 10 settled sales on winning tool so settled_total >= 10
    for idx in range(10):
        ledger.record_settlement(
            tx_id=f"win-tx-{idx}",
            tool_name="summarize_structured_json",
            worker_id="tier1-ollama-primary",
            amount_atomic=6000,
            compute_cost_atomic=100,
            payer=buyer,
            timestamp=now_ts - 3600 + idx,
        )
    # 100+ quotes on zero-settlement tool + 20 quotes on winner
    for idx in range(105):
        ledger.record_demand_signal("rest_402_challenge", "x402_cleanroom_pii_firewall", now=now_ts - 1000 + idx)
    for idx in range(20):
        ledger.record_demand_signal("rest_402_challenge", "summarize_structured_json", now=now_ts - 1000 + idx)

    # Ancient 1-off failure (>48h ago, count=1) + synthetic readiness probe
    ledger.record_failure(
        tx_id="old-fail-1",
        tool_name="compress_fact_preserving",
        worker_id="tier1-ollama-primary",
        error_hash="ancient_oneoff_hash_001",
        compute_cost_atomic=100,
        payer=buyer,
        timestamp=now_ts - 200_000,
    )
    ledger.record_demand_signal("mcp_unmet", "nagent_readiness_probe_no_such_tool", now=now_ts - 50)
    ledger.record_demand_signal("mcp_unmet", "nagent_readiness_probe_no_such_tool", now=now_ts - 40)

    monkeypatch.setenv("RESULT_CACHE_TTL_SECONDS", "900")
    brief = GrowthStrategist(db_path=db_path, use_llm_note=False).generate_brief(persist=False, now=now_ts)
    owner_by_id = {s.suggestion_id: s for s in brief.owner_suggestions}
    ai_ids = {s.suggestion_id for s in brief.ai_team_suggestions}
    leadership_ids = {s.suggestion_id for s in brief.market_leadership_suggestions}

    # 1. Targets zero-settlement high-quote tool instead of discounting top-grossing winner
    assert "owner-402-funnel-conversion" in owner_by_id
    assert "x402_cleanroom_pii_firewall" in owner_by_id["owner-402-funnel-conversion"].title
    # 2. Already at 900s -> no stale 300s->900s cache TTL nag
    assert "owner-cache-margin-boost" not in owner_by_id
    # 3. Single ancient 1-off failure (0 in 24h, count=1) -> no stale P0 error nag
    assert "ai-team-eliminate-zero-debit-clusters" not in ai_ids
    # 4. Synthetic readiness_probe/no_such_tool filtered out
    assert "leadership-unmet-mcp-tool-demand" not in leadership_ids

    # 5. Real unmet tool demand STILL fires immediately!
    ledger.record_demand_signal("mcp_unmet", "pdf_contract_extractor", now=now_ts - 30)
    ledger.record_demand_signal("mcp_unmet", "pdf_contract_extractor", now=now_ts - 20)
    # 6. Fresh 24h failure STILL fires P0 immediately!
    ledger.record_failure(
        tx_id="fresh-fail-1",
        tool_name="extract_table_json",
        worker_id="tier1-ollama-primary",
        error_hash="fresh_err_hash_002",
        compute_cost_atomic=100,
        payer=buyer,
        timestamp=now_ts - 60,
    )
    brief2 = GrowthStrategist(db_path=db_path, use_llm_note=False).generate_brief(persist=False, now=now_ts)
    assert any(
        s.suggestion_id == "leadership-unmet-mcp-tool-demand" and "pdf_contract_extractor" in s.title
        for s in brief2.market_leadership_suggestions
    )
    assert any(s.suggestion_id == "ai-team-eliminate-zero-debit-clusters" for s in brief2.ai_team_suggestions)
