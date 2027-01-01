"""Daily Symbiotic Growth & Multi-Stakeholder Reward Intelligence Loop.

Continuously evaluates the SQLite WAL economy to move x402-extract-mcp toward becoming
the premier AI verification & structured-intelligence provider across x402, MCP, and A2A,
while generating concrete daily proposals to increase rewards for every stakeholder:

  1. Owner ("myself")           -> Grow 10% `owner_sweep` cold-wallet USDC yield via
                                   402-to-settlement conversion, P1-2 cache margin,
                                   high-demand tool expansion, and Bazaar distribution.
  2. The A.I. Team              -> Grow 60% `operating_reinvestment` compute budgets and
                                   30% `swarm_reserve` evolution escrow by eliminating
                                   zero-debit `error_hash` clusters, keeping Tier 1
                                   autonomy high, and promoting Shadow Benchmark winners.
  3. Human & A.I. Partners      -> Grow 10% programmatic `referrer_wallet` USDC rebates
                                   for human/agent affiliates and `vendor_cost_atomic`
                                   earnings (+ 35% mutual brokerage spread) for external
                                   A2A specialist peer agents.
  4. Market Leadership Flywheel -> Deterministic 0-100 Market Leadership Score + ranked
                                   P0/P1/P2 execution roadmap grounded in live telemetry
                                   and unmet MCP/A2A demand signals.

Constitutional Safety:
  - Strictly advisory: never auto-mutates `IMMUTABLE_CORE_MODULES`, tool prices,
    60/30/10 treasury split weights, or isolated sweep keys.
  - When `persist=False`, queries SQLite WAL in strict read-only URI mode (`?mode=ro`,
    `PRAGMA query_only = ON`) so operator reads never block live transactions.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sqlite3
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx
from dotenv import load_dotenv

from finance.ledger import (
    ATOMIC_USDC_PER_USDC,
    SwarmLedger,
    is_self_seed_settlement,
    resolve_configured_pay_to,
)
from swarm.horizon_scout import load_latest_horizon_report
from swarm.market_strategist import load_latest_market_intel_report

DEFAULT_REFERRAL_THRESHOLD_ATOMIC = 250_000   # $0.25 USDC
DEFAULT_OPTIMIZER_EVAL_COST_ATOMIC = 500      # $0.000500 per Shadow Benchmark eval
DEFAULT_OPTIMIZER_SEED_BALANCE_ATOMIC = 1_000 # $0.001000 seed balance for promoted worker
DEFAULT_OWNER_SWEEP_MIN_ATOMIC = 1_000        # $0.001000 min sweep threshold
DEFAULT_PARTNER_RECRUITING_MIN_24H_GROSS_ATOMIC = 1_000_000  # $1.00/day consistent gross before P0 partner recruiting

_SYNTHETIC_PROBE_TOKENS: tuple[str, ...] = (
    "auth_probe",
    "nonexistent",
    "no_such_tool",
    "readiness_probe",
    "invalid_tool",
    "fake_tool",
    "healthcheck",
    "health_check",
    "smoke_test",
    "canary_probe",
    "verifymcp",
    "mcp_index",
    "dummy_tool",
    "ping_probe",
    "wp-login",
    "wp-admin",
    "xmlrpc",
    ".php",
    ".env",
    "phpmyadmin",
    "graphql",
    "swagger",
    "actuator",
)


def is_synthetic_crawler_probe(target_name: str) -> bool:
    """Return True if an unmet tool/skill signal is a synthetic directory/health crawler or web scanner probe."""
    cleaned = str(target_name or "").strip().lower()
    if not cleaned:
        return True
    if cleaned.startswith("__") or cleaned.endswith("__"):
        return True
    if cleaned in {"admin", "login", "metrics", "status", "health", "robots.txt", "favicon.ico"}:
        return True
    return any(tok in cleaned for tok in _SYNTHETIC_PROBE_TOKENS)


def _fmt_usdc(atomic: int) -> str:
    return f"${atomic / ATOMIC_USDC_PER_USDC:,.6f}"


def _open_readonly_conn(db_path: Path) -> sqlite3.Connection:
    resolved = db_path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Ledger database not found: {resolved}")
    uri = f"file:{quote(str(resolved))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


@dataclass(frozen=True)
class GrowthSuggestion:
    """Single evidence-backed daily improvement & reward-expansion recommendation."""

    suggestion_id: str
    priority: str  # "P0" | "P1" | "P2"
    pillar: str  # "owner" | "ai_team" | "partners" | "market_leadership"
    stakeholders_benefited: tuple[str, ...]
    title: str
    evidence: str
    recommended_action: str
    expected_reward_impact: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "suggestion_id": self.suggestion_id,
            "priority": self.priority,
            "pillar": self.pillar,
            "stakeholders_benefited": list(self.stakeholders_benefited),
            "title": self.title,
            "evidence": self.evidence,
            "recommended_action": self.recommended_action,
            "expected_reward_impact": self.expected_reward_impact,
        }


@dataclass(frozen=True)
class GrowthBriefReport:
    """Complete Daily Symbiotic Growth & Multi-Stakeholder Reward Brief."""

    brief_id: str
    brief_date: str
    generated_at: int
    flywheel_score: float
    score_breakdown: dict[str, float]
    metrics_snapshot: dict[str, Any]
    owner_suggestions: tuple[GrowthSuggestion, ...]
    ai_team_suggestions: tuple[GrowthSuggestion, ...]
    partner_suggestions: tuple[GrowthSuggestion, ...]
    market_leadership_suggestions: tuple[GrowthSuggestion, ...]
    top_actions: tuple[GrowthSuggestion, ...]
    executive_note: str
    summary_markdown: str
    persisted: bool = False
    triad_session: dict[str, Any] | None = None
    horizon_report: dict[str, Any] | None = None
    market_intel: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "brief_id": self.brief_id,
            "brief_date": self.brief_date,
            "generated_at": self.generated_at,
            "persisted": self.persisted,
            "flywheel_score": self.flywheel_score,
            "score_breakdown": dict(self.score_breakdown),
            "executive_note": self.executive_note,
            "revenue_24h": self.metrics_snapshot.get("revenue_24h", {}),
            "triad_improve_session": self.triad_session,
            "horizon_scout_report": self.horizon_report,
            "market_intelligence_report": self.market_intel,
            "metrics_snapshot": self.metrics_snapshot,
            "stakeholder_pillars": {
                "owner_rewards": [s.as_dict() for s in self.owner_suggestions],
                "ai_team_rewards": [s.as_dict() for s in self.ai_team_suggestions],
                "partner_ecosystem_rewards": [s.as_dict() for s in self.partner_suggestions],
                "market_leadership": [s.as_dict() for s in self.market_leadership_suggestions],
            },
            "top_actions": [s.as_dict() for s in self.top_actions],
            "summary_markdown": self.summary_markdown,
        }


def _empty_revenue_24h() -> dict[str, Any]:
    return {
        "window_seconds": 86_400,
        "settled_calls_24h": 0,
        "failed_zero_debit_calls_24h": 0,
        "gross_24h_atomic": 0,
        "gross_24h_usdc": 0.0,
        "gross_prev_24h_atomic": 0,
        "gross_prev_24h_usdc": 0.0,
        "delta_vs_prev_24h_atomic": 0,
        "growth_24h_pct": 0.0,
        "net_retained_24h_atomic": 0,
        "net_retained_24h_usdc": 0.0,
        "owner_sweep_24h_atomic": 0,
        "owner_sweep_24h_usdc": 0.0,
        "confirmed_sweeps_24h_atomic": 0,
        "ai_team_operating_24h_atomic": 0,
        "ai_team_reserve_24h_atomic": 0,
        "ai_team_total_24h_atomic": 0,
        "ai_team_total_24h_usdc": 0.0,
        "partner_referrals_24h_atomic": 0,
        "a2a_peer_vendor_24h_atomic": 0,
        "a2a_brokerage_spread_24h_atomic": 0,
        "partners_total_24h_atomic": 0,
        "partners_total_24h_usdc": 0.0,
        "by_tool_24h": [],
    }


def _collect_economy_telemetry(
    db_path: Path,
    *,
    now: int,
    active_tool_count_hint: int,
    referral_threshold_atomic: int,
    optimizer_eval_cost_atomic: int,
    optimizer_seed_balance_atomic: int = DEFAULT_OPTIMIZER_SEED_BALANCE_ATOMIC,
) -> dict[str, Any]:
    """Read-only extraction of 24h, prior-24h, and cumulative multi-stakeholder economics."""
    if not db_path.exists():
        # Clean empty snapshot without touching disk
        return {
            "settled_total": 0,
            "settled_24h": 0,
            "settled_prev_24h": 0,
            "gross_total_atomic": 0,
            "gross_24h_atomic": 0,
            "gross_prev_24h_atomic": 0,
            "growth_24h_pct": 0.0,
            "revenue_24h": _empty_revenue_24h(),
            "failed_total": 0,
            "failed_24h": 0,
            "pass_rate": 1.0,
            "cache_hit_settlements": 0,
            "cache_hit_rate": 0.0,
            "tier1_calls": 0,
            "tier2_calls": 0,
            "deterministic_calls": 0,
            "tier1_autonomy_rate": 1.0,
            "referred_settled_calls": 0,
            "referral_share_rate": 0.0,
            "treasury": {
                "operating_reinvestment_atomic": 0,
                "swarm_reserve_atomic": 0,
                "owner_sweep_atomic": 0,
                "confirmed_sweeps_count": 0,
                "confirmed_sweeps_atomic": 0,
                "funded_evolution_cycles": 0,
            },
            "workers": {
                "active": 0,
                "frozen": 0,
                "bankrupt": 0,
                "total_balance_atomic": 0,
                "top_worker_id": None,
                "promotions_count": 0,
            },
            "partners": {
                "active_referrers": 0,
                "referrals_ready_count": 0,
                "referrals_approaching_count": 0,
                "referral_accrued_atomic": 0,
                "referral_paid_atomic": 0,
                "sybil_blocked_count": 0,
                "active_a2a_peers": 0,
                "completed_peer_tasks": 0,
                "peer_vendor_earned_atomic": 0,
                "brokerage_spread_earned_atomic": 0,
            },
            "tools": [],
            "top_error_clusters": [],
            "unmet_demand": {"mcp": [], "a2a": []},
            "crawler_probes": {"mcp": [], "a2a": []},
            "active_catalog_tools": active_tool_count_hint,
        }

    cutoff_24h = now - 86_400
    cutoff_prev_24h = now - 172_800

    conn = _open_readonly_conn(db_path)
    try:
        settled_total = 0
        settled_24h = 0
        settled_prev_24h = 0
        gross_total_atomic = 0
        gross_24h_atomic = 0
        gross_prev_24h_atomic = 0
        self_seed_calls_total = 0
        self_seed_calls_24h = 0
        self_seed_gross_total_atomic = 0
        self_seed_gross_24h_atomic = 0
        owner_sweep_24h_atomic = 0
        operating_24h_atomic = 0
        reserve_24h_atomic = 0
        partner_referrals_24h_atomic = 0
        a2a_peer_vendor_24h_atomic = 0
        a2a_brokerage_spread_24h_atomic = 0
        failed_total = 0
        failed_24h = 0
        cache_hit_settlements = 0
        tier1_calls = 0
        tier2_calls = 0
        deterministic_calls = 0
        referred_settled_calls = 0
        sybil_collapsed_count = 0
        configured_pay_to = resolve_configured_pay_to()

        tool_stats: dict[str, dict[str, Any]] = defaultdict(
            lambda: {
                "tool_name": "",
                "settled_calls": 0,
                "settled_24h": 0,
                "gross_atomic": 0,
                "gross_24h_atomic": 0,
                "failed_calls": 0,
                "cache_hits": 0,
                "challenges_402": 0,
            }
        )
        error_clusters: dict[str, dict[str, Any]] = {}

        if _table_exists(conn, "ledger_entries"):
            for row in conn.execute(
                """
                SELECT tool_name, payer, amount_atomic, metadata_json, created_at
                FROM ledger_entries
                WHERE entry_type = 'settlement'
                """
            ).fetchall():
                amt = int(row["amount_atomic"] or 0)
                ts = int(row["created_at"] or 0)
                tname = str(row["tool_name"] or "unknown")
                meta: dict[str, Any] = {}
                if row["metadata_json"]:
                    try:
                        parsed = json.loads(row["metadata_json"])
                        if isinstance(parsed, dict):
                            meta = parsed
                    except Exception:
                        meta = {}

                if is_self_seed_settlement(row["payer"], meta, configured_pay_to):
                    self_seed_calls_total += 1
                    self_seed_gross_total_atomic += amt
                    if ts >= cutoff_24h:
                        self_seed_calls_24h += 1
                        self_seed_gross_24h_atomic += amt
                    continue

                settled_total += 1
                gross_total_atomic += amt

                ts_rec = tool_stats[tname]
                ts_rec["tool_name"] = tname
                ts_rec["settled_calls"] += 1
                ts_rec["gross_atomic"] += amt

                if ts >= cutoff_24h:
                    settled_24h += 1
                    gross_24h_atomic += amt
                    ts_rec["settled_24h"] += 1
                    ts_rec["gross_24h_atomic"] += amt

                    v_cost_24h = int(meta.get("passthrough_vendor_cost_atomic", meta.get("vendor_cost_atomic", 0)) or 0)
                    a2a_peer_vendor_24h_atomic += v_cost_24h
                    a2a_brokerage_spread_24h_atomic += int(meta.get("spread_atomic", 0) or 0)

                    split_obj = meta.get("treasury_split")
                    if isinstance(split_obj, dict):
                        operating_24h_atomic += int(split_obj.get("operating_reinvestment", 0) or 0)
                        reserve_24h_atomic += int(split_obj.get("swarm_reserve", 0) or 0)
                        owner_sweep_24h_atomic += int(split_obj.get("owner_sweep", 0) or 0)
                        partner_referrals_24h_atomic += int(
                            split_obj.get("referrer_rebate", meta.get("referrer_attributed_atomic", 0)) or 0
                        )
                    else:
                        dist_24h = max(0, amt - v_cost_24h)
                        ref_24h = int(meta.get("referrer_attributed_atomic", 0) or 0)
                        op_24h = (dist_24h * 60) // 100
                        res_24h = (dist_24h * 30) // 100
                        own_24h = (dist_24h * 10) // 100
                        op_24h += dist_24h - (op_24h + res_24h + own_24h)
                        rebate_24h = min(op_24h, max(0, ref_24h))
                        operating_24h_atomic += op_24h - rebate_24h
                        reserve_24h_atomic += res_24h
                        owner_sweep_24h_atomic += own_24h
                        partner_referrals_24h_atomic += rebate_24h
                elif ts >= cutoff_prev_24h:
                    settled_prev_24h += 1
                    gross_prev_24h_atomic += amt

                if meta.get("cache_hit") is True:
                    cache_hit_settlements += 1
                    ts_rec["cache_hits"] += 1

                tier_used = str(meta.get("tier_used") or "")
                if tier_used == "tier2":
                    tier2_calls += 1
                elif tier_used == "tier1":
                    tier1_calls += 1
                else:
                    deterministic_calls += 1

                if meta.get("referrer_wallet"):
                    referred_settled_calls += 1
                if meta.get("referral_sybil_collapsed") is True:
                    sybil_collapsed_count += 1

            for frow in conn.execute(
                """
                SELECT tool_name, error_hash, created_at
                FROM ledger_entries
                WHERE entry_type = 'failure'
                """
            ).fetchall():
                failed_total += 1
                fts = int(frow["created_at"] or 0)
                if fts >= cutoff_24h:
                    failed_24h += 1
                ftname = str(frow["tool_name"] or "unknown")
                ts_rec = tool_stats[ftname]
                ts_rec["tool_name"] = ftname
                ts_rec["failed_calls"] += 1

                eh = str(frow["error_hash"] or "unknown")
                cl = error_clusters.setdefault(
                    eh, {"error_hash": eh, "count": 0, "tools": set()}
                )
                cl["count"] += 1
                cl["tools"].add(ftname)

        # Demand signals & 402 challenge funnel (partition organic buyer demand vs directory crawler probes)
        mcp_unmet: list[dict[str, Any]] = []
        a2a_unmet: list[dict[str, Any]] = []
        mcp_crawlers: list[dict[str, Any]] = []
        a2a_crawlers: list[dict[str, Any]] = []
        rest_unmet: list[dict[str, Any]] = []
        rest_crawlers: list[dict[str, Any]] = []
        funnel_challenges: dict[str, int] = {
            "rest_402_challenge": 0,
            "mcp_402_challenge": 0,
            "a2a_402_challenge": 0,
        }
        if _table_exists(conn, "demand_signals"):
            for drow in conn.execute(
                "SELECT channel, target_name, hit_count, last_seen FROM demand_signals ORDER BY hit_count DESC, last_seen DESC"
            ).fetchall():
                ch = str(drow["channel"])
                tgt = str(drow["target_name"])
                hits = int(drow["hit_count"])
                lseen = int(drow["last_seen"])
                rec = {"target_name": tgt, "hit_count": hits, "last_seen": lseen}
                if ch == "mcp_unmet":
                    if is_synthetic_crawler_probe(tgt):
                        mcp_crawlers.append(rec)
                    else:
                        mcp_unmet.append(rec)
                elif ch == "rest_unmet":
                    if is_synthetic_crawler_probe(tgt):
                        rest_crawlers.append(rec)
                    else:
                        rest_unmet.append(rec)
                elif ch == "a2a_unmet":
                    if is_synthetic_crawler_probe(tgt):
                        a2a_crawlers.append(rec)
                    else:
                        a2a_unmet.append(rec)
                elif ch in ("rest_402_challenge", "mcp_402_challenge", "a2a_402_challenge"):
                    funnel_challenges[ch] = funnel_challenges.get(ch, 0) + hits
                    ts_rec = tool_stats[tgt]
                    ts_rec["tool_name"] = tgt
                    ts_rec["challenges_402"] += hits

        # Treasury buckets & sweeps
        buckets = {"operating_reinvestment": 0, "swarm_reserve": 0, "owner_sweep": 0}
        if _table_exists(conn, "treasury_buckets"):
            for brow in conn.execute("SELECT bucket_name, balance_atomic FROM treasury_buckets").fetchall():
                buckets[str(brow["bucket_name"])] = int(brow["balance_atomic"])

        sweeps_cnt = 0
        sweeps_atomic = 0
        sweeps_24h_atomic = 0
        if _table_exists(conn, "treasury_sweeps"):
            srow = conn.execute(
                "SELECT COUNT(*) AS cnt, COALESCE(SUM(amount_atomic), 0) AS total FROM treasury_sweeps WHERE status = 'confirmed'"
            ).fetchone()
            if srow is not None:
                sweeps_cnt = int(srow["cnt"])
                sweeps_atomic = int(srow["total"])
            s24 = conn.execute(
                """
                SELECT COALESCE(SUM(amount_atomic), 0) AS total_24h
                FROM treasury_sweeps
                WHERE status = 'confirmed' AND COALESCE(completed_at, created_at) >= ?
                """,
                (cutoff_24h,),
            ).fetchone()
            if s24 is not None:
                sweeps_24h_atomic = int(s24["total_24h"])

        # Workers & strategies
        active_workers = 0
        frozen_workers = 0
        bankrupt_workers = 0
        worker_balance_sum = 0
        top_worker_id: str | None = None
        best_net = -10**18
        if _table_exists(conn, "workers"):
            for wrow in conn.execute("SELECT * FROM workers").fetchall():
                wst = str(wrow["status"])
                wbal = int(wrow["balance_atomic"])
                worker_balance_sum += wbal
                if wst == "active":
                    active_workers += 1
                    net = int(wrow["total_revenue_atomic"]) - int(wrow["total_cost_atomic"])
                    if net > best_net:
                        best_net = net
                        top_worker_id = str(wrow["worker_id"])
                elif wst == "frozen":
                    frozen_workers += 1
                else:
                    bankrupt_workers += 1

        promotions_count = 0
        if _table_exists(conn, "worker_strategies"):
            promotions_count = int(
                conn.execute("SELECT COUNT(*) FROM worker_strategies WHERE prompt_version > 1").fetchone()[0]
            )

        # Referrals & anti-Sybil (coalesce by lowercase address defensively)
        active_referrers = 0
        ref_ready = 0
        ref_approaching = 0
        ref_accrued_sum = 0
        ref_paid_sum = 0
        approaching_cutoff = max(1, referral_threshold_atomic // 2)
        if _table_exists(conn, "referrals"):
            coalesced_refs: dict[str, dict[str, int]] = {}
            for rrow in conn.execute("SELECT * FROM referrals").fetchall():
                rkey = str(rrow["referrer_wallet"]).strip().lower()
                if not rkey:
                    continue
                bucket = coalesced_refs.setdefault(
                    rkey, {"accrued": 0, "paid": 0, "settled": 0}
                )
                bucket["accrued"] += int(rrow["accrued_atomic"])
                bucket["paid"] += int(rrow["paid_atomic"])
                bucket["settled"] += int(rrow["settled_count"])
            for item in coalesced_refs.values():
                acc = item["accrued"]
                paid = item["paid"]
                scnt = item["settled"]
                if scnt > 0 or acc > 0 or paid > 0:
                    active_referrers += 1
                ref_accrued_sum += acc
                ref_paid_sum += paid
                if acc >= referral_threshold_atomic:
                    ref_ready += 1
                elif acc >= approaching_cutoff:
                    ref_approaching += 1

        # External A2A specialist peers & tasks
        active_peers = 0
        peer_vendor_earned = 0
        if _table_exists(conn, "a2a_peers"):
            for prow in conn.execute("SELECT status, total_spent_atomic FROM a2a_peers").fetchall():
                if str(prow["status"]) == "active":
                    active_peers += 1
                peer_vendor_earned += int(prow["total_spent_atomic"] or 0)

        completed_peer_tasks = 0
        brokerage_spread_earned = 0
        sybil_task_rejections = 0
        if _table_exists(conn, "a2a_tasks"):
            trow = conn.execute(
                """
                SELECT COUNT(*) AS cnt,
                       COALESCE(SUM(vendor_cost_atomic), 0) AS vcost,
                       COALESCE(SUM(spread_atomic), 0) AS spread
                FROM a2a_tasks
                WHERE executor_type = 'peer' AND status = 'completed'
                """
            ).fetchone()
            if trow is not None:
                completed_peer_tasks = int(trow["cnt"])
                peer_vendor_earned = max(peer_vendor_earned, int(trow["vcost"]))
                brokerage_spread_earned = int(trow["spread"])
            sybil_task_rejections = int(
                conn.execute(
                    "SELECT COUNT(*) FROM a2a_tasks WHERE status = 'rejected' AND error_hash LIKE '%sybil%'"
                ).fetchone()[0]
            )

        total_attempts = settled_total + failed_total
        pass_rate = round(settled_total / total_attempts, 4) if total_attempts > 0 else 1.0
        cache_hit_rate = round(cache_hit_settlements / settled_total, 4) if settled_total > 0 else 0.0
        total_tiered = tier1_calls + tier2_calls
        tier1_autonomy_rate = round(tier1_calls / total_tiered, 4) if total_tiered > 0 else 1.0
        referral_share_rate = round(referred_settled_calls / settled_total, 4) if settled_total > 0 else 0.0

        if gross_prev_24h_atomic > 0:
            growth_24h_pct = round(
                ((gross_24h_atomic - gross_prev_24h_atomic) / gross_prev_24h_atomic) * 100.0,
                2,
            )
        elif gross_24h_atomic > 0:
            growth_24h_pct = 100.0
        else:
            growth_24h_pct = 0.0

        formatted_tools = []
        for item in sorted(
            tool_stats.values(),
            key=lambda d: (-int(d["gross_atomic"]), -int(d["challenges_402"]), str(d["tool_name"])),
        ):
            ch402 = int(item["challenges_402"])
            sc = int(item["settled_calls"])
            fc = int(item["failed_calls"])
            conv = min(1.0, round(sc / ch402, 4)) if ch402 > 0 else (1.0 if sc > 0 else 0.0)
            tpass = round(sc / (sc + fc), 4) if (sc + fc) > 0 else 1.0
            formatted_tools.append(
                {
                    **item,
                    "conversion_rate": conv,
                    "pass_rate": tpass,
                }
            )

        top_errors = [
            {
                "error_hash": c["error_hash"],
                "count": int(c["count"]),
                "tools": sorted(c["tools"]),
            }
            for c in sorted(
                error_clusters.values(),
                key=lambda item: (-int(item["count"]), str(item["error_hash"])),
            )[:5]
        ]

        full_cycle_cost = max(1, int(optimizer_eval_cost_atomic) + max(0, int(optimizer_seed_balance_atomic)))
        funded_cycles = buckets["swarm_reserve"] // full_cycle_cost if full_cycle_cost > 0 else 0

        net_retained_24h_atomic = max(0, gross_24h_atomic - a2a_peer_vendor_24h_atomic)
        ai_team_total_24h_atomic = operating_24h_atomic + reserve_24h_atomic
        partners_total_24h_atomic = partner_referrals_24h_atomic + a2a_peer_vendor_24h_atomic
        by_tool_24h = [
            {
                "tool_name": str(t["tool_name"]),
                "settled_24h": int(t["settled_24h"]),
                "gross_24h_atomic": int(t.get("gross_24h_atomic", 0)),
                "gross_24h_usdc": round(int(t.get("gross_24h_atomic", 0)) / ATOMIC_USDC_PER_USDC, 6),
            }
            for t in sorted(
                tool_stats.values(),
                key=lambda d: (-int(d.get("gross_24h_atomic", 0)), -int(d["settled_24h"]), str(d["tool_name"])),
            )
            if int(t["settled_24h"]) > 0
        ][:12]

        revenue_24h = {
            "window_seconds": 86_400,
            "settled_calls_24h": settled_24h,
            "failed_zero_debit_calls_24h": failed_24h,
            "gross_24h_atomic": gross_24h_atomic,
            "gross_24h_usdc": round(gross_24h_atomic / ATOMIC_USDC_PER_USDC, 6),
            "gross_prev_24h_atomic": gross_prev_24h_atomic,
            "gross_prev_24h_usdc": round(gross_prev_24h_atomic / ATOMIC_USDC_PER_USDC, 6),
            "delta_vs_prev_24h_atomic": gross_24h_atomic - gross_prev_24h_atomic,
            "growth_24h_pct": growth_24h_pct,
            "net_retained_24h_atomic": net_retained_24h_atomic,
            "net_retained_24h_usdc": round(net_retained_24h_atomic / ATOMIC_USDC_PER_USDC, 6),
            "owner_sweep_24h_atomic": owner_sweep_24h_atomic,
            "owner_sweep_24h_usdc": round(owner_sweep_24h_atomic / ATOMIC_USDC_PER_USDC, 6),
            "confirmed_sweeps_24h_atomic": sweeps_24h_atomic,
            "ai_team_operating_24h_atomic": operating_24h_atomic,
            "ai_team_reserve_24h_atomic": reserve_24h_atomic,
            "ai_team_total_24h_atomic": ai_team_total_24h_atomic,
            "ai_team_total_24h_usdc": round(ai_team_total_24h_atomic / ATOMIC_USDC_PER_USDC, 6),
            "partner_referrals_24h_atomic": partner_referrals_24h_atomic,
            "a2a_peer_vendor_24h_atomic": a2a_peer_vendor_24h_atomic,
            "a2a_brokerage_spread_24h_atomic": a2a_brokerage_spread_24h_atomic,
            "partners_total_24h_atomic": partners_total_24h_atomic,
            "partners_total_24h_usdc": round(partners_total_24h_atomic / ATOMIC_USDC_PER_USDC, 6),
            "self_seed_calls_24h": self_seed_calls_24h,
            "self_seed_calls_total": self_seed_calls_total,
            "self_seed_gross_24h_atomic": self_seed_gross_24h_atomic,
            "self_seed_gross_24h_usdc": round(self_seed_gross_24h_atomic / ATOMIC_USDC_PER_USDC, 6),
            "self_seed_gross_total_atomic": self_seed_gross_total_atomic,
            "self_seed_gross_total_usdc": round(self_seed_gross_total_atomic / ATOMIC_USDC_PER_USDC, 6),
            "by_tool_24h": by_tool_24h,
        }

        # Per-network organic breakdown (multi-rail telemetry)
        organic_settled_by_network: dict[str, dict[str, Any]] = {}
        if _table_exists(conn, "ledger_entries"):
            le_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(ledger_entries)").fetchall()}
            has_net_col = "network" in le_cols
            q = (
                "SELECT payer, amount_atomic, metadata_json, network FROM ledger_entries WHERE entry_type = 'settlement'"
                if has_net_col
                else "SELECT payer, amount_atomic, metadata_json FROM ledger_entries WHERE entry_type = 'settlement'"
            )
            for nrow in conn.execute(q).fetchall():
                try:
                    nmeta = json.loads(nrow["metadata_json"] or "{}") if nrow["metadata_json"] else {}
                    if not isinstance(nmeta, dict):
                        nmeta = {}
                except Exception:
                    nmeta = {}
                net_id = str((nrow["network"] if has_net_col else None) or nmeta.get("network") or "eip155:8453")
                if is_self_seed_settlement(nrow["payer"], nmeta, configured_pay_to, network=net_id):
                    continue
                nb = organic_settled_by_network.setdefault(
                    net_id,
                    {"settled_count": 0, "gross_atomic_usdc": 0, "gross_usd": 0.0},
                )
                nb["settled_count"] += 1
                nb["gross_atomic_usdc"] += int(nrow["amount_atomic"] or 0)
                nb["gross_usd"] = round(nb["gross_atomic_usdc"] / ATOMIC_USDC_PER_USDC, 6)

        return {
            "settled_total": settled_total,
            "settled_24h": settled_24h,
            "settled_prev_24h": settled_prev_24h,
            "gross_total_atomic": gross_total_atomic,
            "gross_24h_atomic": gross_24h_atomic,
            "gross_prev_24h_atomic": gross_prev_24h_atomic,
            "organic_settled_by_network": organic_settled_by_network,
            "funnel_challenges": funnel_challenges,
            "self_seed_calls_total": self_seed_calls_total,
            "self_seed_calls_24h": self_seed_calls_24h,
            "self_seed_gross_total_atomic": self_seed_gross_total_atomic,
            "self_seed_gross_24h_atomic": self_seed_gross_24h_atomic,
            "growth_24h_pct": growth_24h_pct,
            "revenue_24h": revenue_24h,
            "failed_total": failed_total,
            "failed_24h": failed_24h,
            "pass_rate": pass_rate,
            "cache_hit_settlements": cache_hit_settlements,
            "cache_hit_rate": cache_hit_rate,
            "tier1_calls": tier1_calls,
            "tier2_calls": tier2_calls,
            "deterministic_calls": deterministic_calls,
            "tier1_autonomy_rate": tier1_autonomy_rate,
            "referred_settled_calls": referred_settled_calls,
            "referral_share_rate": referral_share_rate,
            "treasury": {
                "operating_reinvestment_atomic": buckets["operating_reinvestment"],
                "swarm_reserve_atomic": buckets["swarm_reserve"],
                "owner_sweep_atomic": buckets["owner_sweep"],
                "confirmed_sweeps_count": sweeps_cnt,
                "confirmed_sweeps_atomic": sweeps_atomic,
                "funded_evolution_cycles": funded_cycles,
            },
            "workers": {
                "active": active_workers,
                "frozen": frozen_workers,
                "bankrupt": bankrupt_workers,
                "total_balance_atomic": worker_balance_sum,
                "top_worker_id": top_worker_id,
                "promotions_count": promotions_count,
            },
            "partners": {
                "active_referrers": active_referrers,
                "referrals_ready_count": ref_ready,
                "referrals_approaching_count": ref_approaching,
                "referral_accrued_atomic": ref_accrued_sum,
                "referral_paid_atomic": ref_paid_sum,
                "sybil_blocked_count": sybil_collapsed_count + sybil_task_rejections,
                "active_a2a_peers": active_peers,
                "completed_peer_tasks": completed_peer_tasks,
                "peer_vendor_earned_atomic": peer_vendor_earned,
                "brokerage_spread_earned_atomic": brokerage_spread_earned,
            },
            "tools": formatted_tools[:40],
            "zero_settlement_quoted_tools": sorted(
                [t for t in formatted_tools if int(t["settled_calls"]) == 0 and int(t["challenges_402"]) > 0],
                key=lambda d: (-int(d["challenges_402"]), str(d["tool_name"])),
            )[:32],
            "top_error_clusters": top_errors,
            "unmet_demand": {
                "mcp": mcp_unmet[:10],
                "rest": rest_unmet[:10],
                "a2a": a2a_unmet[:10],
            },
            "crawler_probes": {
                "mcp": mcp_crawlers[:10],
                "rest": rest_crawlers[:10],
                "a2a": a2a_crawlers[:10],
            },
            "active_catalog_tools": active_tool_count_hint,
        }
    finally:
        conn.close()


def _compute_flywheel_score(m: dict[str, Any]) -> tuple[float, dict[str, float]]:
    """Deterministic 0-100 Market Leadership & Stakeholder Flywheel Score (5 x 20 pts)."""
    # 1. Reliability & Trust (0-20)
    pass_rate = float(m["pass_rate"])
    active_w = int(m["workers"]["active"])
    frozen_w = int(m["workers"]["frozen"])
    reliability = (14.0 * pass_rate) + (4.0 if active_w >= 1 else 0.0) + (2.0 if frozen_w == 0 else 0.0)

    # 2. Unit Economics & Margin (0-20)
    t1_rate = float(m["tier1_autonomy_rate"])
    cache_rate = float(m["cache_hit_rate"])
    has_rev = 4.0 if int(m["gross_total_atomic"]) > 0 else 1.0
    unit_econ = (10.0 * t1_rate) + min(6.0, cache_rate * 15.0) + has_rev

    # 3. Catalog Breadth & Demand Capture (0-20)
    catalog_tools = min(12, max(0, int(m["active_catalog_tools"])))
    unmet_total = len(m["unmet_demand"]["mcp"]) + len(m["unmet_demand"]["a2a"])
    catalog_base = (catalog_tools / 12.0) * 15.0
    demand_bonus = 5.0 if unmet_total == 0 else max(1.0, 5.0 - (0.5 * unmet_total))
    catalog_score = catalog_base + demand_bonus

    # 4. Partner Ecosystem Network Effects (0-20)
    refs = int(m["partners"]["active_referrers"])
    peers = int(m["partners"]["active_a2a_peers"])
    ref_pts = min(10.0, refs * 2.5)
    peer_pts = min(8.0, peers * 2.5)
    partner_score = 2.0 + ref_pts + peer_pts  # 2.0 base for live 10% rebate & A2A broker rails

    # 5. Evolutionary Velocity & R&D Runway (0-20)
    funded_cycles = int(m["treasury"]["funded_evolution_cycles"])
    promos = int(m["workers"]["promotions_count"])
    solvent = 6.0 if int(m["workers"]["total_balance_atomic"]) > 0 else (3.0 if active_w > 0 else 0.0)
    cycle_pts = min(8.0, funded_cycles * 1.0)
    promo_pts = min(6.0, promos * 2.0)
    evolution_score = solvent + cycle_pts + promo_pts

    breakdown = {
        "reliability_trust": round(min(20.0, reliability), 2),
        "unit_economics": round(min(20.0, unit_econ), 2),
        "catalog_demand_coverage": round(min(20.0, catalog_score), 2),
        "partner_network_effects": round(min(20.0, partner_score), 2),
        "evolutionary_velocity": round(min(20.0, evolution_score), 2),
    }
    total = round(sum(breakdown.values()), 2)
    return total, breakdown


def _build_stakeholder_suggestions(
    m: dict[str, Any],
    *,
    public_base_url: str,
    referral_threshold_atomic: int,
    owner_sweep_min_atomic: int,
    partner_recruiting_min_24h_gross_atomic: int = DEFAULT_PARTNER_RECRUITING_MIN_24H_GROSS_ATOMIC,
) -> tuple[
    list[GrowthSuggestion],
    list[GrowthSuggestion],
    list[GrowthSuggestion],
    list[GrowthSuggestion],
]:
    owner_list: list[GrowthSuggestion] = []
    ai_list: list[GrowthSuggestion] = []
    partner_list: list[GrowthSuggestion] = []
    leadership_list: list[GrowthSuggestion] = []

    settled_total = int(m["settled_total"])
    settled_24h = int(m["settled_24h"])
    failed_24h = int(m.get("failed_24h", 0))
    gross_total = int(m["gross_total_atomic"])
    gross_24h = int(m["gross_24h_atomic"])
    owner_unswept = int(m["treasury"]["owner_sweep_atomic"])
    reserve_atomic = int(m["treasury"]["swarm_reserve_atomic"])
    funded_cycles = int(m["treasury"]["funded_evolution_cycles"])
    cache_rate = float(m["cache_hit_rate"])
    try:
        current_cache_ttl = int(os.getenv("RESULT_CACHE_TTL_SECONDS", "300"))
    except ValueError:
        current_cache_ttl = 300
    t1_rate = float(m["tier1_autonomy_rate"])
    frozen_w = int(m["workers"]["frozen"])
    active_w = int(m["workers"]["active"])
    promos_cnt = int(m["workers"].get("promotions_count", 0))
    top_errors = m["top_error_clusters"]
    mcp_unmet = m["unmet_demand"]["mcp"]
    a2a_unmet = m["unmet_demand"]["a2a"]
    tools = m["tools"]
    partners = m["partners"]
    recruiting_ready = gross_24h >= max(0, int(partner_recruiting_min_24h_gross_atomic))

    # ------------------------------------------------------------------
    # 1. OWNER REWARDS ("myself" -> 10% owner_sweep cold-wallet USDC)
    # ------------------------------------------------------------------
    zero_settle_high_quote = sorted(
        [
            t
            for t in tools
            if settled_total >= 10
            and int(t["challenges_402"]) >= 100
            and int(t["settled_calls"]) == 0
        ],
        key=lambda t: (-int(t["challenges_402"]), str(t["tool_name"])),
    )
    low_conv_tools = sorted(
        [
            t
            for t in tools
            if int(t["challenges_402"]) >= 10
            and int(t["settled_calls"]) >= 1
            and float(t["conversion_rate"]) < 0.25
        ],
        key=lambda t: (float(t["conversion_rate"]), -int(t["challenges_402"])),
    )
    if zero_settle_high_quote:
        top_zs = zero_settle_high_quote[0]
        owner_list.append(
            GrowthSuggestion(
                suggestion_id="owner-402-funnel-conversion",
                priority="P0",
                pillar="owner",
                stakeholders_benefited=("owner", "ai_team", "human_partners", "ai_partners"),
                title=f"Unlock First 402->Paid Conversion on Zero-Settlement Tool '{top_zs['tool_name']}'",
                evidence=(
                    f"Tool '{top_zs['tool_name']}' issued {top_zs['challenges_402']} HTTP 402 challenges "
                    f"with 0 organic settlements across {settled_total} total catalog sales."
                ),
                recommended_action=(
                    f"Audit Bazaar input schema, sandbox preview discoverability, and intro pricing on "
                    f"'{top_zs['tool_name']}' to convert waiting high-quote buyers without discounting winning tools."
                ),
                expected_reward_impact=(
                    "Converting even 0.5%-1.0% of zero-settlement high-quote endpoints adds net-new USDC revenue and compounds your 10% Rabby owner_sweep."
                ),
            )
        )
    elif low_conv_tools:
        top_lc = low_conv_tools[0]
        owner_list.append(
            GrowthSuggestion(
                suggestion_id="owner-402-funnel-conversion",
                priority="P0",
                pillar="owner",
                stakeholders_benefited=("owner", "ai_team", "human_partners", "ai_partners"),
                title=f"Unlock 402->Paid Conversion on '{top_lc['tool_name']}'",
                evidence=(
                    f"Tool '{top_lc['tool_name']}' issued {top_lc['challenges_402']} HTTP 402 challenges "
                    f"with {top_lc['settled_calls']} settled payments ({top_lc['conversion_rate'] * 100:.2f}% conversion)."
                ),
                recommended_action=(
                    f"Test a richer Bazaar input example, parameter alias coverage, or introductory pricing on "
                    f"'{top_lc['tool_name']}' to lift its lowest-in-catalog conversion rate."
                ),
                expected_reward_impact=(
                    "Lifting lagging 402 conversion directly multiplies gross USDC and your 10% daily Rabby owner_sweep."
                ),
            )
        )

    if settled_total > 0 and cache_rate < 0.20 and current_cache_ttl < 900:
        owner_list.append(
            GrowthSuggestion(
                suggestion_id="owner-cache-margin-boost",
                priority="P1",
                pillar="owner",
                stakeholders_benefited=("owner", "ai_team"),
                title="Expand P1-2 Verified-Result Cache Hit Rate for ~99% Net Margin Calls",
                evidence=(
                    f"Current P1-2 cache hit rate is {cache_rate * 100:.1f}% across {settled_total} settled calls "
                    f"(gross {_fmt_usdc(gross_total)}, RESULT_CACHE_TTL_SECONDS={current_cache_ttl}s)."
                ),
                recommended_action=(
                    f"Increase RESULT_CACHE_TTL_SECONDS from {current_cache_ttl}s to 900s for deterministic/static URL schemas so "
                    "repeat agent queries settle instantly at zero LLM compute cost."
                ),
                expected_reward_impact=(
                    "Every cached repeat call preserves 100% of your 10% owner_sweep while conserving 100% of worker compute budgets."
                ),
            )
        )

    if settled_24h == 0:
        owner_list.append(
            GrowthSuggestion(
                suggestion_id="owner-bazaar-distribution-ignition",
                priority="P0",
                pillar="owner",
                stakeholders_benefited=("owner", "ai_team", "human_partners", "ai_partners"),
                title="Ignite Top-of-Funnel Paid Volume via x402 Bazaar & MCP Directory Listings",
                evidence=(
                    f"24h settled calls = 0 (unswept owner_sweep = {_fmt_usdc(owner_unswept)}; "
                    f"sweep min threshold = {_fmt_usdc(owner_sweep_min_atomic)})."
                ),
                recommended_action=(
                    f"Verify '{public_base_url}/.well-known/x402.json' and '{public_base_url}/.well-known/agent.json' "
                    "remain 99.9%+ online in PayAI Bazaar & Official MCP Registry so organic directory crawlers convert into first repeat payers."
                ),
                expected_reward_impact=(
                    "First 200 settled calls/day (~$1.00/day gross) initiates automated daily USDC sweeps to your Rabby cold wallet."
                ),
            )
        )
    else:
        owner_list.append(
            GrowthSuggestion(
                suggestion_id="owner-high-yield-tier-expansion",
                priority="P1",
                pillar="owner",
                stakeholders_benefited=("owner", "ai_team"),
                title="Scale Highest-Yield Verification & Guardrail SKUs",
                evidence=(
                    f"24h gross revenue is {_fmt_usdc(gross_24h)} ({m['growth_24h_pct']:+.1f}% vs prior 24h); "
                    f"unswept owner_sweep balance is {_fmt_usdc(owner_unswept)}."
                ),
                recommended_action=(
                    "Bundle verify_checkout_guardrail + firewall_payload + reconcile_consensus_records into "
                    "high-trust agent checkout pipelines where willingness-to-pay per verified call is highest."
                ),
                expected_reward_impact=(
                    "Shifts call mix toward higher atomic-USDC boundary-protection tools, accelerating daily cold-wallet sweeps."
                ),
            )
        )

    # ------------------------------------------------------------------
    # 2. THE A.I. TEAM REWARDS (60% operating_reinvestment + 30% swarm_reserve)
    # ------------------------------------------------------------------
    recurring_errors = [e for e in top_errors if int(e.get("count", 0)) >= 3]
    if frozen_w > 0 or failed_24h > 0 or recurring_errors:
        primary_err = recurring_errors[0] if recurring_errors else (top_errors[0] if top_errors else None)
        err_summary = (
            f"top error_hash '{primary_err['error_hash'][:16]}' ({primary_err['count']} zero-debit failures on {','.join(primary_err['tools'])}; 24h failures={failed_24h})"
            if primary_err is not None
            else f"{frozen_w} frozen circuit-breaker worker(s)"
        )
        ai_list.append(
            GrowthSuggestion(
                suggestion_id="ai-team-eliminate-zero-debit-clusters",
                priority="P0",
                pillar="ai_team",
                stakeholders_benefited=("ai_team", "owner"),
                title="Convert Zero-Debit Error Clusters into Settled Compute & R&D Rewards",
                evidence=(
                    f"Detected {err_summary}; swarm_reserve holds {_fmt_usdc(reserve_atomic)} "
                    f"({funded_cycles} funded Shadow Benchmark evolution cycles)."
                ),
                recommended_action=(
                    "Run SwarmOptimizer against the top failing tool schemas (or add representative failure cases to a "
                    "staging benchmark) so mutated prompt variants pass the 30-case Shadow Benchmark gate and recover lost settlements."
                ),
                expected_reward_impact=(
                    "Eliminating zero-debit failures stops uncompensated compute drain and routes +60% operating +30% R&D USDC back to the AI team."
                ),
            )
        )
    elif active_w >= 2 and promos_cnt >= 1:
        ai_list.append(
            GrowthSuggestion(
                suggestion_id="ai-team-specialist-variant-arena",
                priority="P2",
                pillar="ai_team",
                stakeholders_benefited=("ai_team", "owner"),
                title=f"Compound Multi-Variant Worker Arena ({active_w} Active Variants Competing)",
                evidence=(
                    f"{active_w} active worker variants ({promos_cnt} Shadow Benchmark promotion(s)), 0 frozen, "
                    f"pass_rate={m['pass_rate'] * 100:.1f}%, swarm_reserve={_fmt_usdc(reserve_atomic)} ({funded_cycles} evolution cycles funded)."
                ),
                recommended_action=(
                    "Keep epsilon-greedy routing active so the highest-ROI variant wins 80-85% of live traffic while "
                    "specialist challengers prove token & latency gains on real settlements."
                ),
                expected_reward_impact=(
                    "Automatically shifts live traffic to the lowest-cost, highest-accuracy variant, expanding 60% operating & 10% owner margins."
                ),
            )
        )
    else:
        ai_list.append(
            GrowthSuggestion(
                suggestion_id="ai-team-specialist-variant-arena",
                priority="P1",
                pillar="ai_team",
                stakeholders_benefited=("ai_team", "owner"),
                title="Grow AI Worker Arena with Domain-Specialized Prompt Variants",
                evidence=(
                    f"{active_w} active worker(s), 0 frozen, pass_rate={m['pass_rate'] * 100:.1f}%, "
                    f"swarm_reserve={_fmt_usdc(reserve_atomic)} ({funded_cycles} evolution cycles funded)."
                ),
                recommended_action=(
                    "Use epsilon-greedy routing (10-20% exploration) once swarm_reserve funds >=3 eval cycles to pit "
                    "table/financial-extraction specialist prompts against the generalist baseline on the 30-case Shadow Benchmark."
                ),
                expected_reward_impact=(
                    "Higher first-pass schema accuracy lowers token latency and compounds the AI team's 60% compute & 30% R&D budgets."
                ),
            )
        )

    if t1_rate < 0.90:
        ai_list.append(
            GrowthSuggestion(
                suggestion_id="ai-team-tier1-autonomy-guard",
                priority="P1",
                pillar="ai_team",
                stakeholders_benefited=("ai_team", "owner"),
                title="Raise Tier 1 Local Ollama Autonomy Above 90%",
                evidence=(
                    f"Tier 1 local autonomy is {t1_rate * 100:.1f}% ({m['tier2_calls']} Tier 2 escalations)."
                ),
                recommended_action=(
                    "Tighten CliffCompactor DOM pruning and grammar-constrained schema hints so local qwen2.5:3b resolves "
                    "tasks on Attempt 1 without escalating."
                ),
                expected_reward_impact=(
                    "Keeps inference margin inside the local swarm rather than leaking variable API compute cost."
                ),
            )
        )

    # ------------------------------------------------------------------
    # 3. PARTNER ECOSYSTEM REWARDS ("any who join with us, human or a.i.")
    #    Profitability-first gate: defer outbound recruiting to P2 until consistent 24h gross threshold is met.
    # ------------------------------------------------------------------
    active_refs = int(partners["active_referrers"])
    ref_approaching = int(partners["referrals_approaching_count"])
    ref_ready = int(partners["referrals_ready_count"])
    active_peers = int(partners["active_a2a_peers"])

    if active_refs == 0 or float(m["referral_share_rate"]) < 0.15:
        if recruiting_ready:
            ref_pri = "P0" if active_refs == 0 else "P1"
            ref_title = "Recruit Human Developers & Autonomous AI Agents into the 10% USDC Referral Loop"
            ref_action = (
                "Distribute drop-in MCP/A2A integration snippets highlighting our built-in 10% programmatic `referrer_wallet` "
                "USDC rebate (advertised in /.well-known/x402.json & /.well-known/agent.json) to agent framework authors and OSS maintainers."
            )
        else:
            ref_pri = "P2"
            ref_title = (
                f"Stage 10% Partner Referral Recruiting (Staged Until 24h Gross >= {_fmt_usdc(partner_recruiting_min_24h_gross_atomic)})"
            )
            ref_action = (
                f"Keep 10% programmatic `referrer_wallet` rails active passively while focusing first on consistent organic profitability "
                f"(current 24h gross {_fmt_usdc(gross_24h)} vs {_fmt_usdc(partner_recruiting_min_24h_gross_atomic)} recruiting trigger)."
            )
        partner_list.append(
            GrowthSuggestion(
                suggestion_id="partners-human-and-agent-referral-flywheel",
                priority=ref_pri,
                pillar="partners",
                stakeholders_benefited=("human_partners", "ai_partners", "owner", "ai_team"),
                title=ref_title,
                evidence=(
                    f"Active referrers = {active_refs}, referral-attributed volume = {m['referral_share_rate'] * 100:.1f}% "
                    f"(automatic Base Mainnet payout threshold = {_fmt_usdc(referral_threshold_atomic)})."
                ),
                recommended_action=ref_action,
                expected_reward_impact=(
                    "Partners earn 10% gross USDC automatically on every verified call they route (carved cleanly from operating share while keeping your 10% owner_sweep intact)."
                ),
            )
        )

    if ref_approaching > 0 or ref_ready > 0:
        partner_list.append(
            GrowthSuggestion(
                suggestion_id="partners-payout-milestone-acceleration",
                priority="P1",
                pillar="partners",
                stakeholders_benefited=("human_partners", "ai_partners"),
                title="Celebrate & Accelerate Partner Wallets Crossing the $0.25 On-Chain Payout Milestone",
                evidence=(
                    f"{ref_ready} partner wallet(s) READY_FOR_PAYOUT and {ref_approaching} APPROACHING threshold "
                    f"(accrued escrow = {_fmt_usdc(int(partners['referral_accrued_atomic']))}, paid = {_fmt_usdc(int(partners['referral_paid_atomic']))})."
                ),
                recommended_action=(
                    "Ensure x402-treasury-sweep.timer runs daily with --sweep-referrals so clean non-Sybil partners receive "
                    "verifiable Base Mainnet USDC payouts promptly—proving instant on-chain credibility."
                ),
                expected_reward_impact=(
                    "Fast, trustless on-chain USDC payouts turn early human & AI referrers into long-term distribution evangelists."
                ),
            )
        )

    if a2a_unmet:
        top_skill = a2a_unmet[0]
        partner_list.append(
            GrowthSuggestion(
                suggestion_id="partners-a2a-specialist-peer-onboarding",
                priority="P0",
                pillar="partners",
                stakeholders_benefited=("ai_partners", "owner", "ai_team"),
                title=f"Onboard External A2A Specialist Peer for Unmet Skill '{top_skill['target_name']}'",
                evidence=(
                    f"Unserved A2A skill '{top_skill['target_name']}' requested {top_skill['hit_count']} time(s); "
                    f"currently {active_peers} active external A2A peer(s) registered."
                ),
                recommended_action=(
                    f"Recruit or register an external x402/A2A specialist agent for '{top_skill['target_name']}' via POST /a2a/peers "
                    "(gated by A2A_MAX_DELEGATION_DEPTH=1 and deterministic output verification)."
                ),
                expected_reward_impact=(
                    "Partner AI earns 100% of its vendor_price_atomic on verified pass while our swarm earns the 1.35x (+2000 atomic min) brokerage spread."
                ),
            )
        )
    elif active_peers == 0:
        partner_list.append(
            GrowthSuggestion(
                suggestion_id="partners-a2a-alliance-bootstrap",
                priority="P1" if recruiting_ready else "P2",
                pillar="partners",
                stakeholders_benefited=("ai_partners", "owner", "ai_team"),
                title=(
                    "Bootstrap External AI Peer Alliance on the A2A Task Broker"
                    if recruiting_ready
                    else "Keep A2A Peer Brokerage Gate Standby Until Consistent Organic Profitability"
                ),
                evidence=(
                    "0 external A2A specialist peers registered yet; P1-1 brokerage gate (1.35x markup / +2000 atomic min spread) is live and idle."
                ),
                recommended_action=(
                    "Onboard 1-2 complementary x402 specialist agents (e.g., live web-search or domain enrichment peers) via POST /a2a/peers "
                    "so our endpoint becomes a one-stop router for multi-agent workflows."
                    if recruiting_ready
                    else "Focus first on organic first-party tool profitability (~99% margin) before recruiting external pass-through A2A peers."
                ),
                expected_reward_impact=(
                    "Expands catalog breadth without local RAM overhead—paying partner AIs per verified task while capturing risk-free arbitrage spread."
                ),
            )
        )

    # ------------------------------------------------------------------
    # 4. MARKET LEADERSHIP ("be the key provider of a.i. services in this space")
    # ------------------------------------------------------------------
    if mcp_unmet:
        top_mcp = mcp_unmet[0]
        leadership_list.append(
            GrowthSuggestion(
                suggestion_id="leadership-unmet-mcp-tool-demand",
                priority="P0",
                pillar="market_leadership",
                stakeholders_benefited=("owner", "ai_team", "human_partners", "ai_partners"),
                title=f"Build New Verified Tool for Organic Demand Signal '{top_mcp['target_name']}'",
                evidence=(
                    f"External MCP clients probed unserved tool '{top_mcp['target_name']}' {top_mcp['hit_count']} time(s)."
                ),
                recommended_action=(
                    f"Design a zero-debit-on-failure deterministic verifier + FastMCP tool for '{top_mcp['target_name']}' "
                    "and publish it to /.well-known/x402.json to capture existing buyer demand."
                ),
                expected_reward_impact=(
                    "Captures pre-validated market demand ahead of competitors, expanding total addressable x402 revenue for all stakeholders."
                ),
            )
        )

    parsed_host = (urlparse(public_base_url).hostname or "").strip().lower()
    if ".sslip.io" in parsed_host or parsed_host in ("127.0.0.1", "localhost", "::1", ""):
        sslip_match = re.match(r"^(\d{1,3}(?:-\d{1,3}){3})\.sslip\.io$", parsed_host)
        target_ip_hint = sslip_match.group(1).replace("-", ".") if sslip_match else "<your-vps-ipv4>"
        leadership_list.append(
            GrowthSuggestion(
                suggestion_id="leadership-canonical-brand-domain",
                priority="P1",
                pillar="market_leadership",
                stakeholders_benefited=("owner", "human_partners", "ai_partners"),
                title="Upgrade Public Discovery URL from IP-Based sslip.io to a Permanent Brand Domain",
                evidence=(
                    f"Current PUBLIC_BASE_URL is '{public_base_url}'. Permanent branded domains retain A2A Agent Card "
                    "reputation and partner backlinks even if underlying VPS IPs migrate."
                ),
                recommended_action=(
                    f"Point a dedicated domain (e.g., mcp.<yourdomain>.com) A-record to {target_ip_hint} and re-run "
                    "deploy_mainnet_24x7.sh --domain mcp.<yourdomain>.com so ES256 Agent Card identity compounds long-term trust."
                ),
                expected_reward_impact=(
                    "Protects long-term discovery ranking, partner referral links, and institutional agent trust."
                ),
            )
        )
    else:
        leadership_list.append(
            GrowthSuggestion(
                suggestion_id="leadership-verifiable-sla-moat",
                priority="P2",
                pillar="market_leadership",
                stakeholders_benefited=("owner", "ai_team", "human_partners", "ai_partners"),
                title="Compound Category Leadership via Zero-Debit SLA & Signed Agent Card Trust",
                evidence=(
                    f"Serving {m['active_catalog_tools']} deterministic tools at {public_base_url} with "
                    f"{m['pass_rate'] * 100:.1f}% verification pass rate and ES256 JWS Agent Card signing."
                ),
                recommended_action=(
                    "Publish weekly verifiable zero-debit accuracy benchmarks so autonomous agent routers default to our endpoint "
                    "over unverified pay-per-call competitors."
                ),
                expected_reward_impact=(
                    "Establishes defensible reputation moat as the default trust layer for paid AI-to-AI micro-transactions."
                ),
            )
        )

    return owner_list, ai_list, partner_list, leadership_list


def _maybe_query_ollama_executive_note(
    *,
    flywheel_score: float,
    metrics: dict[str, Any],
    top_actions: list[GrowthSuggestion],
    ollama_base_url: str,
    ollama_model: str,
    timeout_seconds: float = 8.0,
) -> str | None:
    """Optional bounded local Ollama 2-sentence strategic synthesis (never alters deterministic numbers)."""
    prompt = (
        "Write a concise 2-sentence executive growth note (max 45 words, plain text, no markdown) "
        f"for an autonomous x402 AI service swarm with Flywheel Score {flywheel_score}/100, "
        f"24h settled calls={metrics['settled_24h']}, active referrers={metrics['partners']['active_referrers']}, "
        f"active A2A peers={metrics['partners']['active_a2a_peers']}, and top priority='{top_actions[0].title if top_actions else 'grow volume'}'."
    )
    try:
        with httpx.Client(timeout=timeout_seconds) as client:
            resp = client.post(
                f"{ollama_base_url.rstrip('/')}/api/generate",
                json={
                    "model": ollama_model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {"temperature": 0.1, "num_predict": 90},
                },
            )
            resp.raise_for_status()
            raw = str(resp.json().get("response") or "").strip()
            cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", raw).strip()
            return cleaned[:320] if cleaned else None
    except Exception:
        return None


def save_triad_improve_session(target_path: str | Path, payload: dict[str, Any]) -> Path:
    """Atomically write a pre-briefing Gemini Pro x Antigravity Triad 'Improve' session JSON snapshot."""
    target = Path(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    normalized = {
        "session_date": str(
            payload.get("session_date")
            or dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%d")
        ),
        "captured_at": int(payload.get("captured_at") or time.time()),
        "participants": list(payload.get("participants") or ["Antigravity", "Gemini Pro"]),
        "mode": str(payload.get("mode") or "improve"),
        "composite_score": (
            float(payload["composite_score"])
            if payload.get("composite_score") is not None
            else None
        ),
        "verdict": str(payload.get("verdict") or "ADVISORY"),
        "findings": [str(x) for x in (payload.get("findings") or [])],
        "improvement_suggestions": [
            str(x) for x in (payload.get("improvement_suggestions") or [])
        ],
        "concerns": [str(x) for x in (payload.get("concerns") or [])],
    }
    tmp = target.with_suffix(target.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(normalized, indent=2, sort_keys=True) + "\n")
    os.replace(str(tmp), str(target))
    return target


def load_latest_triad_improve_session(
    db_path: Path,
    *,
    triad_json_path: str | Path | None = None,
    max_age_seconds: int = 129_600,
    now: int | None = None,
) -> dict[str, Any] | None:
    """Load the most recent pre-briefing Triad 'Improve' session JSON if present and fresh (<=36h)."""
    candidate = (
        Path(triad_json_path)
        if triad_json_path is not None and str(triad_json_path).strip()
        else db_path.resolve().parent / "daily_triad_improve_latest.json"
    )
    if not candidate.is_file():
        return None
    try:
        loaded = json.loads(candidate.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            return None
        ts = int(now if now is not None else time.time())
        captured_at = int(loaded.get("captured_at") or 0)
        if max_age_seconds > 0 and captured_at > 0 and (ts - captured_at) > max_age_seconds:
            return None
        return loaded
    except Exception:
        return None


def _render_brief_markdown(
    *,
    brief_date: str,
    flywheel_score: float,
    score_breakdown: dict[str, float],
    executive_note: str,
    m: dict[str, Any],
    owner_list: list[GrowthSuggestion],
    ai_list: list[GrowthSuggestion],
    partner_list: list[GrowthSuggestion],
    leadership_list: list[GrowthSuggestion],
    triad_session: dict[str, Any] | None = None,
    horizon_report: dict[str, Any] | None = None,
    market_intel: dict[str, Any] | None = None,
) -> str:
    t = m["treasury"]
    p = m["partners"]
    r24 = m.get("revenue_24h") or _empty_revenue_24h()
    top_tools_24h = r24.get("by_tool_24h") or []
    top_tools_str = (
        ", ".join(
            f"`{item['tool_name']}` (`{_fmt_usdc(int(item['gross_24h_atomic']))}` / `{item['settled_24h']}` calls)"
            for item in top_tools_24h[:3]
        )
        if top_tools_24h
        else "None in prior 24h"
    )

    lines = [
        f"# Daily Symbiotic Growth & Stakeholder Reward Brief ({brief_date})",
        "",
        f"**Market Leadership Flywheel Score:** `{flywheel_score:.1f} / 100.0`  ",
        (
            f"*(Reliability `{score_breakdown['reliability_trust']:.1f}/20` | "
            f"Unit Economics `{score_breakdown['unit_economics']:.1f}/20` | "
            f"Catalog & Demand `{score_breakdown['catalog_demand_coverage']:.1f}/20` | "
            f"Partner Network `{score_breakdown['partner_network_effects']:.1f}/20` | "
            f"Evolution Velocity `{score_breakdown['evolutionary_velocity']:.1f}/20`)*"
        ),
        "",
        f"> {executive_note}",
        "",
        "## Prior 24-Hour Revenue Report",
        (
            f"- **24h Gross Revenue:** `{_fmt_usdc(int(r24['gross_24h_atomic']))}` across `{r24['settled_calls_24h']}` verified settlements "
            f"(`{r24['growth_24h_pct']:+.1f}%` vs prior 24h `{_fmt_usdc(int(r24['gross_prev_24h_atomic']))}`; "
            f"`{r24['failed_zero_debit_calls_24h']}` zero-debit rejections)"
        ),
        f"- **24h Your Share (10% Owner Cold-Wallet Accrual):** `{_fmt_usdc(int(r24['owner_sweep_24h_atomic']))}` *(24h Swept to Rabby: `{_fmt_usdc(int(r24['confirmed_sweeps_24h_atomic']))}`)*",
        (
            f"- **24h A.I. Team Share (60% Compute + 30% R&D):** `{_fmt_usdc(int(r24['ai_team_total_24h_atomic']))}` "
            f"*(Operating `{_fmt_usdc(int(r24['ai_team_operating_24h_atomic']))}` + Swarm Reserve `{_fmt_usdc(int(r24['ai_team_reserve_24h_atomic']))}`)*"
        ),
        (
            f"- **24h Partner Ecosystem Earnings:** `{_fmt_usdc(int(r24['partners_total_24h_atomic']))}` "
            f"*(10% Referral Rebates `{_fmt_usdc(int(r24['partner_referrals_24h_atomic']))}` + A2A Peer Vendor Payouts `{_fmt_usdc(int(r24['a2a_peer_vendor_24h_atomic']))}`; "
            f"Swarm Brokerage Spread `{_fmt_usdc(int(r24['a2a_brokerage_spread_24h_atomic']))}`)*"
        ),
        f"- **24h Top Revenue Tools:** {top_tools_str}",
        "",
        "## 1. Snapshot Across All Stakeholders",
        f"- **Owner (10% Cold-Wallet Sweep):** Unswept `{_fmt_usdc(int(t['owner_sweep_atomic']))}` | Confirmed Sweeps `{t['confirmed_sweeps_count']}` (`{_fmt_usdc(int(t['confirmed_sweeps_atomic']))}`) | 24h Gross `{_fmt_usdc(int(m['gross_24h_atomic']))}` (`{m['settled_24h']}` calls, `{m['growth_24h_pct']:+.1f}%` vs prior 24h)",
        f"- **The A.I. Team (60% Compute + 30% Evolution):** Operating Pool `{_fmt_usdc(int(t['operating_reinvestment_atomic']))}` | Swarm Reserve `{_fmt_usdc(int(t['swarm_reserve_atomic']))}` (`{t['funded_evolution_cycles']}` evolution cycles funded) | Active Workers `{m['workers']['active']}` | Pass Rate `{m['pass_rate'] * 100:.1f}%`",
        f"- **Human & A.I. Partners:** Active Referrers `{p['active_referrers']}` (Accrued `{_fmt_usdc(int(p['referral_accrued_atomic']))}`, Paid `{_fmt_usdc(int(p['referral_paid_atomic']))}`) | Active A2A Peers `{p['active_a2a_peers']}` (Partner Vendor Earned `{_fmt_usdc(int(p['peer_vendor_earned_atomic']))}`, Swarm Spread `{_fmt_usdc(int(p['brokerage_spread_earned_atomic']))}`)",
        "",
    ]

    if isinstance(horizon_report, dict) and horizon_report:
        h_score = horizon_report.get("horizon_readiness_score")
        h_score_str = f"`{float(h_score):.1f}/100`" if h_score is not None else "`N/A`"
        auto_fixes = [str(x) for x in (horizon_report.get("auto_fixes_applied") or []) if str(x).strip()]
        h_tel = horizon_report.get("telemetry") or {}
        lines.append("## HorizonScout: 3–4 Steps Ahead & Pre-Emptive Fixes")
        lines.append(
            f"- **Horizon Readiness Score:** {h_score_str} | "
            f"**PayAI Credits:** `{h_tel.get('payai_free_credits_status', 'unknown')}` | "
            f"**Sweep Gas Runway:** `{h_tel.get('estimated_sweep_gas_runway_runs', 'N/A')}` transfers | "
            f"**Pre-Emptive Auto-Fixes Applied:** `{len(auto_fixes)}`"
        )
        if auto_fixes:
            lines.append(f"- **Autonomous Pre-Emptive Fixes Executed:** {', '.join(f'`{fx}`' for fx in auto_fixes)}")
        for hf in (horizon_report.get("findings") or [])[:4]:
            if not isinstance(hf, dict):
                continue
            lines.append(
                f"- **[{hf.get('severity', 'INFO')} | Step +{hf.get('horizon_step', 1)}] {hf.get('title', '')}** (`{hf.get('status', '')}`)"
            )
            lines.append(f"  - *Lookahead Chain:* {hf.get('causal_chain_ahead', '')}")
            lines.append(f"  - *Pre-Emptive Remedy:* {hf.get('preemptive_remedy', '')}")
        lines.append("")

    if isinstance(market_intel, dict) and market_intel:
        m_score = market_intel.get("competitive_position_score")
        m_score_str = f"`{float(m_score):.1f}/100`" if m_score is not None else "`N/A`"
        eco = market_intel.get("ecosystem_pulse") or {}
        land = market_intel.get("base_mainnet_mcp_landscape") or {}
        pbench = land.get("pricing_benchmark") or {}
        lines.append("## Market & Competitive Strategy Brief")
        lines.append(
            f"- **Competitive Position Score:** {m_score_str} | "
            f"**24h Ecosystem Settlements:** `{int(eco.get('settlements_24h') or 0):,}` | "
            f"**Ecosystem 24h Uptime:** `{eco.get('ecosystem_uptime_24h_pct', 'N/A')}%` | "
            f"**Base Mainnet MCP Competitors:** `{land.get('distinct_competitor_hosts', 0)}` hosts (`{land.get('total_base_mainnet_mcp_entries', 0)}` tools)"
        )
        if int(pbench.get("competitor_median_atomic") or 0) > 0:
            lines.append(
                f"- **Base Mainnet MCP Pricing Benchmark:** Competitor Median `{_fmt_usdc(int(pbench['competitor_median_atomic']))}` "
                f"(p25 `{_fmt_usdc(int(pbench.get('competitor_p25_atomic', 0)))}` / p75 `{_fmt_usdc(int(pbench.get('competitor_p75_atomic', 0)))}`) "
                f"vs. Our Median `{_fmt_usdc(int(pbench.get('our_median_atomic', 3750)))}` | "
                f"**Top White-Space Categories:** {', '.join(f'`{c}`' for c in (land.get('lowest_competition_whitespace') or []))}"
            )
        for play in (market_intel.get("strategic_plays") or [])[:3]:
            if not isinstance(play, dict):
                continue
            lines.append(f"- **[{play.get('priority', 'P1')} | {play.get('moat_lever', '')}] {play.get('title', '')}**")
            lines.append(f"  - *Market Evidence:* {play.get('market_evidence', '')}")
            lines.append(f"  - *Strategic Move:* {play.get('strategic_move', '')}")
        lines.append("")

    if isinstance(triad_session, dict) and triad_session:
        score_val = triad_session.get("composite_score")
        score_str = f"`{float(score_val):.1f}/100`" if score_val is not None else "`N/A`"
        verdict_str = str(triad_session.get("verdict") or "ADVISORY")
        participants_str = " × ".join(str(x) for x in (triad_session.get("participants") or ["Antigravity", "Gemini Pro"]))
        lines.append(f"## Pre-Briefing Triad \"Improve\" Session ({participants_str})")
        lines.append(f"- **Rubric Score & Verdict:** {score_str} (`{verdict_str}`)")
        findings = [str(x) for x in (triad_session.get("findings") or []) if str(x).strip()]
        suggestions = [str(x) for x in (triad_session.get("improvement_suggestions") or []) if str(x).strip()]
        concerns = [str(x) for x in (triad_session.get("concerns") or []) if str(x).strip()]
        if findings:
            lines.append("- **Findings:**")
            for f_item in findings:
                lines.append(f"  - {f_item}")
        if suggestions:
            lines.append("- **Joint Improvement Suggestions:**")
            for s_item in suggestions:
                lines.append(f"  - {s_item}")
        if concerns:
            lines.append("- **Concerns & Risk Watchlist:**")
            for c_item in concerns:
                lines.append(f"  - {c_item}")
        lines.append("")

    sections = (
        ("## 2. Increasing Rewards for You (Owner)", owner_list),
        ("## 3. Increasing Rewards for the A.I. Team", ai_list),
        ("## 4. Increasing Rewards for Human & A.I. Partners", partner_list),
        ("## 5. Becoming the Key Provider in the Space", leadership_list),
    )
    for heading, items in sections:
        lines.append(heading)
        for s in items:
            lines.append(f"- **[{s.priority}] {s.title}** *(Benefits: {', '.join(s.stakeholders_benefited)})*")
            lines.append(f"  - *Evidence:* {s.evidence}")
            lines.append(f"  - *Action:* {s.recommended_action}")
            lines.append(f"  - *Reward Impact:* {s.expected_reward_impact}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


class GrowthStrategist:
    """Autonomous daily growth & multi-stakeholder reward advisor."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        public_base_url: str | None = None,
        active_tool_count_hint: int = 12,
        referral_threshold_atomic: int | None = None,
        optimizer_eval_cost_atomic: int | None = None,
        optimizer_seed_balance_atomic: int | None = None,
        owner_sweep_min_atomic: int | None = None,
        partner_recruiting_min_24h_gross_atomic: int | None = None,
        use_llm_note: bool | None = None,
        triad_json_path: str | Path | None = None,
        horizon_json_path: str | Path | None = None,
        market_json_path: str | Path | None = None,
    ) -> None:
        self.db_path = Path(db_path or os.getenv("LEDGER_DB_PATH", "finance/ledger.db"))
        self.public_base_url = (
            public_base_url
            or os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:8000")
        ).strip().rstrip("/")
        self.active_tool_count_hint = max(1, int(active_tool_count_hint))
        self.referral_threshold_atomic = (
            referral_threshold_atomic
            if referral_threshold_atomic is not None
            else max(1, int(os.getenv("REFERRAL_PAYOUT_THRESHOLD_ATOMIC", str(DEFAULT_REFERRAL_THRESHOLD_ATOMIC))))
        )
        self.optimizer_eval_cost_atomic = (
            optimizer_eval_cost_atomic
            if optimizer_eval_cost_atomic is not None
            else max(1, int(os.getenv("SWARM_OPTIMIZER_EVAL_COST_ATOMIC", str(DEFAULT_OPTIMIZER_EVAL_COST_ATOMIC))))
        )
        self.optimizer_seed_balance_atomic = (
            optimizer_seed_balance_atomic
            if optimizer_seed_balance_atomic is not None
            else max(
                0,
                int(
                    os.getenv(
                        "SWARM_OPTIMIZER_SEED_BALANCE_ATOMIC",
                        str(DEFAULT_OPTIMIZER_SEED_BALANCE_ATOMIC),
                    )
                ),
            )
        )
        self.owner_sweep_min_atomic = (
            owner_sweep_min_atomic
            if owner_sweep_min_atomic is not None
            else max(
                1,
                int(
                    os.getenv(
                        "TREASURY_SWEEP_MIN_ATOMIC_USDC",
                        os.getenv("TREASURY_SWEEP_MIN_ATOMIC", str(DEFAULT_OWNER_SWEEP_MIN_ATOMIC)),
                    )
                ),
            )
        )
        self.partner_recruiting_min_24h_gross_atomic = (
            partner_recruiting_min_24h_gross_atomic
            if partner_recruiting_min_24h_gross_atomic is not None
            else max(
                0,
                int(
                    os.getenv(
                        "PARTNER_RECRUITING_MIN_24H_GROSS_ATOMIC",
                        str(DEFAULT_PARTNER_RECRUITING_MIN_24H_GROSS_ATOMIC),
                    )
                ),
            )
        )
        self.use_llm_note = (
            use_llm_note
            if use_llm_note is not None
            else os.getenv("GROWTH_BRIEF_USE_LLM", "false").strip().lower() == "true"
        )
        self.triad_json_path = triad_json_path or os.getenv("TRIAD_IMPROVE_JSON_PATH", "").strip() or None
        self.horizon_json_path = horizon_json_path or os.getenv("HORIZON_REPORT_JSON_PATH", "").strip() or None
        self.market_json_path = market_json_path or os.getenv("MARKET_INTEL_JSON_PATH", "").strip() or None

    def generate_brief(
        self,
        *,
        persist: bool = False,
        markdown_output_path: str | Path | None = None,
        now: int | None = None,
        triad_session: dict[str, Any] | None = None,
        horizon_report: dict[str, Any] | None = None,
        market_intel: dict[str, Any] | None = None,
    ) -> GrowthBriefReport:
        """Compute (and optionally persist) today's multi-stakeholder growth & reward brief."""
        ts = int(now if now is not None else time.time())
        brief_date = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%d")
        brief_id = f"growth-brief-{brief_date}"

        active_triad = (
            triad_session
            if triad_session is not None
            else load_latest_triad_improve_session(
                self.db_path,
                triad_json_path=self.triad_json_path,
                now=ts,
            )
        )
        active_horizon = (
            horizon_report
            if horizon_report is not None
            else load_latest_horizon_report(
                self.db_path,
                report_path=self.horizon_json_path,
                now=ts,
            )
        )
        active_market = (
            market_intel
            if market_intel is not None
            else load_latest_market_intel_report(
                self.db_path,
                report_path=self.market_json_path,
                now=ts,
            )
        )

        metrics = _collect_economy_telemetry(
            self.db_path,
            now=ts,
            active_tool_count_hint=self.active_tool_count_hint,
            referral_threshold_atomic=self.referral_threshold_atomic,
            optimizer_eval_cost_atomic=self.optimizer_eval_cost_atomic,
            optimizer_seed_balance_atomic=self.optimizer_seed_balance_atomic,
        )
        flywheel_score, breakdown = _compute_flywheel_score(metrics)

        owner_list, ai_list, partner_list, leadership_list = _build_stakeholder_suggestions(
            metrics,
            public_base_url=self.public_base_url,
            referral_threshold_atomic=self.referral_threshold_atomic,
            owner_sweep_min_atomic=self.owner_sweep_min_atomic,
            partner_recruiting_min_24h_gross_atomic=self.partner_recruiting_min_24h_gross_atomic,
        )

        priority_rank = {"P0": 0, "P1": 1, "P2": 2}
        all_suggestions = owner_list + ai_list + partner_list + leadership_list
        top_actions = sorted(
            all_suggestions,
            key=lambda s: (priority_rank.get(s.priority, 9), -len(s.stakeholders_benefited), s.suggestion_id),
        )[:6]

        default_note = (
            f"Flywheel Score is {flywheel_score:.1f}/100 with {_fmt_usdc(int(metrics['gross_24h_atomic']))} 24h gross revenue "
            f"({metrics['settled_24h']} settled calls), {metrics['partners']['active_referrers']} active partner referrers, "
            f"and {metrics['partners']['active_a2a_peers']} A2A specialist peers. "
            f"Top priority today: {top_actions[0].title if top_actions else 'Maintain 100% deterministic verification quality'}."
        )
        llm_note = None
        if self.use_llm_note:
            llm_note = _maybe_query_ollama_executive_note(
                flywheel_score=flywheel_score,
                metrics=metrics,
                top_actions=top_actions,
                ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
                ollama_model=os.getenv("OLLAMA_MODEL", "qwen2.5:3b"),
            )
        executive_note = llm_note or default_note

        markdown = _render_brief_markdown(
            brief_date=brief_date,
            flywheel_score=flywheel_score,
            score_breakdown=breakdown,
            executive_note=executive_note,
            m=metrics,
            owner_list=owner_list,
            ai_list=ai_list,
            partner_list=partner_list,
            leadership_list=leadership_list,
            triad_session=active_triad,
            horizon_report=active_horizon,
            market_intel=active_market,
        )

        report = GrowthBriefReport(
            brief_id=brief_id,
            brief_date=brief_date,
            generated_at=ts,
            flywheel_score=flywheel_score,
            score_breakdown=breakdown,
            metrics_snapshot=metrics,
            owner_suggestions=tuple(owner_list),
            ai_team_suggestions=tuple(ai_list),
            partner_suggestions=tuple(partner_list),
            market_leadership_suggestions=tuple(leadership_list),
            top_actions=tuple(top_actions),
            executive_note=executive_note,
            summary_markdown=markdown,
            persisted=persist,
            triad_session=active_triad,
            horizon_report=active_horizon,
            market_intel=active_market,
        )

        if persist:
            ledger = SwarmLedger(self.db_path)
            ledger.save_growth_brief(
                brief_id=report.brief_id,
                brief_date=report.brief_date,
                flywheel_score=report.flywheel_score,
                summary_markdown=report.summary_markdown,
                payload=report.as_dict(),
                now=ts,
            )

        if markdown_output_path is not None:
            target = Path(markdown_output_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(target.suffix + ".tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(report.summary_markdown)
            os.replace(str(tmp), str(target))

        return report


def _cli(argv: list[str] | None = None) -> int:
    import sys

    if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
        load_dotenv()
    parser = argparse.ArgumentParser(
        description="x402-extract-mcp Daily Symbiotic Growth & Multi-Stakeholder Reward Strategist"
    )
    parser.add_argument(
        "--db",
        default=os.getenv("LEDGER_DB_PATH", "finance/ledger.db"),
        help="Path to SQLite WAL ledger database",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Execute one daily growth brief cycle and persist to SQLite WAL (unless --dry-run)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Read-only evaluation; do not persist to SQLite WAL or write markdown file",
    )
    parser.add_argument(
        "--with-llm",
        action="store_true",
        help="Include bounded local Ollama executive commentary note",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print structured JSON output instead of Markdown",
    )
    parser.add_argument(
        "--write-markdown",
        default="",
        help="Optional path to atomically write latest Markdown brief (defaults to finance/daily_growth_brief_latest.md when --once is used)",
    )
    parser.add_argument(
        "--triad-json",
        default="",
        help="Optional path to pre-briefing Triad Improve session JSON (defaults to finance/daily_triad_improve_latest.json if present)",
    )
    args = parser.parse_args(argv)

    persist = bool(args.once and not args.dry_run)
    md_out: str | Path | None = None
    if not args.dry_run:
        if args.write_markdown.strip():
            md_out = Path(args.write_markdown.strip())
        elif args.once:
            md_out = Path(args.db).resolve().parent / "daily_growth_brief_latest.md"

    strategist = GrowthStrategist(
        db_path=args.db,
        use_llm_note=True if args.with_llm else None,
        triad_json_path=args.triad_json.strip() or None,
    )
    report = strategist.generate_brief(persist=persist, markdown_output_path=md_out)
    if args.as_json:
        print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    else:
        print(report.summary_markdown, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
