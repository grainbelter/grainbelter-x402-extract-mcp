#!/usr/bin/env python3
"""Read-only live CLI status monitor for x402-extract-mcp (SQLite WAL).

Queries finance/ledger.db strictly in read-only URI mode (?mode=ro) so it never
blocks or mutates active worker/server transactions during the 14-day Base Mainnet canary.

Reports:
  1. Variant / worker status (active, frozen_circuit_breaker, bankrupt), ROI fitness, balances.
  2. Settled call count, gross USDC, P1-2 verified-result cache hit rate, and top error_hash clusters.
  3. Unswept Owner Treasury balance, Swarm Reserve balance, referral accounts approaching/above
     the $0.25 (250,000 atomic USDC) payout threshold, and Sybil-flagged accounts.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import quote

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

ATOMIC_USDC_PER_USDC = 1_000_000
DEFAULT_REFERRAL_THRESHOLD_ATOMIC = 250_000  # $0.25 USDC


def _format_usd(atomic_usdc: int) -> str:
    return f"${atomic_usdc / ATOMIC_USDC_PER_USDC:,.6f}"


def _open_readonly_sqlite(db_path: Path) -> sqlite3.Connection:
    resolved = db_path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Ledger database not found: {resolved}")
    uri = f"file:{quote(str(resolved))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def _map_variant_status(raw_status: str, frozen_reason: str | None) -> str:
    if raw_status == "frozen":
        if frozen_reason and "circuit_breaker" in frozen_reason:
            return "frozen_circuit_breaker"
        return "frozen_circuit_breaker"
    return raw_status


def collect_swarm_status(
    db_path: str | Path,
    *,
    referral_payout_threshold_atomic: int = DEFAULT_REFERRAL_THRESHOLD_ATOMIC,
    top_errors: int = 5,
    public_base_url: str | None = None,
    active_tool_count_hint: int = 12,
) -> dict[str, Any]:
    """Read-only snapshot of swarm variants, settlements, P1-2 cache, treasury, referrals, and Sybil flags."""
    path = Path(db_path)
    now = int(time.time())
    conn = _open_readonly_sqlite(path)
    try:
        journal_row = conn.execute("PRAGMA journal_mode;").fetchone()
        journal_mode = str(journal_row[0]).lower() if journal_row else "unknown"

        # 1. Variant status, ROI fitness, and wallet balances
        variants: list[dict[str, Any]] = []
        status_counts = {"active": 0, "frozen_circuit_breaker": 0, "bankrupt": 0}
        if _table_exists(conn, "workers"):
            worker_rows = conn.execute(
                "SELECT * FROM workers ORDER BY worker_id ASC"
            ).fetchall()
            for row in worker_rows:
                rev = int(row["total_revenue_atomic"])
                cost = int(row["total_cost_atomic"])
                net = rev - cost
                if cost > 0:
                    roi_display = f"{(net / cost):.2f}x"
                    roi_value: float | str = round(net / cost, 4)
                elif rev > 0:
                    roi_display = "inf"
                    roi_value = "inf"
                else:
                    roi_display = "0.00x"
                    roi_value = 0.0

                mapped_status = _map_variant_status(str(row["status"]), row["frozen_reason"])
                status_counts[mapped_status] = status_counts.get(mapped_status, 0) + 1
                variants.append(
                    {
                        "worker_id": str(row["worker_id"]),
                        "model_name": str(row["model_name"]),
                        "status": mapped_status,
                        "balance_atomic": int(row["balance_atomic"]),
                        "balance_usdc": round(int(row["balance_atomic"]) / ATOMIC_USDC_PER_USDC, 6),
                        "total_revenue_atomic": rev,
                        "total_cost_atomic": cost,
                        "net_profit_atomic": net,
                        "roi_fitness": roi_value,
                        "roi_display": roi_display,
                        "success_count": int(row["success_count"]),
                        "failure_count": int(row["failure_count"]),
                        "consecutive_error_hash": row["consecutive_error_hash"],
                        "consecutive_error_count": int(row["consecutive_error_count"]),
                        "frozen_reason": row["frozen_reason"],
                    }
                )

        def _variant_sort_key(item: dict[str, Any]) -> tuple[int, int, float, int, str]:
            st_rank = 2 if item["status"] == "active" else (1 if "frozen" in item["status"] else 0)
            roi = item["roi_fitness"]
            if roi == "inf":
                roi_tier, roi_num = 2, float(item["total_revenue_atomic"])
            else:
                roi_tier, roi_num = 1, float(roi)
            return (-st_rank, -roi_tier, -roi_num, -int(item["balance_atomic"]), str(item["worker_id"]))

        variants.sort(key=_variant_sort_key)

        # 2. Settled calls, gross USDC, 24h window, Tier 1/2 ratio, P1-2 cache hit rate, referrals, and top error_hash clusters
        from finance.ledger import is_self_seed_settlement, resolve_configured_pay_to

        configured_pay_to = resolve_configured_pay_to()
        settled_calls = 0
        settled_calls_24h = 0
        gross_usdc_atomic = 0
        gross_usdc_24h_atomic = 0
        self_seed_calls = 0
        self_seed_calls_24h = 0
        self_seed_gross_atomic = 0
        cache_hit_settlements = 0
        tier1_calls = 0
        tier2_escalated_calls = 0
        deterministic_calls = 0
        failed_calls = 0
        cutoff_24h = now - 86_400
        referrals_map: dict[str, dict[str, Any]] = {}
        error_clusters_map: dict[str, dict[str, Any]] = {}
        sybil_accounts: dict[str, set[str]] = defaultdict(set)

        # Prefer authoritative referrals table when populated (coalescing any legacy mixed-case rows)
        table_referral_keys: set[str] = set()
        referral_escrow_atomic = 0
        if _table_exists(conn, "referrals"):
            for rrow in conn.execute("SELECT * FROM referrals").fetchall():
                rwallet = str(rrow["referrer_wallet"]).strip()
                if not rwallet:
                    continue
                rkey = rwallet.lower()
                accrued = int(rrow["accrued_atomic"])
                referral_escrow_atomic += accrued
                table_referral_keys.add(rkey)
                existing_rec = referrals_map.get(rkey)
                if existing_rec is not None:
                    existing_rec["attributed_atomic"] += accrued
                    existing_rec["paid_atomic"] += int(rrow["paid_atomic"])
                    existing_rec["settled_referrals"] += int(rrow["settled_count"])
                else:
                    referrals_map[rkey] = {
                        "referrer_wallet": rwallet,
                        "attributed_atomic": accrued,
                        "paid_atomic": int(rrow["paid_atomic"]),
                        "settled_referrals": int(rrow["settled_count"]),
                    }

        if _table_exists(conn, "ledger_entries"):
            settlement_rows = conn.execute(
                """
                SELECT tool_name, payer, amount_atomic, metadata_json, created_at
                FROM ledger_entries
                WHERE entry_type = 'settlement'
                """
            ).fetchall()
            for row in settlement_rows:
                amt = int(row["amount_atomic"])
                ts_row = int(row["created_at"] or 0)
                meta: dict[str, Any] = {}
                if row["metadata_json"]:
                    try:
                        parsed = json.loads(row["metadata_json"])
                        if isinstance(parsed, dict):
                            meta = parsed
                    except Exception:
                        meta = {}
                if is_self_seed_settlement(row["payer"], meta, configured_pay_to):
                    self_seed_calls += 1
                    self_seed_gross_atomic += amt
                    if ts_row >= cutoff_24h:
                        self_seed_calls_24h += 1
                    continue

                settled_calls += 1
                gross_usdc_atomic += amt
                if ts_row >= cutoff_24h:
                    settled_calls_24h += 1
                    gross_usdc_24h_atomic += amt
                if meta.get("cache_hit") is True:
                    cache_hit_settlements += 1
                tier_used = str(meta.get("tier_used") or "")
                if tier_used == "tier2":
                    tier2_escalated_calls += 1
                elif tier_used == "tier1":
                    tier1_calls += 1
                else:
                    deterministic_calls += 1

                if meta.get("referral_sybil_collapsed") is True:
                    bad_ref = str(meta.get("referral_sybil_wallet") or "").strip().lower()
                    if bad_ref:
                        sybil_accounts[bad_ref].add("referral_sybil_collapsed")
                    if row["payer"]:
                        sybil_accounts[str(row["payer"]).strip().lower()].add("referral_sybil_collapsed")

                ref_wallet = meta.get("referrer_wallet")
                if isinstance(ref_wallet, str) and ref_wallet.strip():
                    key = ref_wallet.strip().lower()
                    if key not in table_referral_keys:
                        attr_atomic = int(meta.get("referrer_attributed_atomic") or 0)
                        rec = referrals_map.setdefault(
                            key,
                            {
                                "referrer_wallet": ref_wallet.strip(),
                                "attributed_atomic": 0,
                                "paid_atomic": 0,
                                "settled_referrals": 0,
                            },
                        )
                        rec["attributed_atomic"] += attr_atomic
                        rec["settled_referrals"] += 1

            failure_rows = conn.execute(
                """
                SELECT tool_name, payer, error_hash, created_at
                FROM ledger_entries
                WHERE entry_type = 'failure'
                """
            ).fetchall()
            failed_calls = len(failure_rows)
            for row in failure_rows:
                eh = str(row["error_hash"] or "unknown")
                cluster = error_clusters_map.setdefault(
                    eh,
                    {"error_hash": eh, "count": 0, "tools": set(), "last_seen": 0},
                )
                cluster["count"] += 1
                if row["tool_name"]:
                    cluster["tools"].add(str(row["tool_name"]))
                ts = int(row["created_at"] or 0)
                if ts > cluster["last_seen"]:
                    cluster["last_seen"] = ts
                if "sybil" in eh.lower() and row["payer"]:
                    sybil_accounts[str(row["payer"]).lower()].add(f"ledger_failure:{eh}")

        # P1-2 SQLite WAL verified_result_cache metrics
        cache_live_entries = 0
        cache_table_hits = 0
        if _table_exists(conn, "verified_result_cache"):
            cache_live_entries = int(
                conn.execute(
                    "SELECT COUNT(*) FROM verified_result_cache WHERE expires_at > ?",
                    (now,),
                ).fetchone()[0]
            )
            cache_table_hits = int(
                conn.execute(
                    "SELECT COALESCE(SUM(hit_count), 0) FROM verified_result_cache"
                ).fetchone()[0]
            )

        effective_cache_hits = max(cache_hit_settlements, cache_table_hits)
        cache_hit_rate = (
            round(cache_hit_settlements / settled_calls, 4)
            if settled_calls > 0
            else 0.0
        )

        # Top error_hash clusters sorted by frequency desc, then error_hash asc
        top_error_clusters = [
            {
                "error_hash": c["error_hash"],
                "count": c["count"],
                "tools": sorted(c["tools"]),
                "last_seen": c["last_seen"],
            }
            for c in sorted(
                error_clusters_map.values(),
                key=lambda item: (-item["count"], item["error_hash"]),
            )[: max(1, top_errors)]
        ]

        # 3. Treasury balances & sweeps
        treasury_balances = {
            "operating_reinvestment": 0,
            "swarm_reserve": 0,
            "owner_sweep": 0,
        }
        if _table_exists(conn, "treasury_buckets"):
            for row in conn.execute("SELECT bucket_name, balance_atomic FROM treasury_buckets").fetchall():
                treasury_balances[str(row["bucket_name"])] = int(row["balance_atomic"])

        confirmed_sweeps_count = 0
        confirmed_sweeps_atomic = 0
        if _table_exists(conn, "treasury_sweeps"):
            sweep_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt, COALESCE(SUM(amount_atomic), 0) AS total
                FROM treasury_sweeps
                WHERE status = 'confirmed'
                """
            ).fetchone()
            if sweep_row is not None:
                confirmed_sweeps_count = int(sweep_row["cnt"])
                confirmed_sweeps_atomic = int(sweep_row["total"])

        promotions: list[dict[str, Any]] = []
        if _table_exists(conn, "worker_strategies"):
            for srow in conn.execute(
                """
                SELECT worker_id, prompt_version, parent_worker_id, benchmark_score, updated_at
                FROM worker_strategies
                ORDER BY updated_at DESC, prompt_version DESC
                LIMIT 10
                """
            ).fetchall():
                promotions.append(
                    {
                        "worker_id": str(srow["worker_id"]),
                        "prompt_version": int(srow["prompt_version"]),
                        "parent_worker_id": srow["parent_worker_id"],
                        "benchmark_score": float(srow["benchmark_score"]),
                        "updated_at": int(srow["updated_at"]),
                    }
                )

        # 4. Sybil-flagged accounts from A2A rejections, reciprocal payment_edges & referral_edges
        if _table_exists(conn, "a2a_tasks"):
            sybil_tasks = conn.execute(
                """
                SELECT caller_agent_id, executor_id, error_hash
                FROM a2a_tasks
                WHERE status = 'rejected' AND error_hash LIKE '%sybil%'
                """
            ).fetchall()
            for row in sybil_tasks:
                caller = str(row["caller_agent_id"] or "").strip().lower()
                executor = str(row["executor_id"] or "").strip().lower()
                if caller:
                    sybil_accounts[caller].add(f"a2a_rejected:{row['error_hash']}")
                if executor and executor != "none":
                    sybil_accounts[executor].add(f"a2a_rejected_peer:{row['error_hash']}")

        if _table_exists(conn, "payment_edges"):
            edges = conn.execute("SELECT DISTINCT LOWER(payer) AS u, LOWER(payee) AS v FROM payment_edges").fetchall()
            edge_set = {(str(r["u"]), str(r["v"])) for r in edges}
            for u, v in sorted(edge_set):
                if u == v:
                    sybil_accounts[u].add("payment_edge_self_loop")
                elif (v, u) in edge_set:
                    sybil_accounts[u].add(f"reciprocal_edge_with:{v}")

        if _table_exists(conn, "referral_edges"):
            redges = conn.execute("SELECT DISTINCT LOWER(payer) AS u, LOWER(referrer) AS v FROM referral_edges").fetchall()
            redge_set = {(str(r["u"]), str(r["v"])) for r in redges}
            for u, v in sorted(redge_set):
                if u == v:
                    sybil_accounts[u].add("referral_self_loop")
                elif (v, u) in redge_set:
                    sybil_accounts[u].add(f"reciprocal_referral_with:{v}")

        # 5. Referral payout threshold status ($0.25 = 250,000 atomic USDC)
        approaching_cutoff = max(1, referral_payout_threshold_atomic // 2)
        referrals_ready: list[dict[str, Any]] = []
        referrals_approaching: list[dict[str, Any]] = []
        all_referrals: list[dict[str, Any]] = []

        for key, rec in sorted(
            referrals_map.items(),
            key=lambda kv: (-kv[1]["attributed_atomic"], kv[0]),
        ):
            amt = rec["attributed_atomic"]
            is_sybil = key in sybil_accounts
            if is_sybil:
                payout_status = "SYBIL_FLAGGED_HOLD"
            elif amt >= referral_payout_threshold_atomic:
                payout_status = "READY_FOR_PAYOUT"
            elif amt >= approaching_cutoff:
                payout_status = "APPROACHING"
            else:
                payout_status = "ACCRUING"

            entry = {
                "referrer_wallet": rec["referrer_wallet"],
                "attributed_atomic": amt,
                "attributed_usdc": round(amt / ATOMIC_USDC_PER_USDC, 6),
                "paid_atomic": int(rec.get("paid_atomic", 0)),
                "settled_referrals": rec["settled_referrals"],
                "payout_status": payout_status,
                "sybil_flagged": is_sybil,
            }
            all_referrals.append(entry)
            if payout_status == "READY_FOR_PAYOUT":
                referrals_ready.append(entry)
            elif payout_status == "APPROACHING":
                referrals_approaching.append(entry)

        sybil_flagged_list = [
            {"account": acct, "reasons": sorted(reasons)}
            for acct, reasons in sorted(sybil_accounts.items())
        ]

        total_llm_or_local = tier1_calls + tier2_escalated_calls
        tier2_ratio = round(tier2_escalated_calls / total_llm_or_local, 4) if total_llm_or_local > 0 else 0.0

        # 6. Unmet demand signals (organic buyer demand vs synthetic directory crawler probes)
        from swarm.growth_strategist import is_synthetic_crawler_probe

        mcp_unmet_signals: list[dict[str, Any]] = []
        a2a_unmet_signals: list[dict[str, Any]] = []
        mcp_crawler_probes: list[dict[str, Any]] = []
        a2a_crawler_probes: list[dict[str, Any]] = []
        if _table_exists(conn, "demand_signals"):
            for drow in conn.execute(
                """
                SELECT channel, target_name, hit_count, last_seen
                FROM demand_signals
                WHERE channel IN ('mcp_unmet', 'a2a_unmet')
                ORDER BY hit_count DESC, last_seen DESC
                LIMIT 25
                """
            ).fetchall():
                tname = str(drow["target_name"])
                entry_sig = {
                    "target_name": tname,
                    "hit_count": int(drow["hit_count"]),
                    "last_seen": int(drow["last_seen"]),
                }
                is_probe = is_synthetic_crawler_probe(tname)
                if str(drow["channel"]) == "mcp_unmet":
                    target_list = mcp_crawler_probes if is_probe else mcp_unmet_signals
                else:
                    target_list = a2a_crawler_probes if is_probe else a2a_unmet_signals
                if len(target_list) < 10:
                    target_list.append(entry_sig)

        persisted_brief_meta: dict[str, Any] | None = None
        if _table_exists(conn, "growth_briefs"):
            gb_row = conn.execute(
                "SELECT brief_id, brief_date, flywheel_score, payload_json, created_at FROM growth_briefs ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
            if gb_row is not None:
                gb_payload: dict[str, Any] = {}
                try:
                    loaded = json.loads(gb_row["payload_json"] or "{}")
                    if isinstance(loaded, dict):
                        gb_payload = loaded
                except Exception:
                    gb_payload = {}
                persisted_brief_meta = {
                    "brief_id": str(gb_row["brief_id"]),
                    "brief_date": str(gb_row["brief_date"]),
                    "flywheel_score": float(gb_row["flywheel_score"]),
                    "created_at": int(gb_row["created_at"]),
                    "top_actions": gb_payload.get("top_actions", [])[:4],
                }

        if persisted_brief_meta is None:
            try:
                from swarm.growth_strategist import GrowthStrategist

                live_brief = GrowthStrategist(
                    db_path=path,
                    public_base_url=public_base_url,
                    active_tool_count_hint=active_tool_count_hint,
                    referral_threshold_atomic=referral_payout_threshold_atomic,
                    use_llm_note=False,
                ).generate_brief(persist=False)
                persisted_brief_meta = {
                    "brief_id": live_brief.brief_id,
                    "brief_date": live_brief.brief_date,
                    "flywheel_score": live_brief.flywheel_score,
                    "created_at": live_brief.generated_at,
                    "top_actions": [s.as_dict() for s in live_brief.top_actions[:4]],
                }
            except Exception:
                persisted_brief_meta = None

        finance_dir = path.resolve().parent

        def _read_optional_json(fname: str) -> dict[str, Any] | None:
            fpath = finance_dir / fname
            if not fpath.is_file():
                return None
            try:
                loaded_obj = json.loads(fpath.read_text(encoding="utf-8"))
                return loaded_obj if isinstance(loaded_obj, dict) else None
            except Exception:
                return None

        raw_wd = _read_optional_json("watchdog_state.json")
        watchdog_summary: dict[str, Any] | None = None
        if raw_wd is not None:
            snap_wd = raw_wd.get("latest_snapshot") if isinstance(raw_wd.get("latest_snapshot"), dict) else raw_wd
            res_wd = snap_wd.get("resources") if isinstance(snap_wd.get("resources"), dict) else {}
            watchdog_summary = {
                "healthy": bool(snap_wd.get("healthy", raw_wd.get("healthy", True))),
                "services_healthy": bool(snap_wd.get("services_healthy", True)),
                "checked_at": int(snap_wd.get("checked_at") or raw_wd.get("last_checked_at") or 0),
                "auto_restarts_24h": int(snap_wd.get("auto_restarts_24h") or 0),
                "hot_wallet_eth": res_wd.get("hot_wallet_eth"),
                "disk_used_pct": res_wd.get("disk_used_pct"),
                "mem_available_mb": res_wd.get("mem_available_mb"),
                "warnings": list(snap_wd.get("warnings") or []),
            }

        raw_hz = _read_optional_json("horizon_report_latest.json")
        horizon_summary: dict[str, Any] | None = None
        if raw_hz is not None:
            horizon_summary = {
                "horizon_readiness_score": float(raw_hz.get("horizon_readiness_score") or 0.0),
                "generated_at": int(raw_hz.get("generated_at") or 0),
                "auto_fixes_applied": list(raw_hz.get("auto_fixes_applied") or []),
                "telemetry": raw_hz.get("telemetry") if isinstance(raw_hz.get("telemetry"), dict) else {},
                "top_findings": list(raw_hz.get("findings") or [])[:4],
            }

        raw_mk = _read_optional_json("market_intel_latest.json")
        market_summary: dict[str, Any] | None = None
        if raw_mk is not None:
            land = raw_mk.get("base_mainnet_mcp_landscape") if isinstance(raw_mk.get("base_mainnet_mcp_landscape"), dict) else {}
            http_land = raw_mk.get("base_mainnet_http_landscape") if isinstance(raw_mk.get("base_mainnet_http_landscape"), dict) else {}
            eco = raw_mk.get("ecosystem_pulse") if isinstance(raw_mk.get("ecosystem_pulse"), dict) else {}
            market_summary = {
                "competitive_position_score": float(raw_mk.get("competitive_position_score") or 0.0),
                "generated_at": int(raw_mk.get("generated_at") or 0),
                "our_indexed_tools_count": int(land.get("our_indexed_tools_count") or 0),
                "our_indexed_http_count": int(http_land.get("our_indexed_http_count") or 0),
                "our_target_tools_count": int(land.get("our_target_tools_count") or active_tool_count_hint),
                "total_base_mainnet_mcp_entries": int(land.get("total_base_mainnet_mcp_entries") or 0),
                "total_base_mainnet_http_entries": int(http_land.get("total_base_mainnet_http_entries") or 0),
                "distinct_competitor_hosts": int(land.get("distinct_competitor_hosts") or 0),
                "settlements_24h": int(eco.get("settlements_24h") or 0),
                "ecosystem_uptime_24h_pct": eco.get("ecosystem_uptime_24h_pct"),
                "top_plays": list(raw_mk.get("strategic_plays") or [])[:3],
            }

        return {
            "db_path": str(path),
            "journal_mode": journal_mode,
            "captured_at": now,
            "variants": {
                "counts": status_counts,
                "items": variants,
                "promotions": promotions,
            },
            "throughput": {
                "settled_calls": settled_calls,
                "settled_calls_24h": settled_calls_24h,
                "failed_calls": failed_calls,
                "gross_usdc_atomic": gross_usdc_atomic,
                "gross_usdc": round(gross_usdc_atomic / ATOMIC_USDC_PER_USDC, 6),
                "gross_usdc_24h_atomic": gross_usdc_24h_atomic,
                "gross_usdc_24h": round(gross_usdc_24h_atomic / ATOMIC_USDC_PER_USDC, 6),
                "self_seed_calls": self_seed_calls,
                "self_seed_calls_24h": self_seed_calls_24h,
                "self_seed_gross_atomic": self_seed_gross_atomic,
                "self_seed_gross_usdc": round(self_seed_gross_atomic / ATOMIC_USDC_PER_USDC, 6),
                "tier1_calls": tier1_calls,
                "tier2_escalated_calls": tier2_escalated_calls,
                "deterministic_calls": deterministic_calls,
                "tier2_escalation_ratio": tier2_ratio,
                "cache_hit_settlements": cache_hit_settlements,
                "cache_hit_rate": cache_hit_rate,
                "cache_live_entries": cache_live_entries,
                "cache_table_hits_total": effective_cache_hits,
                "top_error_clusters": top_error_clusters,
            },
            "treasury": {
                "unswept_owner_treasury_atomic": treasury_balances.get("owner_sweep", 0),
                "swarm_reserve_atomic": treasury_balances.get("swarm_reserve", 0),
                "operating_reinvestment_atomic": treasury_balances.get("operating_reinvestment", 0),
                "referral_escrow_atomic": referral_escrow_atomic,
                "total_treasury_atomic": sum(treasury_balances.values()),
                "confirmed_sweeps_count": confirmed_sweeps_count,
                "confirmed_sweeps_atomic": confirmed_sweeps_atomic,
            },
            "referrals": {
                "payout_threshold_atomic": referral_payout_threshold_atomic,
                "payout_threshold_usdc": round(referral_payout_threshold_atomic / ATOMIC_USDC_PER_USDC, 6),
                "ready_for_payout": referrals_ready,
                "approaching_threshold": referrals_approaching,
                "all_accounts": all_referrals,
            },
            "sybil_flagged_accounts": sybil_flagged_list,
            "unmet_demand": {
                "mcp": mcp_unmet_signals,
                "a2a": a2a_unmet_signals,
            },
            "crawler_probes": {
                "mcp": mcp_crawler_probes,
                "a2a": a2a_crawler_probes,
            },
            "growth_loop": persisted_brief_meta,
            "watchdog": watchdog_summary,
            "horizon_scout": horizon_summary,
            "market_intel": market_summary,
        }
    finally:
        conn.close()


def format_swarm_status(status: dict[str, Any]) -> str:
    """Render a concise human-readable terminal report of the swarm canary state."""
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append(f"x402-extract-mcp Live Swarm Status (read-only WAL) | db={status['db_path']} ({status['journal_mode']})")
    lines.append("=" * 78)

    vc = status["variants"]["counts"]
    lines.append(
        f"\n[1] VARIANTS: active={vc.get('active', 0)} | "
        f"frozen_circuit_breaker={vc.get('frozen_circuit_breaker', 0)} | "
        f"bankrupt={vc.get('bankrupt', 0)}"
    )
    if not status["variants"]["items"]:
        lines.append("  (no workers registered)")
    for w in status["variants"]["items"]:
        reason_str = f" reason={w['frozen_reason']}" if w["frozen_reason"] else ""
        lines.append(
            f"  - {w['worker_id']} ({w['model_name']}): status={w['status']} | "
            f"roi={w['roi_display']} | balance={w['balance_atomic']} ({_format_usd(w['balance_atomic'])}) | "
            f"ok={w['success_count']} fail={w['failure_count']}{reason_str}"
        )

    tp = status["throughput"]
    lines.append("\n[2] THROUGHPUT, REVENUE, P1-2 CACHE & ERROR CLUSTERS")
    lines.append(
        f"  Settled Calls : {tp['settled_calls']} | Gross USDC: {tp['gross_usdc_atomic']} ({_format_usd(tp['gross_usdc_atomic'])}) | "
        f"Zero-Debit Failures: {tp['failed_calls']}"
    )
    lines.append(
        f"  Self-Seeds    : {tp.get('self_seed_calls', 0)} "
        f"({tp.get('self_seed_gross_atomic', 0)} / {_format_usd(tp.get('self_seed_gross_atomic', 0))}, excluded from profit)"
    )
    lines.append(
        f"  P1-2 Cache    : hit_rate={tp['cache_hit_rate'] * 100:.1f}% "
        f"({tp['cache_hit_settlements']}/{tp['settled_calls']} settled) | "
        f"live_entries={tp['cache_live_entries']} | total_cache_hits={tp['cache_table_hits_total']}"
    )
    lines.append("  Top error_hash Failure Clusters:")
    if not tp["top_error_clusters"]:
        lines.append("    (none)")
    for err in tp["top_error_clusters"]:
        tools = ",".join(err["tools"]) or "unknown"
        lines.append(f"    - {err['error_hash'][:16]}... count={err['count']} tools=[{tools}]")

    tr = status["treasury"]
    lines.append("\n[3] TREASURY BALANCES (60/30/10)")
    lines.append(
        f"  Unswept Owner Treasury (10%) : {tr['unswept_owner_treasury_atomic']} ({_format_usd(tr['unswept_owner_treasury_atomic'])})"
    )
    lines.append(
        f"  Swarm Reserve (30%)          : {tr['swarm_reserve_atomic']} ({_format_usd(tr['swarm_reserve_atomic'])})"
    )
    lines.append(
        f"  Operating Reinvestment (60%) : {tr['operating_reinvestment_atomic']} ({_format_usd(tr['operating_reinvestment_atomic'])})"
    )
    lines.append(
        f"  Confirmed Sweeps             : {tr['confirmed_sweeps_count']} "
        f"(total {tr['confirmed_sweeps_atomic']} / {_format_usd(tr['confirmed_sweeps_atomic'])})"
    )

    ref = status["referrals"]
    thresh = ref["payout_threshold_atomic"]
    lines.append(
        f"\n[4] REFERRAL ACCOUNTS (payout threshold={thresh} atomic / {_format_usd(thresh)})"
    )
    highlighted = ref["ready_for_payout"] + ref["approaching_threshold"]
    if not highlighted:
        lines.append("  (no referral accounts approaching or above threshold)")
    for acct in highlighted:
        lines.append(
            f"  - {acct['referrer_wallet']}: {acct['attributed_atomic']} ({_format_usd(acct['attributed_atomic'])}) "
            f"[{acct['payout_status']}] calls={acct['settled_referrals']}"
        )

    lines.append("\n[5] SYBIL-FLAGGED ACCOUNTS")
    if not status["sybil_flagged_accounts"]:
        lines.append("  (none)")
    for sf in status["sybil_flagged_accounts"]:
        lines.append(f"  - {sf['account']}: {', '.join(sf['reasons'])}")

    gl = status.get("growth_loop")
    if gl:
        lines.append(
            f"\n[6] DAILY GROWTH & STAKEHOLDER REWARD LOOP "
            f"(score={gl['flywheel_score']:.1f}/100 | date={gl['brief_date']})"
        )
        for act in gl.get("top_actions", []):
            bens = ",".join(act.get("stakeholders_benefited", []))
            lines.append(f"  - [{act.get('priority', 'P1')}] {act.get('title', '')} (benefits: {bens})")

    wd = status.get("watchdog")
    hz = status.get("horizon_scout")
    mk = status.get("market_intel")
    if wd or hz or mk:
        lines.append("\n[7] AUTONOMOUS OPS (WATCHDOG, HORIZONSCOUT & MARKET INTEL)")
        if wd:
            lines.append(
                f"  Watchdog     : healthy={wd['healthy']} | restarts_24h={wd['auto_restarts_24h']} | "
                f"disk={wd.get('disk_used_pct')}% | ram={wd.get('mem_available_mb')}MB | gas={wd.get('hot_wallet_eth')} ETH"
            )
        if hz:
            lines.append(
                f"  HorizonScout : readiness={hz['horizon_readiness_score']:.1f}/100 | "
                f"auto_fixes={len(hz.get('auto_fixes_applied', []))}"
            )
        if mk:
            lines.append(
                f"  Market Intel : position={mk['competitive_position_score']:.1f}/100 | "
                f"bazaar_indexed={mk['our_indexed_tools_count']}/{mk['our_target_tools_count']} | "
                f"base_mcp_catalog={mk['total_base_mainnet_mcp_entries']} | eco_24h_settlements={mk['settlements_24h']}"
            )

    lines.append("=" * 78)
    return "\n".join(lines)


def _cli() -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(
        description="Read-only live CLI status monitor for x402-extract-mcp (SQLite WAL)"
    )
    parser.add_argument(
        "--db",
        type=str,
        default=os.getenv("LEDGER_DB_PATH", "finance/ledger.db"),
        help="Path to SQLite WAL ledger database (default: LEDGER_DB_PATH or finance/ledger.db)",
    )
    parser.add_argument(
        "--referral-threshold-atomic",
        type=int,
        default=int(os.getenv("REFERRAL_PAYOUT_THRESHOLD_ATOMIC", str(DEFAULT_REFERRAL_THRESHOLD_ATOMIC))),
        help="Referral payout threshold in atomic USDC (default: 250000 = $0.25)",
    )
    parser.add_argument(
        "--top-errors",
        type=int,
        default=5,
        help="Number of top error_hash failure clusters to display (default: 5)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON instead of formatted terminal report",
    )
    args = parser.parse_args()

    try:
        snapshot = collect_swarm_status(
            args.db,
            referral_payout_threshold_atomic=args.referral_threshold_atomic,
            top_errors=args.top_errors,
        )
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(snapshot, indent=2))
    else:
        print(format_swarm_status(snapshot))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
