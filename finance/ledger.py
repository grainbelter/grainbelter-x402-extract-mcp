"""SQLite WAL ledger with atomic USDC accounting, ROI routing, circuit breaker, bankruptcy culling,
60/30/10 treasury split, and anti-Sybil reciprocal wash-trading detection.
"""

from __future__ import annotations

import json
import os
import random
import re
import sqlite3
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterator

ATOMIC_USDC_PER_USDC = 1_000_000

_DEMAND_TARGET_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,80}$")
VALID_DEMAND_CHANNELS = frozenset(
    {
        "mcp_unmet",
        "rest_unmet",
        "a2a_unmet",
        "mcp_402_challenge",
        "rest_402_challenge",
        "a2a_402_challenge",
    }
)
MAX_DEMAND_SIGNALS_PER_CHANNEL = 64
MAX_GROWTH_BRIEFS_RETAINED = 365

TREASURY_BUCKETS = (
    ("operating_reinvestment", 6000),  # 60%
    ("swarm_reserve", 3000),           # 30%
    ("owner_sweep", 1000),             # 10%
)

CB_MIN_DISTINCT_PAYERS = 2
CB_PAYER_COOLDOWN_SECONDS = 300
CB_ERROR_WINDOW_SECONDS = 3600


def _normalize_wallet(wallet: str | None) -> str:
    """Normalize a payer wallet address; map missing/unknown values to a single 'anonymous' bucket."""
    norm = (wallet or "").strip().lower()
    if not norm or norm in {"0xunknown", "unknown", "none", "anonymous"}:
        return "anonymous"
    return norm


class LedgerError(Exception):
    """Base error for ledger violations."""


class SybilWashTradingError(LedgerError):
    """Raised when a payment/transfer forms a self-loop or reciprocal wash-trading cycle."""


class NoActiveWorkersError(LedgerError):
    """Raised when no active, solvent, non-frozen workers exist for routing."""


class InsufficientFundsError(LedgerError):
    """Raised when a treasury bucket lacks enough atomic USDC for a spend or sweep."""


@dataclass(frozen=True)
class WorkerStrategyRecord:
    """Evolved prompt strategy metadata bound to a worker in the SQLite WAL ledger."""

    worker_id: str
    prompt_version: int
    system_prompt: str
    parent_worker_id: str | None
    benchmark_score: float


@dataclass(frozen=True)
class TreasurySweepRecord:
    """Two-phase ACID audit record for a 60/30/10 treasury sweep."""

    sweep_id: str
    bucket_name: str
    amount_atomic: int
    from_address: str
    to_address: str
    network: str
    status: str
    tx_hash: str | None
    error_message: str | None
    created_at: int
    completed_at: int | None


@dataclass(frozen=True)
class ReferralPayoutRecord:
    """Two-phase ACID audit record for a batched on-chain referral rebate payout."""

    payout_id: str
    referrer_wallet: str
    amount_atomic: int
    from_address: str
    to_address: str
    network: str
    status: str
    tx_hash: str | None
    error_message: str | None
    created_at: int
    completed_at: int | None


@dataclass(frozen=True)
class A2APeerRecord:
    """Registered external A2A / x402 peer agent for Stage 3 brokerage."""

    peer_id: str
    name: str
    agent_card_url: str
    endpoint_url: str
    skills: tuple[str, ...]
    status: str
    success_count: int
    failure_count: int
    total_spent_atomic: int
    vendor_price_atomic: int = 0


@dataclass(frozen=True)
class A2ATaskRecord:
    """Persisted Stage 3 A2A broker task record."""

    task_id: str
    skill_id: str
    caller_agent_id: str
    executor_type: str
    executor_id: str
    status: str
    input_payload: dict[str, Any]
    output_payload: dict[str, Any] | None
    error_hash: str | None
    quoted_price_atomic: int
    settled_atomic: int
    tx_hash: str | None
    created_at: int
    updated_at: int
    vendor_cost_atomic: int = 0
    spread_atomic: int = 0
    delegation_depth: int = 0


@dataclass(frozen=True)
class CachedExtractionRecord:
    """TTL-bounded verified extraction result stored in SQLite WAL."""

    cache_key: str
    source_hash: str
    schema_hash: str
    harness_version: str
    data: Any
    model_used: str
    tier_used: str
    cleaned_dom_chars: int
    hit_count: int
    created_at: int
    expires_at: int


@dataclass(frozen=True)
class DemandSignalRecord:
    """Sanitized, bounded market demand or x402 funnel telemetry signal stored in SQLite WAL."""

    signal_key: str
    channel: str
    target_name: str
    hit_count: int
    first_seen: int
    last_seen: int
    verified_buyer_hits: int = 0


@dataclass(frozen=True)
class GrowthBriefRecord:
    """Persisted daily or on-demand Symbiotic Growth & Multi-Stakeholder Reward Brief."""

    brief_id: str
    brief_date: str
    flywheel_score: float
    summary_markdown: str
    payload: dict[str, Any]
    created_at: int


@dataclass(frozen=True)
class TreasurySplit:
    """Exact integer atomic USDC breakdown of the 60/30/10 treasury split (with conserved referral rebate)."""

    gross_atomic: int
    operating_reinvestment_atomic: int
    swarm_reserve_atomic: int
    owner_sweep_atomic: int
    referrer_rebate_atomic: int = 0

    def as_dict(self) -> dict[str, int]:
        out = {
            "gross_atomic": self.gross_atomic,
            "operating_reinvestment": self.operating_reinvestment_atomic,
            "swarm_reserve": self.swarm_reserve_atomic,
            "owner_sweep": self.owner_sweep_atomic,
        }
        if self.referrer_rebate_atomic > 0:
            out["referrer_rebate"] = self.referrer_rebate_atomic
        return out


def normalize_wallet_address(address: str | None, network: str | None = None) -> str:
    """Normalize wallet addresses chain-aware: lowercase EVM (`0x...`/`eip155:*`), preserve case for Solana Base58."""
    cleaned = (address or "").strip()
    if not cleaned:
        return ""
    net = (network or "").strip().lower()
    if net.startswith("solana:") or net == "solana":
        return cleaned
    if cleaned.lower().startswith("0x") or net.startswith("eip155:"):
        return cleaned.lower()
    # Non-0x Base58 public keys (32–44 chars, alphanumeric) preserve exact case
    if 32 <= len(cleaned) <= 44 and cleaned.isalnum():
        return cleaned
    return cleaned.lower()


def resolve_configured_pay_to(pay_to: str | None = None) -> str:
    """Resolve the normalized hot-wallet receive address from arg or environment."""
    raw = (
        pay_to
        or os.getenv("X402_PAY_TO")
        or os.getenv("X402_PAY_TO_ADDRESS")
        or ""
    ).strip()
    return normalize_wallet_address(raw)


def resolve_configured_self_seed_wallets(pay_to: str | None = None) -> frozenset[str]:
    """Return normalized wallets treated as operator self-seed payers across Base EVM and Solana rails."""
    wallets: set[str] = set()
    primary = resolve_configured_pay_to(pay_to)
    if primary:
        wallets.add(primary)
    sol_pay_to = (os.getenv("X402_SOLANA_PAY_TO") or "").strip()
    if sol_pay_to:
        wallets.add(normalize_wallet_address(sol_pay_to, network="solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"))
    for env_key, hint_net in (
        ("BAZAAR_SEED_BUYER_ADDRESS", None),
        ("BAZAAR_SEED_SOLANA_BUYER_ADDRESS", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"),
    ):
        raw_extra = os.getenv(env_key, "")
        for item in raw_extra.split(","):
            cleaned = normalize_wallet_address(item, network=hint_net)
            if cleaned:
                wallets.add(cleaned)
    return frozenset(wallets)


def is_self_seed_settlement(
    payer: str | None,
    metadata: dict[str, Any] | None = None,
    pay_to: str | None = None,
    network: str | None = None,
) -> bool:
    """Return True when a settlement was self-funded by an operator hot/seed wallet across any rail."""
    if isinstance(metadata, dict) and metadata.get("is_self_seed") is True:
        return True
    eff_net = network or (str(metadata.get("network") or "") if isinstance(metadata, dict) else "")
    norm_payer = normalize_wallet_address(payer, network=eff_net)
    if not norm_payer:
        return False
    meta_pay_to = (
        normalize_wallet_address(str(metadata.get("pay_to") or ""), network=eff_net)
        if isinstance(metadata, dict)
        else ""
    )
    seed_wallets = resolve_configured_self_seed_wallets(pay_to)
    if norm_payer in seed_wallets:
        return True
    if pay_to and norm_payer == normalize_wallet_address(pay_to, network=eff_net):
        return True
    return bool(meta_pay_to and norm_payer == meta_pay_to)


class DuplicateTaskIdError(LedgerError):
    """Raised when attempting to insert an A2A task with an already-existing task_id."""


@dataclass(frozen=True)
class WorkerRecord:
    """Snapshot of a swarm worker's wallet, fitness, and circuit-breaker state.

    Note: `balance_atomic` is an internal compute-budget sub-ledger (initial seed +
    allocated operating reinvestment minus compute costs), not separate external USDC.
    """

    worker_id: str
    model_name: str
    status: str
    balance_atomic: int
    total_revenue_atomic: int
    total_cost_atomic: int
    success_count: int
    failure_count: int
    consecutive_error_hash: str | None
    consecutive_error_count: int
    frozen_reason: str | None

    @property
    def net_profit_atomic(self) -> int:
        return self.total_revenue_atomic - self.total_cost_atomic

    @property
    def roi_ratio(self) -> float:
        if self.total_cost_atomic > 0:
            return (self.total_revenue_atomic - self.total_cost_atomic) / self.total_cost_atomic
        if self.total_revenue_atomic > 0:
            return float("inf")
        return 0.0


def _require_atomic_int(value: int, name: str, *, allow_zero: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer in atomic USDC (1 USDC = 1,000,000), got {type(value).__name__}")
    if allow_zero and value < 0:
        raise ValueError(f"{name} must be >= 0 atomic USDC, got {value}")
    if not allow_zero and value <= 0:
        raise ValueError(f"{name} must be > 0 atomic USDC, got {value}")
    return value


def compute_treasury_split(amount_atomic: int, *, referrer_bps: int = 0) -> TreasurySplit:
    """Split integer atomic USDC deterministically with 100% conservation and zero rounding loss.

    When referrer_bps > 0, the referral rebate is carved directly out of the 60% operating
    reinvestment share so `operating + swarm_reserve + owner_sweep + referrer_rebate == gross`.
    """
    gross = _require_atomic_int(amount_atomic, "amount_atomic", allow_zero=True)
    operating = (gross * 60) // 100
    reserve = (gross * 30) // 100
    owner = (gross * 10) // 100
    remainder = gross - (operating + reserve + owner)
    operating += remainder

    rebate = 0
    if referrer_bps > 0 and gross > 0:
        clamped_bps = min(6000, max(0, int(referrer_bps)))
        rebate = min(operating, (gross * clamped_bps) // 10_000)
        operating -= rebate

    return TreasurySplit(
        gross_atomic=gross,
        operating_reinvestment_atomic=operating,
        swarm_reserve_atomic=reserve,
        owner_sweep_atomic=owner,
        referrer_rebate_atomic=rebate,
    )


class SwarmLedger:
    """ACID SQLite WAL ledger for symbiotic x402 swarm accounting and governance."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        bankruptcy_threshold_atomic: int | None = None,
        circuit_breaker_threshold: int | None = None,
        sybil_window_seconds: int | None = None,
        cb_min_distinct_payers: int | None = None,
        cb_payer_cooldown_seconds: int | None = None,
        cb_error_window_seconds: int | None = None,
    ) -> None:
        resolved_path = db_path or os.getenv("LEDGER_DB_PATH", "finance/ledger.db")
        self.db_path = Path(resolved_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.bankruptcy_threshold_atomic = (
            bankruptcy_threshold_atomic
            if bankruptcy_threshold_atomic is not None
            else int(os.getenv("SWARM_BANKRUPTCY_THRESHOLD_ATOMIC", "0"))
        )
        self.circuit_breaker_threshold = (
            circuit_breaker_threshold
            if circuit_breaker_threshold is not None
            else int(os.getenv("SWARM_CIRCUIT_BREAKER_THRESHOLD", "3"))
        )
        self.sybil_window_seconds = (
            sybil_window_seconds
            if sybil_window_seconds is not None
            else int(os.getenv("SWARM_SYBIL_WINDOW_SECONDS", "86400"))
        )
        self.cb_min_distinct_payers = max(
            1,
            cb_min_distinct_payers
            if cb_min_distinct_payers is not None
            else int(os.getenv("SWARM_CB_MIN_DISTINCT_PAYERS", str(CB_MIN_DISTINCT_PAYERS))),
        )
        self.cb_payer_cooldown_seconds = max(
            0,
            cb_payer_cooldown_seconds
            if cb_payer_cooldown_seconds is not None
            else int(os.getenv("SWARM_CB_PAYER_COOLDOWN_SECONDS", str(CB_PAYER_COOLDOWN_SECONDS))),
        )
        self.cb_error_window_seconds = max(
            1,
            cb_error_window_seconds
            if cb_error_window_seconds is not None
            else int(os.getenv("SWARM_CB_ERROR_WINDOW_SECONDS", str(CB_ERROR_WINDOW_SECONDS))),
        )

        self._wal_initialized = False
        self._init_db()
        self._wal_initialized = True

    def _connect(self) -> sqlite3.Connection:
        # isolation_level=None disables implicit DEFERRED transactions so every write uses BEGIN IMMEDIATE.
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        if not getattr(self, "_wal_initialized", False):
            conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 30000;")
        return conn

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            yield conn
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    @contextmanager
    def _read_conn(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        now = int(time.time())
        ddl_statements = (
            """
            CREATE TABLE IF NOT EXISTS workers (
                worker_id TEXT PRIMARY KEY,
                model_name TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'frozen', 'bankrupt')) DEFAULT 'active',
                balance_atomic INTEGER NOT NULL,
                total_revenue_atomic INTEGER NOT NULL DEFAULT 0,
                total_cost_atomic INTEGER NOT NULL DEFAULT 0,
                success_count INTEGER NOT NULL DEFAULT 0,
                failure_count INTEGER NOT NULL DEFAULT 0,
                consecutive_error_hash TEXT,
                consecutive_error_count INTEGER NOT NULL DEFAULT 0,
                frozen_reason TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS treasury_buckets (
                bucket_name TEXT PRIMARY KEY,
                share_bps INTEGER NOT NULL,
                balance_atomic INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS ledger_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tx_id TEXT UNIQUE NOT NULL,
                entry_type TEXT NOT NULL,
                tool_name TEXT,
                worker_id TEXT,
                payer TEXT,
                payee TEXT,
                amount_atomic INTEGER NOT NULL,
                verified_pass INTEGER NOT NULL DEFAULT 0,
                error_hash TEXT,
                metadata_json TEXT,
                created_at INTEGER NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS payment_edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tx_id TEXT UNIQUE NOT NULL,
                payer TEXT NOT NULL,
                payee TEXT NOT NULL,
                amount_atomic INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_payment_edges_payer_time
                ON payment_edges (payer, created_at);
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_payment_edges_payee_time
                ON payment_edges (payee, created_at);
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_ledger_entries_worker
                ON ledger_entries (worker_id, created_at);
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_ledger_entries_type_time
                ON ledger_entries (entry_type, created_at);
            """,
            """
            CREATE TABLE IF NOT EXISTS worker_strategies (
                worker_id TEXT PRIMARY KEY,
                prompt_version INTEGER NOT NULL DEFAULT 1,
                system_prompt TEXT NOT NULL,
                parent_worker_id TEXT,
                benchmark_score REAL NOT NULL DEFAULT 0.0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                FOREIGN KEY (worker_id) REFERENCES workers(worker_id)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS treasury_sweeps (
                sweep_id TEXT PRIMARY KEY,
                bucket_name TEXT NOT NULL,
                amount_atomic INTEGER NOT NULL,
                from_address TEXT NOT NULL,
                to_address TEXT NOT NULL,
                network TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending', 'confirmed', 'failed', 'dry_run')),
                tx_hash TEXT,
                error_message TEXT,
                created_at INTEGER NOT NULL,
                completed_at INTEGER
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS referral_payouts (
                payout_id TEXT PRIMARY KEY,
                referrer_wallet TEXT NOT NULL,
                amount_atomic INTEGER NOT NULL,
                from_address TEXT NOT NULL,
                to_address TEXT NOT NULL,
                network TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending', 'confirmed', 'failed', 'dry_run')),
                tx_hash TEXT,
                error_message TEXT,
                created_at INTEGER NOT NULL,
                completed_at INTEGER
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS a2a_peers (
                peer_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                agent_card_url TEXT NOT NULL,
                endpoint_url TEXT NOT NULL,
                skills_json TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'disabled')) DEFAULT 'active',
                success_count INTEGER NOT NULL DEFAULT 0,
                failure_count INTEGER NOT NULL DEFAULT 0,
                total_spent_atomic INTEGER NOT NULL DEFAULT 0,
                vendor_price_atomic INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS a2a_tasks (
                task_id TEXT PRIMARY KEY,
                skill_id TEXT NOT NULL,
                caller_agent_id TEXT NOT NULL,
                executor_type TEXT NOT NULL CHECK(executor_type IN ('local', 'peer')),
                executor_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('submitted', 'working', 'completed', 'failed', 'rejected')),
                input_json TEXT NOT NULL,
                output_json TEXT,
                error_hash TEXT,
                quoted_price_atomic INTEGER NOT NULL DEFAULT 0,
                settled_atomic INTEGER NOT NULL DEFAULT 0,
                vendor_cost_atomic INTEGER NOT NULL DEFAULT 0,
                spread_atomic INTEGER NOT NULL DEFAULT 0,
                delegation_depth INTEGER NOT NULL DEFAULT 0,
                tx_hash TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS settlement_authorizations (
                auth_key TEXT PRIMARY KEY,
                tool_name TEXT NOT NULL,
                worker_id TEXT NOT NULL,
                payer TEXT NOT NULL,
                amount_atomic INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending', 'settled', 'failed')),
                tx_hash TEXT UNIQUE,
                receipt_json TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS verified_result_cache (
                cache_key TEXT PRIMARY KEY,
                source_hash TEXT NOT NULL,
                schema_hash TEXT NOT NULL,
                harness_version TEXT NOT NULL,
                result_json TEXT NOT NULL,
                model_used TEXT NOT NULL,
                tier_used TEXT NOT NULL,
                cleaned_dom_chars INTEGER NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_verified_result_cache_expires
                ON verified_result_cache (expires_at);
            """,
            """
            CREATE TABLE IF NOT EXISTS referrals (
                referrer_wallet TEXT PRIMARY KEY COLLATE NOCASE,
                accrued_atomic INTEGER NOT NULL DEFAULT 0 CHECK(accrued_atomic >= 0),
                paid_atomic INTEGER NOT NULL DEFAULT 0 CHECK(paid_atomic >= 0),
                settled_count INTEGER NOT NULL DEFAULT 0 CHECK(settled_count >= 0),
                updated_at INTEGER NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS referral_edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tx_id TEXT UNIQUE NOT NULL,
                payer TEXT NOT NULL,
                referrer TEXT NOT NULL,
                amount_atomic INTEGER NOT NULL CHECK(amount_atomic > 0),
                created_at INTEGER NOT NULL
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_referral_edges_window
                ON referral_edges (created_at, payer, referrer);
            """,
            """
            CREATE TABLE IF NOT EXISTS demand_signals (
                signal_key TEXT PRIMARY KEY,
                channel TEXT NOT NULL CHECK(channel IN ('mcp_unmet', 'rest_unmet', 'a2a_unmet', 'mcp_402_challenge', 'rest_402_challenge', 'a2a_402_challenge')),
                target_name TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0 CHECK(hit_count >= 0),
                verified_buyer_hits INTEGER NOT NULL DEFAULT 0 CHECK(verified_buyer_hits >= 0),
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_demand_signals_channel_hits
                ON demand_signals (channel, hit_count DESC, last_seen DESC);
            """,
            """
            CREATE TABLE IF NOT EXISTS growth_briefs (
                brief_id TEXT PRIMARY KEY,
                brief_date TEXT NOT NULL,
                flywheel_score REAL NOT NULL,
                summary_markdown TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_growth_briefs_created
                ON growth_briefs (created_at DESC);
            """,
            """
            CREATE TABLE IF NOT EXISTS circuit_breaker_failures (
                worker_id TEXT NOT NULL REFERENCES workers(worker_id),
                error_hash TEXT NOT NULL,
                payer_wallet TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 1,
                first_seen_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                PRIMARY KEY (worker_id, error_hash, payer_wallet)
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_cb_failures_worker_hash_seen
                ON circuit_breaker_failures (worker_id, error_hash, last_seen_at);
            """,
        )
        with self._write_tx() as conn:
            for stmt in ddl_statements:
                conn.execute(stmt)
            # Safe additive migrations for pre-existing WAL databases
            peer_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(a2a_peers);").fetchall()
            }
            if "vendor_price_atomic" not in peer_cols:
                conn.execute(
                    "ALTER TABLE a2a_peers ADD COLUMN vendor_price_atomic INTEGER NOT NULL DEFAULT 0;"
                )
            task_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(a2a_tasks);").fetchall()
            }
            if "vendor_cost_atomic" not in task_cols:
                conn.execute(
                    "ALTER TABLE a2a_tasks ADD COLUMN vendor_cost_atomic INTEGER NOT NULL DEFAULT 0;"
                )
            if "spread_atomic" not in task_cols:
                conn.execute(
                    "ALTER TABLE a2a_tasks ADD COLUMN spread_atomic INTEGER NOT NULL DEFAULT 0;"
                )
            if "delegation_depth" not in task_cols:
                conn.execute(
                    "ALTER TABLE a2a_tasks ADD COLUMN delegation_depth INTEGER NOT NULL DEFAULT 0;"
                )
            demand_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(demand_signals);").fetchall()
            }
            if "verified_buyer_hits" not in demand_cols:
                conn.execute(
                    "ALTER TABLE demand_signals ADD COLUMN verified_buyer_hits INTEGER NOT NULL DEFAULT 0;"
                )
            ds_ddl_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'demand_signals';"
            ).fetchone()
            ds_ddl = str(ds_ddl_row["sql"] or "") if ds_ddl_row else ""
            if ds_ddl and "rest_402_challenge" not in ds_ddl:
                conn.execute(
                    """
                    CREATE TABLE demand_signals_v2 (
                        signal_key TEXT PRIMARY KEY,
                        channel TEXT NOT NULL CHECK(channel IN ('mcp_unmet', 'rest_unmet', 'a2a_unmet', 'mcp_402_challenge', 'rest_402_challenge', 'a2a_402_challenge')),
                        target_name TEXT NOT NULL,
                        hit_count INTEGER NOT NULL DEFAULT 0 CHECK(hit_count >= 0),
                        verified_buyer_hits INTEGER NOT NULL DEFAULT 0 CHECK(verified_buyer_hits >= 0),
                        first_seen INTEGER NOT NULL,
                        last_seen INTEGER NOT NULL
                    );
                    """
                )
                conn.execute(
                    """
                    INSERT INTO demand_signals_v2 (
                        signal_key, channel, target_name, hit_count, verified_buyer_hits, first_seen, last_seen
                    )
                    SELECT signal_key, channel, target_name, hit_count, verified_buyer_hits, first_seen, last_seen
                    FROM demand_signals;
                    """
                )
                conn.execute("DROP TABLE demand_signals;")
                conn.execute("ALTER TABLE demand_signals_v2 RENAME TO demand_signals;")
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_demand_signals_channel_hits
                        ON demand_signals (channel, hit_count DESC, last_seen DESC);
                    """
                )
            ledger_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(ledger_entries);").fetchall()
            }
            if "network" not in ledger_cols:
                conn.execute(
                    "ALTER TABLE ledger_entries ADD COLUMN network TEXT NOT NULL DEFAULT 'eip155:8453';"
                )
            if "payment_scheme" not in ledger_cols:
                conn.execute(
                    "ALTER TABLE ledger_entries ADD COLUMN payment_scheme TEXT NOT NULL DEFAULT 'exact';"
                )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_ledger_entries_type_network_time
                    ON ledger_entries (entry_type, network, created_at);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blind_token_nullifiers (
                    nullifier_hash TEXT PRIMARY KEY,
                    kid TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    denomination_atomic_usdc INTEGER NOT NULL,
                    redeemed_at INTEGER NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blind_mint_batches (
                    batch_id TEXT PRIMARY KEY,
                    bucket_id TEXT NOT NULL,
                    token_count INTEGER NOT NULL,
                    gross_atomic_usdc INTEGER NOT NULL,
                    network TEXT NOT NULL,
                    tx_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fiat_stripe_orders (
                    session_id TEXT PRIMARY KEY,
                    bucket_id TEXT NOT NULL,
                    token_count INTEGER NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'created',
                    payment_intent_id TEXT NOT NULL DEFAULT '',
                    stripe_event_id TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    paid_at INTEGER,
                    redeemed_at INTEGER,
                    updated_at INTEGER NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_credit_keys (
                    key_hash TEXT PRIMARY KEY,
                    key_prefix TEXT NOT NULL,
                    plan_id TEXT NOT NULL,
                    stripe_customer_id TEXT NOT NULL DEFAULT '',
                    stripe_subscription_id TEXT NOT NULL DEFAULT '',
                    stripe_checkout_session_id TEXT NOT NULL UNIQUE,
                    customer_email_hash TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'active',
                    credits_remaining INTEGER NOT NULL DEFAULT 0,
                    monthly_allowance INTEGER NOT NULL DEFAULT 0,
                    period_end_at INTEGER,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_api_credit_keys_sub
                ON api_credit_keys(stripe_subscription_id);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_api_credit_keys_customer
                ON api_credit_keys(stripe_customer_id);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_credit_usage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key_hash TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    credits_used INTEGER NOT NULL DEFAULT 1,
                    receipt_sha256 TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_kya_attestations (
                    card_id TEXT PRIMARY KEY,
                    commitment_sha256 TEXT NOT NULL,
                    issuer_key_id TEXT NOT NULL,
                    issuer_pub_b64url TEXT NOT NULL,
                    agent_id_hash TEXT NOT NULL,
                    org_domain TEXT NOT NULL DEFAULT '',
                    claim_bitmask INTEGER NOT NULL DEFAULT 0,
                    capabilities_json TEXT NOT NULL DEFAULT '[]',
                    proof_types_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'active',
                    revoke_reason TEXT NOT NULL DEFAULT '',
                    issued_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked_at INTEGER,
                    updated_at INTEGER NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_kya_issuer_status
                ON agent_kya_attestations(issuer_key_id, status);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS stealth_referrals (
                    stealth_address TEXT PRIMARY KEY,
                    accrued_atomic INTEGER NOT NULL DEFAULT 0,
                    paid_atomic INTEGER NOT NULL DEFAULT 0,
                    settled_count INTEGER NOT NULL DEFAULT 0,
                    daily_accrued_atomic INTEGER NOT NULL DEFAULT 0,
                    daily_window_utc TEXT NOT NULL DEFAULT '',
                    updated_at INTEGER NOT NULL
                );
                """
            )
            sr_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(stealth_referrals);").fetchall()
            }
            if "daily_accrued_atomic" not in sr_cols:
                conn.execute(
                    "ALTER TABLE stealth_referrals ADD COLUMN daily_accrued_atomic INTEGER NOT NULL DEFAULT 0;"
                )
            if "daily_window_utc" not in sr_cols:
                conn.execute(
                    "ALTER TABLE stealth_referrals ADD COLUMN daily_window_utc TEXT NOT NULL DEFAULT '';"
                )
            # Coalesce any pre-existing split-brain mixed-case rows in `referrals`
            dup_groups = conn.execute(
                """
                SELECT LOWER(referrer_wallet) AS norm_key,
                       MIN(referrer_wallet) AS canonical_wallet,
                       SUM(accrued_atomic) AS total_accrued,
                       SUM(paid_atomic) AS total_paid,
                       SUM(settled_count) AS total_settled,
                       MAX(updated_at) AS latest_updated,
                       COUNT(*) AS row_cnt
                FROM referrals
                GROUP BY LOWER(referrer_wallet)
                HAVING COUNT(*) > 1
                """
            ).fetchall()
            for dg in dup_groups:
                conn.execute(
                    "DELETE FROM referrals WHERE LOWER(referrer_wallet) = ?",
                    (str(dg["norm_key"]),),
                )
                conn.execute(
                    """
                    INSERT INTO referrals (referrer_wallet, accrued_atomic, paid_atomic, settled_count, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        str(dg["canonical_wallet"]),
                        int(dg["total_accrued"]),
                        int(dg["total_paid"]),
                        int(dg["total_settled"]),
                        int(dg["latest_updated"]),
                    ),
                )
            for bucket_name, share_bps in TREASURY_BUCKETS:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO treasury_buckets (bucket_name, share_bps, balance_atomic, updated_at)
                    VALUES (?, ?, 0, ?)
                    """,
                    (bucket_name, share_bps, now),
                )

    def get_journal_mode(self) -> str:
        with self._read_conn() as conn:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    @staticmethod
    def _row_to_worker(row: sqlite3.Row) -> WorkerRecord:
        return WorkerRecord(
            worker_id=row["worker_id"],
            model_name=row["model_name"],
            status=row["status"],
            balance_atomic=int(row["balance_atomic"]),
            total_revenue_atomic=int(row["total_revenue_atomic"]),
            total_cost_atomic=int(row["total_cost_atomic"]),
            success_count=int(row["success_count"]),
            failure_count=int(row["failure_count"]),
            consecutive_error_hash=row["consecutive_error_hash"],
            consecutive_error_count=int(row["consecutive_error_count"]),
            frozen_reason=row["frozen_reason"],
        )

    def register_worker(
        self,
        worker_id: str,
        model_name: str,
        initial_balance_atomic: int | None = None,
    ) -> WorkerRecord:
        balance = (
            initial_balance_atomic
            if initial_balance_atomic is not None
            else int(os.getenv("SWARM_INITIAL_WORKER_BALANCE_ATOMIC", "100000"))
        )
        _require_atomic_int(balance, "initial_balance_atomic", allow_zero=True)
        status = "bankrupt" if balance <= self.bankruptcy_threshold_atomic else "active"
        frozen_reason = "bankrupt" if status == "bankrupt" else None
        now = int(time.time())

        with self._write_tx() as conn:
            existing = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            if existing is not None:
                return self._row_to_worker(existing)

            conn.execute(
                """
                INSERT INTO workers (
                    worker_id, model_name, status, balance_atomic,
                    frozen_reason, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (worker_id, model_name, status, balance, frozen_reason, now, now),
            )
            row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            return self._row_to_worker(row)

    def get_worker(self, worker_id: str) -> WorkerRecord | None:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            return self._row_to_worker(row) if row is not None else None

    def list_workers(self, status: str | None = None) -> list[WorkerRecord]:
        with self._read_conn() as conn:
            if status is not None:
                rows = conn.execute(
                    "SELECT * FROM workers WHERE status = ? ORDER BY worker_id", (status,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM workers ORDER BY worker_id").fetchall()
            return [self._row_to_worker(r) for r in rows]

    def _detect_cycle_in_conn(
        self,
        conn: sqlite3.Connection,
        payer: str,
        payee: str,
        now: int,
    ) -> list[str] | None:
        """Detect whether adding edge payer -> payee creates a self-loop or directed wash-trading cycle."""
        norm_payer = payer.strip().lower()
        norm_payee = payee.strip().lower()
        if norm_payer == norm_payee:
            return [norm_payer, norm_payee]

        cutoff = now - self.sybil_window_seconds
        rows = conn.execute(
            "SELECT DISTINCT LOWER(payer) AS u, LOWER(payee) AS v FROM payment_edges WHERE created_at >= ?",
            (cutoff,),
        ).fetchall()

        adjacency: dict[str, list[str]] = {}
        for row in rows:
            adjacency.setdefault(row["u"], []).append(row["v"])

        # BFS from norm_payee to see if norm_payer is already reachable (closing norm_payer -> norm_payee -> ... -> norm_payer).
        queue: deque[list[str]] = deque([[norm_payee]])
        visited: set[str] = {norm_payee}
        while queue:
            path = queue.popleft()
            current = path[-1]
            for nxt in adjacency.get(current, []):
                if nxt == norm_payer:
                    return [norm_payer, *path, norm_payer]
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append([*path, nxt])
        return None

    def _detect_referral_cycle_in_conn(
        self,
        conn: sqlite3.Connection,
        payer: str,
        referrer: str,
        now: int,
    ) -> list[str] | None:
        """Detect self-referral or reciprocal/ring wash-trading across BOTH payment_edges and referral_edges."""
        norm_payer = payer.strip().lower()
        norm_ref = referrer.strip().lower()
        if norm_payer == norm_ref:
            return [norm_payer, norm_ref]

        cutoff = now - self.sybil_window_seconds
        pay_rows = conn.execute(
            "SELECT DISTINCT LOWER(payer) AS u, LOWER(payee) AS v FROM payment_edges WHERE created_at >= ?",
            (cutoff,),
        ).fetchall()
        ref_rows = conn.execute(
            "SELECT DISTINCT LOWER(payer) AS u, LOWER(referrer) AS v FROM referral_edges WHERE created_at >= ?",
            (cutoff,),
        ).fetchall()

        adjacency: dict[str, list[str]] = {}
        for row in (*pay_rows, *ref_rows):
            adjacency.setdefault(str(row["u"]), []).append(str(row["v"]))

        queue: deque[list[str]] = deque([[norm_ref]])
        visited: set[str] = {norm_ref}
        while queue:
            path = queue.popleft()
            current = path[-1]
            for nxt in adjacency.get(current, []):
                if nxt == norm_payer:
                    return [norm_payer, *path, norm_payer]
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append([*path, nxt])
        return None

    def detect_referral_sybil(
        self,
        payer: str,
        referrer: str,
        now: int | None = None,
    ) -> list[str] | None:
        """Public helper to inspect whether payer -> referrer is self-referral or closes a referral/payment cycle."""
        ts = now if now is not None else int(time.time())
        with self._read_conn() as conn:
            return self._detect_referral_cycle_in_conn(conn, payer, referrer, ts)

    def detect_sybil_cycle(self, payer: str, payee: str, now: int | None = None) -> list[str] | None:
        """Public helper to inspect whether payer -> payee would close a reciprocal/Sybil cycle."""
        ts = now if now is not None else int(time.time())
        with self._read_conn() as conn:
            return self._detect_cycle_in_conn(conn, payer, payee, ts)

    def record_transfer(
        self,
        *,
        tx_id: str,
        payer: str,
        payee: str,
        amount_atomic: int,
        metadata: dict[str, Any] | None = None,
        timestamp: int | None = None,
    ) -> None:
        """Record a directed value transfer after enforcing the anti-Sybil wash-trading graph."""
        _require_atomic_int(amount_atomic, "amount_atomic")
        now = timestamp if timestamp is not None else int(time.time())

        with self._write_tx() as conn:
            cycle = self._detect_cycle_in_conn(conn, payer, payee, now)
            if cycle is not None:
                raise SybilWashTradingError(
                    f"Rejected reciprocal/Sybil wash-trading cycle: {' -> '.join(cycle)}"
                )

            conn.execute(
                """
                INSERT INTO payment_edges (tx_id, payer, payee, amount_atomic, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (tx_id, payer.strip().lower(), payee.strip().lower(), amount_atomic, now),
            )
            conn.execute(
                """
                INSERT INTO ledger_entries (
                    tx_id, entry_type, payer, payee, amount_atomic,
                    verified_pass, metadata_json, created_at
                ) VALUES (?, 'transfer', ?, ?, ?, 1, ?, ?)
                """,
                (
                    tx_id,
                    payer.strip().lower(),
                    payee.strip().lower(),
                    amount_atomic,
                    json.dumps(metadata or {}, sort_keys=True),
                    now,
                ),
            )

    def begin_settlement_authorization(
        self,
        *,
        auth_key: str,
        tool_name: str,
        worker_id: str,
        payer: str,
        amount_atomic: int,
        timestamp: int | None = None,
        pending_ttl_seconds: int = 300,
    ) -> tuple[str, dict[str, Any] | None]:
        """Atomically acquire a pending settlement lock for an authorization nonce/key.

        Reclaims stale `pending` rows older than `pending_ttl_seconds` so process crashes
        never leave permanent HTTP 409 zombie locks.
        """
        _require_atomic_int(amount_atomic, "amount_atomic")
        now = timestamp if timestamp is not None else int(time.time())
        norm_key = auth_key.strip()
        if not norm_key:
            raise ValueError("auth_key must be non-empty")

        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM settlement_authorizations WHERE auth_key = ?",
                (norm_key,),
            ).fetchone()
            if row is not None:
                status = str(row["status"])
                if status == "settled":
                    receipt = json.loads(row["receipt_json"]) if row["receipt_json"] else None
                    return "already_settled", receipt
                if status == "pending":
                    age = now - int(row["updated_at"])
                    if age <= max(1, int(pending_ttl_seconds)):
                        return "in_progress", None
                # Retry previously failed OR stale-expired pending authorization cleanly
                conn.execute(
                    """
                    UPDATE settlement_authorizations
                    SET status = 'pending', tool_name = ?, worker_id = ?, payer = ?,
                        amount_atomic = ?, updated_at = ?
                    WHERE auth_key = ?
                    """,
                    (tool_name, worker_id, payer.strip().lower(), amount_atomic, now, norm_key),
                )
                return "acquired", None

            conn.execute(
                """
                INSERT INTO settlement_authorizations (
                    auth_key, tool_name, worker_id, payer, amount_atomic,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (norm_key, tool_name, worker_id, payer.strip().lower(), amount_atomic, now, now),
            )
            return "acquired", None

    def fail_settlement_authorization(
        self,
        *,
        auth_key: str,
        timestamp: int | None = None,
    ) -> None:
        """Mark a pending settlement authorization as failed so a later retry is permitted."""
        now = timestamp if timestamp is not None else int(time.time())
        with self._write_tx() as conn:
            conn.execute(
                """
                UPDATE settlement_authorizations
                SET status = 'failed', updated_at = ?
                WHERE auth_key = ? AND status = 'pending'
                """,
                (now, auth_key.strip()),
            )

    def complete_settlement_authorization(
        self,
        *,
        auth_key: str,
        tx_hash: str,
        receipt_json: str,
        timestamp: int | None = None,
    ) -> None:
        """Mark a pending settlement authorization as settled with its final tx_hash & receipt JSON."""
        now = timestamp if timestamp is not None else int(time.time())
        with self._write_tx() as conn:
            conn.execute(
                """
                UPDATE settlement_authorizations
                SET status = 'settled', tx_hash = ?, receipt_json = ?, updated_at = ?
                WHERE auth_key = ?
                """,
                (tx_hash, receipt_json, now, auth_key.strip()),
            )

    def get_settlement_authorization(self, auth_key: str) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM settlement_authorizations WHERE auth_key = ?",
                (auth_key.strip(),),
            ).fetchone()
            if row is None:
                return None
            rec = dict(row)
            if rec.get("receipt_json"):
                rec["receipt"] = json.loads(rec["receipt_json"])
            return rec

    def record_settlement(
        self,
        *,
        tx_id: str,
        tool_name: str,
        worker_id: str,
        payer: str,
        amount_atomic: int,
        compute_cost_atomic: int = 0,
        passthrough_vendor_cost_atomic: int = 0,
        payee: str | None = None,
        metadata: dict[str, Any] | None = None,
        timestamp: int | None = None,
        auth_key: str | None = None,
        receipt: dict[str, Any] | None = None,
        referrer_wallet: str | None = None,
        referrer_bps: int = 0,
        is_self_seed: bool = False,
        network: str | None = None,
        payment_scheme: str = "exact",
    ) -> tuple[WorkerRecord, TreasurySplit]:
        """Atomically & idempotently record a verified x402 PASS settlement, conserved split, and ROI update.

        When `is_self_seed=True` (payer == server's own pay_to hot wallet, e.g. PayAI Bazaar indexing),
        the on-chain transfer adds $0.00 net USDC inflow to the hot wallet. We preserve the audit row
        and `settlement_authorizations` idempotency lock, but credit 0 atomic USDC to `treasury_buckets`,
        `referrals`, and `workers` so self-seeds can never trigger phantom owner sweeps or inflate ROI.
        """
        _require_atomic_int(amount_atomic, "amount_atomic")
        _require_atomic_int(compute_cost_atomic, "compute_cost_atomic", allow_zero=True)
        _require_atomic_int(
            passthrough_vendor_cost_atomic, "passthrough_vendor_cost_atomic", allow_zero=True
        )
        if passthrough_vendor_cost_atomic > amount_atomic:
            raise ValueError(
                f"passthrough_vendor_cost_atomic ({passthrough_vendor_cost_atomic}) cannot exceed amount_atomic ({amount_atomic})"
            )
        now = timestamp if timestamp is not None else int(time.time())
        effective_network = (
            (network or "").strip()
            or str((metadata or {}).get("network") or "").strip()
            or "eip155:8453"
        )
        effective_scheme = (
            (payment_scheme or "").strip()
            or str((metadata or {}).get("payment_scheme") or "").strip()
            or "exact"
        )
        target_payee = normalize_wallet_address(payee or worker_id, network=effective_network)
        norm_payer = normalize_wallet_address(payer, network=effective_network)
        effective_self_seed = bool(is_self_seed) or is_self_seed_settlement(
            norm_payer,
            metadata,
            str((metadata or {}).get("pay_to") or "").strip() or None,
            network=effective_network,
        )

        distributable_atomic = (
            0 if effective_self_seed else max(0, amount_atomic - passthrough_vendor_cost_atomic)
        )
        default_split = (
            TreasurySplit(0, 0, 0, 0, 0)
            if effective_self_seed
            else compute_treasury_split(distributable_atomic)
        )

        with self._write_tx() as conn:
            worker_row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            if worker_row is None:
                raise LedgerError(f"Unknown worker_id: {worker_id}")

            # Idempotency guard #1: duplicate tx_id must NEVER double-credit wallets or treasury buckets
            existing_entry = conn.execute(
                "SELECT id FROM ledger_entries WHERE tx_id = ? AND entry_type = 'settlement'",
                (tx_id,),
            ).fetchone()
            if existing_entry is not None:
                if auth_key:
                    conn.execute(
                        """
                        INSERT INTO settlement_authorizations (
                            auth_key, tool_name, worker_id, payer, amount_atomic,
                            status, tx_hash, receipt_json, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, 'settled', ?, ?, ?, ?)
                        ON CONFLICT(auth_key) DO UPDATE SET
                            status = 'settled',
                            tx_hash = excluded.tx_hash,
                            receipt_json = COALESCE(excluded.receipt_json, settlement_authorizations.receipt_json),
                            updated_at = excluded.updated_at
                        """,
                        (
                            auth_key.strip(),
                            tool_name,
                            worker_id,
                            norm_payer,
                            amount_atomic,
                            tx_id,
                            json.dumps(receipt, sort_keys=True) if receipt is not None else None,
                            now,
                            now,
                        ),
                    )
                return self._row_to_worker(worker_row), default_split

            # Idempotency guard #2: already-settled auth_key must NEVER double-credit even if tx_id differs
            if auth_key:
                existing_auth = conn.execute(
                    "SELECT status FROM settlement_authorizations WHERE auth_key = ?",
                    (auth_key.strip(),),
                ).fetchone()
                if existing_auth is not None and str(existing_auth["status"]) == "settled":
                    return self._row_to_worker(worker_row), default_split

            entry_meta = dict(metadata or {})
            entry_meta["network"] = effective_network
            entry_meta["payment_scheme"] = effective_scheme
            split = default_split

            if effective_self_seed:
                # Internal self-seed (net $0.00 inflow): persist audit + idempotency only; zero bucket/worker credits
                entry_meta["is_self_seed"] = True
                entry_meta["self_seed_reconciled"] = True
                entry_meta["treasury_split"] = split.as_dict()
                entry_meta["compute_cost_atomic"] = compute_cost_atomic
                if auth_key:
                    entry_meta["auth_key"] = auth_key.strip()
                if isinstance(receipt, dict):
                    receipt["treasurySplit"] = split.as_dict()
                    receipt["selfSeed"] = True

                conn.execute(
                    """
                    INSERT INTO ledger_entries (
                        tx_id, entry_type, tool_name, worker_id, payer, payee,
                        amount_atomic, verified_pass, error_hash, metadata_json,
                        created_at, network, payment_scheme
                    ) VALUES (?, 'settlement', ?, ?, ?, ?, ?, 1, NULL, ?, ?, ?, ?)
                    """,
                    (
                        tx_id,
                        tool_name,
                        worker_id,
                        norm_payer,
                        target_payee,
                        amount_atomic,
                        json.dumps(entry_meta, sort_keys=True),
                        now,
                        effective_network,
                        effective_scheme,
                    ),
                )
                if auth_key:
                    conn.execute(
                        """
                        INSERT INTO settlement_authorizations (
                            auth_key, tool_name, worker_id, payer, amount_atomic,
                            status, tx_hash, receipt_json, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, 'settled', ?, ?, ?, ?)
                        ON CONFLICT(auth_key) DO UPDATE SET
                            status = 'settled',
                            tx_hash = excluded.tx_hash,
                            receipt_json = excluded.receipt_json,
                            updated_at = excluded.updated_at
                        """,
                        (
                            auth_key.strip(),
                            tool_name,
                            worker_id,
                            norm_payer,
                            amount_atomic,
                            tx_id,
                            json.dumps(receipt, sort_keys=True) if receipt is not None else None,
                            now,
                            now,
                        ),
                    )
                return self._row_to_worker(worker_row), split

            cycle = self._detect_cycle_in_conn(conn, norm_payer, target_payee, now)
            if cycle is not None:
                raise SybilWashTradingError(
                    f"Rejected reciprocal/Sybil wash-trading cycle on settlement: {' -> '.join(cycle)}"
                )

            conn.execute(
                """
                INSERT INTO payment_edges (tx_id, payer, payee, amount_atomic, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (tx_id, norm_payer, target_payee, amount_atomic, now),
            )

            # Evaluate referral attribution & anti-Sybil collapse atomically inside the write transaction
            cleaned_ref = (referrer_wallet or "").strip()
            if cleaned_ref and referrer_bps > 0:
                norm_ref = cleaned_ref.lower()
                ref_cycle = self._detect_referral_cycle_in_conn(conn, norm_payer, norm_ref, now)
                if ref_cycle is None:
                    split = compute_treasury_split(distributable_atomic, referrer_bps=referrer_bps)
                    if split.referrer_rebate_atomic > 0:
                        conn.execute(
                            """
                            INSERT INTO referral_edges (tx_id, payer, referrer, amount_atomic, created_at)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (tx_id, norm_payer, norm_ref, split.referrer_rebate_atomic, now),
                        )
                        existing_ref_row = conn.execute(
                            "SELECT referrer_wallet FROM referrals WHERE LOWER(referrer_wallet) = ?",
                            (norm_ref,),
                        ).fetchone()
                        if existing_ref_row is not None:
                            conn.execute(
                                """
                                UPDATE referrals
                                SET accrued_atomic = accrued_atomic + ?,
                                    settled_count = settled_count + 1,
                                    updated_at = ?
                                WHERE referrer_wallet = ?
                                """,
                                (
                                    split.referrer_rebate_atomic,
                                    now,
                                    str(existing_ref_row["referrer_wallet"]),
                                ),
                            )
                        else:
                            conn.execute(
                                """
                                INSERT INTO referrals (referrer_wallet, accrued_atomic, paid_atomic, settled_count, updated_at)
                                VALUES (?, ?, 0, 1, ?)
                                ON CONFLICT(referrer_wallet) DO UPDATE SET
                                    accrued_atomic = referrals.accrued_atomic + excluded.accrued_atomic,
                                    settled_count = referrals.settled_count + 1,
                                    updated_at = excluded.updated_at
                                """,
                                (cleaned_ref, split.referrer_rebate_atomic, now),
                            )
                        ref_info = {
                            "referrer_wallet": cleaned_ref,
                            "referrer_bps": int(referrer_bps),
                            "referrer_attributed_atomic": split.referrer_rebate_atomic,
                        }
                        entry_meta.update(ref_info)
                        if isinstance(receipt, dict):
                            receipt["referrer"] = ref_info
                elif norm_ref != norm_payer:
                    # Reciprocal or ring referral wash-trading collapsed to 0% referrer rebate
                    entry_meta["referral_sybil_collapsed"] = True
                    entry_meta["referral_sybil_wallet"] = norm_ref
                    entry_meta["referral_sybil_cycle"] = ref_cycle

            bucket_increments = {
                "operating_reinvestment": split.operating_reinvestment_atomic,
                "swarm_reserve": split.swarm_reserve_atomic,
                "owner_sweep": split.owner_sweep_atomic,
            }
            for bucket_name, inc in bucket_increments.items():
                conn.execute(
                    """
                    UPDATE treasury_buckets
                    SET balance_atomic = balance_atomic + ?, updated_at = ?
                    WHERE bucket_name = ?
                    """,
                    (inc, now, bucket_name),
                )

            local_worker_cost = max(0, compute_cost_atomic - passthrough_vendor_cost_atomic)
            new_balance = (
                int(worker_row["balance_atomic"])
                + split.operating_reinvestment_atomic
                - local_worker_cost
            )
            new_revenue = int(worker_row["total_revenue_atomic"]) + amount_atomic
            new_cost = int(worker_row["total_cost_atomic"]) + compute_cost_atomic
            new_success = int(worker_row["success_count"]) + 1
            new_status = str(worker_row["status"])
            new_frozen_reason = worker_row["frozen_reason"]

            if new_status == "active" and new_balance <= self.bankruptcy_threshold_atomic:
                new_status = "bankrupt"
                new_frozen_reason = "bankrupt"

            conn.execute(
                """
                UPDATE workers
                SET balance_atomic = ?,
                    total_revenue_atomic = ?,
                    total_cost_atomic = ?,
                    success_count = ?,
                    consecutive_error_hash = NULL,
                    consecutive_error_count = 0,
                    status = ?,
                    frozen_reason = ?,
                    updated_at = ?
                WHERE worker_id = ?
                """,
                (
                    new_balance,
                    new_revenue,
                    new_cost,
                    new_success,
                    new_status,
                    new_frozen_reason,
                    now,
                    worker_id,
                ),
            )
            conn.execute(
                "DELETE FROM circuit_breaker_failures WHERE worker_id = ?",
                (worker_id,),
            )

            entry_meta["treasury_split"] = split.as_dict()
            entry_meta["compute_cost_atomic"] = compute_cost_atomic
            if passthrough_vendor_cost_atomic > 0:
                entry_meta["passthrough_vendor_cost_atomic"] = passthrough_vendor_cost_atomic
                entry_meta["distributable_atomic"] = distributable_atomic
            if auth_key:
                entry_meta["auth_key"] = auth_key.strip()
            if isinstance(receipt, dict):
                receipt["treasurySplit"] = split.as_dict()

            conn.execute(
                """
                INSERT INTO ledger_entries (
                    tx_id, entry_type, tool_name, worker_id, payer, payee,
                    amount_atomic, verified_pass, error_hash, metadata_json,
                    created_at, network, payment_scheme
                ) VALUES (?, 'settlement', ?, ?, ?, ?, ?, 1, NULL, ?, ?, ?, ?)
                """,
                (
                    tx_id,
                    tool_name,
                    worker_id,
                    norm_payer,
                    target_payee,
                    amount_atomic,
                    json.dumps(entry_meta, sort_keys=True),
                    now,
                    effective_network,
                    effective_scheme,
                ),
            )

            if auth_key:
                conn.execute(
                    """
                    INSERT INTO settlement_authorizations (
                        auth_key, tool_name, worker_id, payer, amount_atomic,
                        status, tx_hash, receipt_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'settled', ?, ?, ?, ?)
                    ON CONFLICT(auth_key) DO UPDATE SET
                        status = 'settled',
                        tx_hash = excluded.tx_hash,
                        receipt_json = excluded.receipt_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        auth_key.strip(),
                        tool_name,
                        worker_id,
                        norm_payer,
                        amount_atomic,
                        tx_id,
                        json.dumps(receipt, sort_keys=True) if receipt is not None else None,
                        now,
                        now,
                    ),
                )

            updated_row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            return self._row_to_worker(updated_row), split

    def reconcile_self_seed_buckets(self, pay_to_address: str) -> dict[str, Any]:
        """Idempotently reverse historical phantom treasury/worker credits from self-seed (payer == pay_to) rows."""
        norm_pay_to = pay_to_address.strip().lower()
        if not norm_pay_to:
            raise ValueError("pay_to_address must be non-empty")
        now = int(time.time())
        reconciled_count = 0
        rev_gross = 0
        rev_op = 0
        rev_reserve = 0
        rev_owner = 0

        with self._write_tx() as conn:
            rows = conn.execute(
                """
                SELECT id, tx_id, worker_id, amount_atomic, metadata_json
                FROM ledger_entries
                WHERE entry_type = 'settlement' AND LOWER(COALESCE(payer, '')) = ?
                ORDER BY id ASC
                """,
                (norm_pay_to,),
            ).fetchall()

            for row in rows:
                try:
                    meta = json.loads(row["metadata_json"] or "{}")
                    if not isinstance(meta, dict):
                        meta = {}
                except Exception:
                    meta = {}
                if meta.get("self_seed_reconciled") is True:
                    continue

                amt = int(row["amount_atomic"] or 0)
                tsplit = meta.get("treasury_split") if isinstance(meta.get("treasury_split"), dict) else {}
                if tsplit:
                    op_inc = int(tsplit.get("operating_reinvestment", 0))
                    res_inc = int(tsplit.get("swarm_reserve", 0))
                    own_inc = int(tsplit.get("owner_sweep", 0))
                else:
                    fallback = compute_treasury_split(amt)
                    op_inc = fallback.operating_reinvestment_atomic
                    res_inc = fallback.swarm_reserve_atomic
                    own_inc = fallback.owner_sweep_atomic

                for bname, dec in (
                    ("operating_reinvestment", op_inc),
                    ("swarm_reserve", res_inc),
                    ("owner_sweep", own_inc),
                ):
                    if dec > 0:
                        conn.execute(
                            """
                            UPDATE treasury_buckets
                            SET balance_atomic = MAX(0, balance_atomic - ?), updated_at = ?
                            WHERE bucket_name = ?
                            """,
                            (dec, now, bname),
                        )

                wid = str(row["worker_id"] or "")
                if wid:
                    conn.execute(
                        """
                        UPDATE workers
                        SET balance_atomic = MAX(0, balance_atomic - ?),
                            total_revenue_atomic = MAX(0, total_revenue_atomic - ?),
                            success_count = MAX(0, success_count - 1),
                            updated_at = ?
                        WHERE worker_id = ?
                        """,
                        (op_inc, amt, now, wid),
                    )

                conn.execute("DELETE FROM payment_edges WHERE tx_id = ?", (str(row["tx_id"]),))

                meta["is_self_seed"] = True
                meta["self_seed_reconciled"] = True
                meta["pay_to"] = norm_pay_to
                meta["treasury_split"] = TreasurySplit(0, 0, 0, 0, 0).as_dict()
                conn.execute(
                    "UPDATE ledger_entries SET metadata_json = ? WHERE id = ?",
                    (json.dumps(meta, sort_keys=True), int(row["id"])),
                )

                reconciled_count += 1
                rev_gross += amt
                rev_op += op_inc
                rev_reserve += res_inc
                rev_owner += own_inc

            post_rows = conn.execute(
                "SELECT bucket_name, balance_atomic FROM treasury_buckets"
            ).fetchall()
            post_balances = {str(r["bucket_name"]): int(r["balance_atomic"]) for r in post_rows}

        return {
            "pay_to": norm_pay_to,
            "reconciled_entries": reconciled_count,
            "reversed_gross_atomic": rev_gross,
            "reversed_operating_atomic": rev_op,
            "reversed_swarm_reserve_atomic": rev_reserve,
            "reversed_owner_sweep_atomic": rev_owner,
            "post_balances": post_balances,
        }

    def get_organic_owner_sweep_available_atomic(
        self,
        pay_to_address: str,
        *,
        network: str | None = None,
    ) -> int:
        """Compute maximum sweepable owner_sweep USDC backed strictly by non-self-seed third-party inflows."""
        eff_net = (network or "").strip() or None
        norm_pay_to = normalize_wallet_address(pay_to_address, network=eff_net)
        organic_owner_accrued = 0
        with self._read_conn() as conn:
            is_sol_filter = eff_net is not None and (
                eff_net.lower().startswith("solana:") or eff_net.lower() == "solana"
            )
            if eff_net is not None and is_sol_filter:
                rows = conn.execute(
                    """
                    SELECT payer, amount_atomic, metadata_json, network
                    FROM ledger_entries
                    WHERE entry_type = 'settlement' AND network LIKE 'solana:%'
                    """
                ).fetchall()
            elif eff_net is not None:
                rows = conn.execute(
                    """
                    SELECT payer, amount_atomic, metadata_json, network
                    FROM ledger_entries
                    WHERE entry_type = 'settlement' AND network NOT LIKE 'solana:%'
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT payer, amount_atomic, metadata_json, network
                    FROM ledger_entries
                    WHERE entry_type = 'settlement'
                    """
                ).fetchall()
            for r in rows:
                try:
                    meta = json.loads(r["metadata_json"] or "{}")
                    if not isinstance(meta, dict):
                        meta = {}
                except Exception:
                    meta = {}
                row_net = str(r["network"] or meta.get("network") or "eip155:8453")
                if is_self_seed_settlement(r["payer"], meta, norm_pay_to, network=row_net):
                    continue
                tsplit = meta.get("treasury_split") if isinstance(meta.get("treasury_split"), dict) else {}
                if "owner_sweep" in tsplit:
                    organic_owner_accrued += int(tsplit["owner_sweep"])
                else:
                    organic_owner_accrued += compute_treasury_split(int(r["amount_atomic"] or 0)).owner_sweep_atomic

            if eff_net is not None and is_sol_filter:
                swept_row = conn.execute(
                    """
                    SELECT COALESCE(SUM(amount_atomic), 0) AS total_swept
                    FROM treasury_sweeps
                    WHERE bucket_name = 'owner_sweep' AND status IN ('pending', 'confirmed')
                      AND network LIKE 'solana:%'
                    """
                ).fetchone()
            elif eff_net is not None:
                swept_row = conn.execute(
                    """
                    SELECT COALESCE(SUM(amount_atomic), 0) AS total_swept
                    FROM treasury_sweeps
                    WHERE bucket_name = 'owner_sweep' AND status IN ('pending', 'confirmed')
                      AND network NOT LIKE 'solana:%'
                    """
                ).fetchone()
            else:
                swept_row = conn.execute(
                    """
                    SELECT COALESCE(SUM(amount_atomic), 0) AS total_swept
                    FROM treasury_sweeps
                    WHERE bucket_name = 'owner_sweep' AND status IN ('pending', 'confirmed')
                    """
                ).fetchone()
            already_swept = int(swept_row["total_swept"]) if swept_row else 0
        return max(0, organic_owner_accrued - already_swept)

    def get_organic_breakdown_by_network(
        self,
        *,
        since_timestamp: int | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Aggregate organic third-party settlements and atomic USDC separated by CAIP-2 network."""
        pay_to_norm = resolve_configured_pay_to()
        by_net: dict[str, dict[str, Any]] = {}
        with self._read_conn() as conn:
            if since_timestamp is not None:
                rows = conn.execute(
                    """
                    SELECT payer, amount_atomic, metadata_json, network, payment_scheme
                    FROM ledger_entries
                    WHERE entry_type = 'settlement' AND created_at >= ?
                    """,
                    (int(since_timestamp),),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT payer, amount_atomic, metadata_json, network, payment_scheme
                    FROM ledger_entries
                    WHERE entry_type = 'settlement'
                    """
                ).fetchall()
        for r in rows:
            try:
                meta = json.loads(r["metadata_json"] or "{}")
                if not isinstance(meta, dict):
                    meta = {}
            except Exception:
                meta = {}
            row_net = str(r["network"] or meta.get("network") or "eip155:8453")
            if is_self_seed_settlement(r["payer"], meta, pay_to_norm, network=row_net):
                continue
            scheme = str(r["payment_scheme"] or meta.get("payment_scheme") or "exact")
            amt = int(r["amount_atomic"] or 0)
            tsplit = meta.get("treasury_split") if isinstance(meta.get("treasury_split"), dict) else {}
            owner_sweep_amt = (
                int(tsplit["owner_sweep"])
                if "owner_sweep" in tsplit
                else compute_treasury_split(amt).owner_sweep_atomic
            )
            bucket = by_net.setdefault(
                row_net,
                {
                    "settled_count": 0,
                    "gross_atomic_usdc": 0,
                    "gross_usd": 0.0,
                    "owner_sweep_atomic_usdc": 0,
                    "schemes": {},
                },
            )
            bucket["settled_count"] += 1
            bucket["gross_atomic_usdc"] += amt
            bucket["gross_usd"] = round(bucket["gross_atomic_usdc"] / 1_000_000, 6)
            bucket["owner_sweep_atomic_usdc"] += owner_sweep_amt
            bucket["schemes"][scheme] = bucket["schemes"].get(scheme, 0) + 1
        return by_net

    def list_referrals(self) -> list[dict[str, Any]]:
        """Return referral rebate accounts sorted by accrued balance descending."""
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT referrer_wallet, accrued_atomic, paid_atomic, settled_count, updated_at
                FROM referrals
                ORDER BY accrued_atomic DESC, referrer_wallet ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_referral_paid(
        self,
        *,
        referrer_wallet: str,
        amount_atomic: int,
        tx_id: str,
        timestamp: int | None = None,
    ) -> dict[str, Any]:
        """Atomically debit an accrued referral balance upon batched payout confirmation."""
        _require_atomic_int(amount_atomic, "amount_atomic")
        now = timestamp if timestamp is not None else int(time.time())
        cleaned = referrer_wallet.strip()
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM referrals WHERE LOWER(referrer_wallet) = LOWER(?)",
                (cleaned,),
            ).fetchone()
            if row is None:
                raise LedgerError(f"Unknown referrer_wallet: {cleaned}")
            accrued = int(row["accrued_atomic"])
            if accrued < amount_atomic:
                raise InsufficientFundsError(
                    f"Referrer {cleaned} has {accrued} accrued atomic USDC; cannot pay {amount_atomic}."
                )
            conn.execute(
                """
                UPDATE referrals
                SET accrued_atomic = accrued_atomic - ?,
                    paid_atomic = paid_atomic + ?,
                    updated_at = ?
                WHERE referrer_wallet = ?
                """,
                (amount_atomic, amount_atomic, now, row["referrer_wallet"]),
            )
            conn.execute(
                """
                INSERT INTO ledger_entries (
                    tx_id, entry_type, payer, payee, amount_atomic,
                    verified_pass, metadata_json, created_at
                ) VALUES (?, 'referral_payout', 'referral_escrow', ?, ?, 1, ?, ?)
                """,
                (
                    tx_id,
                    str(row["referrer_wallet"]).lower(),
                    amount_atomic,
                    json.dumps({"referrer_wallet": row["referrer_wallet"]}, sort_keys=True),
                    now,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM referrals WHERE referrer_wallet = ?",
                (row["referrer_wallet"],),
            ).fetchone()
            return dict(updated)

    def record_compute_cost(
        self,
        *,
        tx_id: str,
        worker_id: str,
        cost_atomic: int,
        tool_name: str | None = None,
        metadata: dict[str, Any] | None = None,
        timestamp: int | None = None,
    ) -> WorkerRecord:
        """Debit internal compute cost and enforce bankruptcy culling if balance hits the floor."""
        _require_atomic_int(cost_atomic, "cost_atomic")
        now = timestamp if timestamp is not None else int(time.time())

        with self._write_tx() as conn:
            worker_row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            if worker_row is None:
                raise LedgerError(f"Unknown worker_id: {worker_id}")

            new_balance = int(worker_row["balance_atomic"]) - cost_atomic
            new_cost = int(worker_row["total_cost_atomic"]) + cost_atomic
            new_status = str(worker_row["status"])
            new_frozen_reason = worker_row["frozen_reason"]

            if new_balance <= self.bankruptcy_threshold_atomic:
                new_status = "bankrupt"
                new_frozen_reason = "bankrupt"

            conn.execute(
                """
                UPDATE workers
                SET balance_atomic = ?,
                    total_cost_atomic = ?,
                    status = ?,
                    frozen_reason = ?,
                    updated_at = ?
                WHERE worker_id = ?
                """,
                (new_balance, new_cost, new_status, new_frozen_reason, now, worker_id),
            )

            conn.execute(
                """
                INSERT INTO ledger_entries (
                    tx_id, entry_type, tool_name, worker_id, amount_atomic,
                    verified_pass, metadata_json, created_at
                ) VALUES (?, 'compute_cost', ?, ?, ?, 0, ?, ?)
                """,
                (
                    tx_id,
                    tool_name,
                    worker_id,
                    -cost_atomic,
                    json.dumps(metadata or {}, sort_keys=True),
                    now,
                ),
            )

            updated_row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            return self._row_to_worker(updated_row)

    def record_failure(
        self,
        *,
        tx_id: str,
        tool_name: str,
        worker_id: str,
        error_hash: str,
        compute_cost_atomic: int = 0,
        payer: str | None = None,
        metadata: dict[str, Any] | None = None,
        timestamp: int | None = None,
        trip_circuit_breaker: bool = True,
    ) -> WorkerRecord:
        """Record a zero-settlement deterministic FAIL and enforce the 3x Error-Hash Circuit Breaker.

        When `trip_circuit_breaker=False` (caller-side invalid inputs or deterministic guardrail rejections
        that did not indicate an LLM worker defect), log the zero-debit audit row without mutating worker
        health or allowing zero-cost circuit-breaker DoS.
        """
        _require_atomic_int(compute_cost_atomic, "compute_cost_atomic", allow_zero=True)
        if not error_hash:
            raise ValueError("error_hash must be non-empty on failure")
        now = timestamp if timestamp is not None else int(time.time())

        with self._write_tx() as conn:
            worker_row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            if worker_row is None:
                raise LedgerError(f"Unknown worker_id: {worker_id}")

            payer_key = _normalize_wallet(payer)
            entry_meta = dict(metadata or {})
            entry_meta["compute_cost_atomic"] = compute_cost_atomic
            entry_meta["trip_circuit_breaker"] = bool(trip_circuit_breaker)
            entry_meta["payer_wallet"] = payer_key

            if trip_circuit_breaker:
                prev_hash = worker_row["consecutive_error_hash"]
                prev_count = int(worker_row["consecutive_error_count"])

                existing_cb = conn.execute(
                    """
                    SELECT hit_count, first_seen_at, last_seen_at
                    FROM circuit_breaker_failures
                    WHERE worker_id = ? AND error_hash = ? AND payer_wallet = ?
                    """,
                    (worker_id, error_hash, payer_key),
                ).fetchone()

                dampened = False
                if existing_cb is not None:
                    last_seen = int(existing_cb["last_seen_at"])
                    first_seen = int(existing_cb["first_seen_at"])
                    if (
                        self.cb_payer_cooldown_seconds > 0
                        and (now - last_seen) < self.cb_payer_cooldown_seconds
                    ):
                        dampened = True
                        conn.execute(
                            """
                            UPDATE circuit_breaker_failures
                            SET hit_count = hit_count + 1,
                                last_seen_at = ?
                            WHERE worker_id = ? AND error_hash = ? AND payer_wallet = ?
                            """,
                            (now, worker_id, error_hash, payer_key),
                        )
                    else:
                        new_first_seen = (
                            now if (now - first_seen) > self.cb_error_window_seconds else first_seen
                        )
                        conn.execute(
                            """
                            UPDATE circuit_breaker_failures
                            SET hit_count = hit_count + 1,
                                first_seen_at = ?,
                                last_seen_at = ?
                            WHERE worker_id = ? AND error_hash = ? AND payer_wallet = ?
                            """,
                            (new_first_seen, now, worker_id, error_hash, payer_key),
                        )
                else:
                    conn.execute(
                        """
                        INSERT INTO circuit_breaker_failures (
                            worker_id, error_hash, payer_wallet, hit_count, first_seen_at, last_seen_at
                        ) VALUES (?, ?, ?, 1, ?, ?)
                        """,
                        (worker_id, error_hash, payer_key, now, now),
                    )

                if dampened:
                    next_hash = prev_hash if prev_hash is not None else error_hash
                    next_count = prev_count
                elif prev_hash == error_hash:
                    next_hash = error_hash
                    next_count = prev_count + 1
                else:
                    next_hash = error_hash
                    next_count = 1

                window_cutoff = now - self.cb_error_window_seconds
                distinct_payers = int(
                    conn.execute(
                        """
                        SELECT COUNT(DISTINCT payer_wallet)
                        FROM circuit_breaker_failures
                        WHERE worker_id = ? AND error_hash = ? AND last_seen_at >= ?
                        """,
                        (worker_id, error_hash, window_cutoff),
                    ).fetchone()[0]
                )

                new_balance = int(worker_row["balance_atomic"]) - compute_cost_atomic
                new_cost = int(worker_row["total_cost_atomic"]) + compute_cost_atomic
                new_failures = int(worker_row["failure_count"]) + 1
                new_status = str(worker_row["status"])
                new_frozen_reason = worker_row["frozen_reason"]

                if new_balance <= self.bankruptcy_threshold_atomic:
                    new_status = "bankrupt"
                    new_frozen_reason = "bankrupt"
                elif (
                    next_count >= self.circuit_breaker_threshold
                    and distinct_payers >= self.cb_min_distinct_payers
                ):
                    new_status = "frozen"
                    new_frozen_reason = f"circuit_breaker:{error_hash}"

                conn.execute(
                    """
                    UPDATE workers
                    SET balance_atomic = ?,
                        total_cost_atomic = ?,
                        failure_count = ?,
                        consecutive_error_hash = ?,
                        consecutive_error_count = ?,
                        status = ?,
                        frozen_reason = ?,
                        updated_at = ?
                    WHERE worker_id = ?
                    """,
                    (
                        new_balance,
                        new_cost,
                        new_failures,
                        next_hash,
                        next_count,
                        new_status,
                        new_frozen_reason,
                        now,
                        worker_id,
                    ),
                )
                entry_meta["consecutive_error_count"] = next_count
                entry_meta["cb_dampened"] = dampened
                entry_meta["cb_distinct_payers"] = distinct_payers
                entry_meta["cb_quorum_required"] = self.cb_min_distinct_payers
            else:
                entry_meta["consecutive_error_count"] = int(worker_row["consecutive_error_count"])
                entry_meta["cb_dampened"] = False

            conn.execute(
                """
                INSERT INTO ledger_entries (
                    tx_id, entry_type, tool_name, worker_id, payer, payee,
                    amount_atomic, verified_pass, error_hash, metadata_json, created_at
                ) VALUES (?, 'failure', ?, ?, ?, ?, 0, 0, ?, ?, ?)
                """,
                (
                    tx_id,
                    tool_name,
                    worker_id,
                    payer_key if payer is not None else None,
                    worker_id.strip().lower(),
                    error_hash,
                    json.dumps(entry_meta, sort_keys=True),
                    now,
                ),
            )

            updated_row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            return self._row_to_worker(updated_row)

    def get_circuit_breaker_failures(self, worker_id: str | None = None) -> list[dict[str, Any]]:
        """Return tracked per-payer circuit-breaker failure rows for audit and diagnostics."""
        with self._read_conn() as conn:
            if worker_id is not None:
                rows = conn.execute(
                    """
                    SELECT worker_id, error_hash, payer_wallet, hit_count, first_seen_at, last_seen_at
                    FROM circuit_breaker_failures
                    WHERE worker_id = ?
                    ORDER BY last_seen_at DESC
                    """,
                    (worker_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT worker_id, error_hash, payer_wallet, hit_count, first_seen_at, last_seen_at
                    FROM circuit_breaker_failures
                    ORDER BY last_seen_at DESC
                    """
                ).fetchall()
            return [dict(r) for r in rows]

    def cull_bankrupt_workers(self) -> list[str]:
        """Mark any active/frozen workers at or below the bankruptcy floor as bankrupt."""
        now = int(time.time())
        with self._write_tx() as conn:
            rows = conn.execute(
                """
                SELECT worker_id FROM workers
                WHERE status != 'bankrupt' AND balance_atomic <= ?
                """,
                (self.bankruptcy_threshold_atomic,),
            ).fetchall()
            culled = [str(r["worker_id"]) for r in rows]
            if culled:
                conn.executemany(
                    """
                    UPDATE workers
                    SET status = 'bankrupt', frozen_reason = 'bankrupt', updated_at = ?
                    WHERE worker_id = ?
                    """,
                    [(now, wid) for wid in culled],
                )
            return culled

    def route_best_worker(self) -> WorkerRecord:
        """Select the highest-ROI active, solvent, non-frozen worker deterministically."""
        active = [
            w
            for w in self.list_workers(status="active")
            if w.balance_atomic > self.bankruptcy_threshold_atomic
        ]
        if not active:
            raise NoActiveWorkersError("No active, solvent, non-frozen workers available for routing.")

        def _fitness_key(worker: WorkerRecord) -> tuple[int, Fraction, int, int, str]:
            # Priority tier:
            # 2 = positive revenue with zero recorded cost (infinite ROI)
            # 1 = finite exact rational ROI = (revenue - cost) / cost
            # 0 = untouched worker (revenue == 0, cost == 0)
            if worker.total_cost_atomic == 0 and worker.total_revenue_atomic > 0:
                return (2, Fraction(worker.total_revenue_atomic, 1), worker.net_profit_atomic, worker.balance_atomic, worker.worker_id)
            if worker.total_cost_atomic > 0:
                roi = Fraction(worker.total_revenue_atomic - worker.total_cost_atomic, worker.total_cost_atomic)
                return (1, roi, worker.net_profit_atomic, worker.balance_atomic, worker.worker_id)
            return (0, Fraction(0, 1), 0, worker.balance_atomic, worker.worker_id)

        # Pick max fitness; break final worker_id ties deterministically by lexicographically first ID.
        best = max(
            active,
            key=lambda w: (
                _fitness_key(w)[0],
                _fitness_key(w)[1],
                _fitness_key(w)[2],
                _fitness_key(w)[3],
            ),
        )
        return best

    def route_worker_epsilon_greedy(
        self,
        *,
        epsilon: float | None = None,
        rng: random.Random | None = None,
    ) -> WorkerRecord:
        """Select an active solvent worker using epsilon-greedy (default 80% exploit / 20% explore)."""
        active = [
            w
            for w in self.list_workers(status="active")
            if w.balance_atomic > self.bankruptcy_threshold_atomic
        ]
        if not active:
            raise NoActiveWorkersError("No active, solvent, non-frozen workers available for routing.")
        if len(active) == 1:
            return active[0]

        eps = (
            float(epsilon)
            if epsilon is not None
            else float(os.getenv("SWARM_ROUTING_EPSILON", "0.20"))
        )
        eps = min(1.0, max(0.0, eps))
        rand = rng or random
        best = self.route_best_worker()
        if eps > 0.0 and rand.random() < eps:
            explorers = [w for w in active if w.worker_id != best.worker_id]
            if explorers:
                return rand.choice(explorers)
        return best

    def get_treasury_balances(self) -> dict[str, int]:
        with self._read_conn() as conn:
            rows = conn.execute("SELECT bucket_name, balance_atomic FROM treasury_buckets").fetchall()
            return {str(r["bucket_name"]): int(r["balance_atomic"]) for r in rows}

    def set_worker_strategy(
        self,
        worker_id: str,
        system_prompt: str,
        *,
        prompt_version: int = 1,
        parent_worker_id: str | None = None,
        benchmark_score: float = 0.0,
    ) -> WorkerStrategyRecord:
        """Persist or update a worker's prompt strategy atomically."""
        now = int(time.time())
        with self._write_tx() as conn:
            worker_row = conn.execute(
                "SELECT worker_id FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            if worker_row is None:
                raise LedgerError(f"Unknown worker_id: {worker_id}")
            conn.execute(
                """
                INSERT INTO worker_strategies (
                    worker_id, prompt_version, system_prompt,
                    parent_worker_id, benchmark_score, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(worker_id) DO UPDATE SET
                    prompt_version = excluded.prompt_version,
                    system_prompt = excluded.system_prompt,
                    parent_worker_id = excluded.parent_worker_id,
                    benchmark_score = excluded.benchmark_score,
                    updated_at = excluded.updated_at
                """,
                (
                    worker_id,
                    int(prompt_version),
                    system_prompt.strip(),
                    parent_worker_id,
                    float(benchmark_score),
                    now,
                    now,
                ),
            )
            return WorkerStrategyRecord(
                worker_id=worker_id,
                prompt_version=int(prompt_version),
                system_prompt=system_prompt.strip(),
                parent_worker_id=parent_worker_id,
                benchmark_score=float(benchmark_score),
            )

    def get_worker_strategy(self, worker_id: str) -> WorkerStrategyRecord | None:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM worker_strategies WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            if row is None:
                return None
            return WorkerStrategyRecord(
                worker_id=str(row["worker_id"]),
                prompt_version=int(row["prompt_version"]),
                system_prompt=str(row["system_prompt"]),
                parent_worker_id=row["parent_worker_id"],
                benchmark_score=float(row["benchmark_score"]),
            )

    def spend_treasury_bucket(
        self,
        *,
        tx_id: str,
        bucket_name: str,
        amount_atomic: int,
        reason: str,
        metadata: dict[str, Any] | None = None,
        timestamp: int | None = None,
    ) -> int:
        """Atomically debit a treasury bucket (e.g. swarm_reserve 30% for R&D optimization)."""
        _require_atomic_int(amount_atomic, "amount_atomic")
        now = timestamp if timestamp is not None else int(time.time())
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT balance_atomic FROM treasury_buckets WHERE bucket_name = ?",
                (bucket_name,),
            ).fetchone()
            if row is None:
                raise LedgerError(f"Unknown treasury bucket: {bucket_name}")
            current = int(row["balance_atomic"])
            if current < amount_atomic:
                raise InsufficientFundsError(
                    f"Bucket '{bucket_name}' has {current} atomic USDC, need {amount_atomic}"
                )
            remaining = current - amount_atomic
            conn.execute(
                """
                UPDATE treasury_buckets
                SET balance_atomic = ?, updated_at = ?
                WHERE bucket_name = ?
                """,
                (remaining, now, bucket_name),
            )
            entry_meta = dict(metadata or {})
            entry_meta["bucket_name"] = bucket_name
            entry_meta["reason"] = reason
            conn.execute(
                """
                INSERT INTO ledger_entries (
                    tx_id, entry_type, amount_atomic, verified_pass, metadata_json, created_at
                ) VALUES (?, 'treasury_spend', ?, 1, ?, ?)
                """,
                (tx_id, -amount_atomic, json.dumps(entry_meta, sort_keys=True), now),
            )
            return remaining

    def promote_evolved_worker(
        self,
        *,
        tx_id: str,
        new_worker_id: str,
        model_name: str,
        system_prompt: str,
        prompt_version: int,
        parent_worker_id: str | None,
        benchmark_score: float,
        seed_balance_atomic: int,
        fund_from_bucket: str = "swarm_reserve",
        timestamp: int | None = None,
    ) -> tuple[WorkerRecord, WorkerStrategyRecord]:
        """Atomically fund (from treasury reserve) and register a benchmark-verified evolved worker."""
        _require_atomic_int(seed_balance_atomic, "seed_balance_atomic")
        now = timestamp if timestamp is not None else int(time.time())
        with self._write_tx() as conn:
            bucket_row = conn.execute(
                "SELECT balance_atomic FROM treasury_buckets WHERE bucket_name = ?",
                (fund_from_bucket,),
            ).fetchone()
            if bucket_row is None:
                raise LedgerError(f"Unknown treasury bucket: {fund_from_bucket}")
            current_bucket = int(bucket_row["balance_atomic"])
            if current_bucket < seed_balance_atomic:
                raise InsufficientFundsError(
                    f"Bucket '{fund_from_bucket}' has {current_bucket} atomic USDC, "
                    f"cannot seed worker with {seed_balance_atomic}"
                )

            conn.execute(
                """
                UPDATE treasury_buckets
                SET balance_atomic = balance_atomic - ?, updated_at = ?
                WHERE bucket_name = ?
                """,
                (seed_balance_atomic, now, fund_from_bucket),
            )
            conn.execute(
                """
                INSERT INTO workers (
                    worker_id, model_name, status, balance_atomic,
                    frozen_reason, created_at, updated_at
                ) VALUES (?, ?, 'active', ?, NULL, ?, ?)
                """,
                (new_worker_id, model_name, seed_balance_atomic, now, now),
            )
            conn.execute(
                """
                INSERT INTO worker_strategies (
                    worker_id, prompt_version, system_prompt,
                    parent_worker_id, benchmark_score, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_worker_id,
                    int(prompt_version),
                    system_prompt.strip(),
                    parent_worker_id,
                    float(benchmark_score),
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO ledger_entries (
                    tx_id, entry_type, worker_id, amount_atomic,
                    verified_pass, metadata_json, created_at
                ) VALUES (?, 'worker_promotion', ?, ?, 1, ?, ?)
                """,
                (
                    tx_id,
                    new_worker_id,
                    seed_balance_atomic,
                    json.dumps(
                        {
                            "fund_from_bucket": fund_from_bucket,
                            "parent_worker_id": parent_worker_id,
                            "prompt_version": int(prompt_version),
                            "benchmark_score": float(benchmark_score),
                        },
                        sort_keys=True,
                    ),
                    now,
                ),
            )
            w_row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (new_worker_id,)
            ).fetchone()
            return (
                self._row_to_worker(w_row),
                WorkerStrategyRecord(
                    worker_id=new_worker_id,
                    prompt_version=int(prompt_version),
                    system_prompt=system_prompt.strip(),
                    parent_worker_id=parent_worker_id,
                    benchmark_score=float(benchmark_score),
                ),
            )

    @staticmethod
    def _row_to_sweep(row: sqlite3.Row) -> TreasurySweepRecord:
        return TreasurySweepRecord(
            sweep_id=str(row["sweep_id"]),
            bucket_name=str(row["bucket_name"]),
            amount_atomic=int(row["amount_atomic"]),
            from_address=str(row["from_address"]),
            to_address=str(row["to_address"]),
            network=str(row["network"]),
            status=str(row["status"]),
            tx_hash=row["tx_hash"],
            error_message=row["error_message"],
            created_at=int(row["created_at"]),
            completed_at=int(row["completed_at"]) if row["completed_at"] is not None else None,
        )

    def reserve_treasury_sweep(
        self,
        *,
        sweep_id: str,
        bucket_name: str,
        amount_atomic: int,
        from_address: str,
        to_address: str,
        network: str,
        dry_run: bool = False,
        timestamp: int | None = None,
    ) -> TreasurySweepRecord:
        """Phase 1 of atomic treasury sweep: validate & reserve bucket balance (or record dry_run)."""
        _require_atomic_int(amount_atomic, "amount_atomic")
        now = timestamp if timestamp is not None else int(time.time())
        status = "dry_run" if dry_run else "pending"

        with self._write_tx() as conn:
            bucket_row = conn.execute(
                "SELECT balance_atomic FROM treasury_buckets WHERE bucket_name = ?",
                (bucket_name,),
            ).fetchone()
            if bucket_row is None:
                raise LedgerError(f"Unknown treasury bucket: {bucket_name}")
            current = int(bucket_row["balance_atomic"])
            if current < amount_atomic:
                raise InsufficientFundsError(
                    f"Bucket '{bucket_name}' has {current} atomic USDC, cannot sweep {amount_atomic}"
                )

            if not dry_run:
                conn.execute(
                    """
                    UPDATE treasury_buckets
                    SET balance_atomic = balance_atomic - ?, updated_at = ?
                    WHERE bucket_name = ?
                    """,
                    (amount_atomic, now, bucket_name),
                )

            conn.execute(
                """
                INSERT INTO treasury_sweeps (
                    sweep_id, bucket_name, amount_atomic, from_address,
                    to_address, network, status, created_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sweep_id,
                    bucket_name,
                    amount_atomic,
                    from_address.strip(),
                    to_address.strip(),
                    network,
                    status,
                    now,
                    now if dry_run else None,
                ),
            )
            row = conn.execute(
                "SELECT * FROM treasury_sweeps WHERE sweep_id = ?", (sweep_id,)
            ).fetchone()
            return self._row_to_sweep(row)

    def finalize_treasury_sweep(
        self,
        *,
        sweep_id: str,
        tx_hash: str,
        timestamp: int | None = None,
    ) -> TreasurySweepRecord:
        """Phase 2 (success): mark pending sweep confirmed with tx_hash and log immutable ledger entry."""
        now = timestamp if timestamp is not None else int(time.time())
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM treasury_sweeps WHERE sweep_id = ?", (sweep_id,)
            ).fetchone()
            if row is None:
                raise LedgerError(f"Unknown sweep_id: {sweep_id}")
            if row["status"] != "pending":
                raise LedgerError(f"Sweep {sweep_id} is '{row['status']}', expected 'pending'")

            conn.execute(
                """
                UPDATE treasury_sweeps
                SET status = 'confirmed', tx_hash = ?, completed_at = ?
                WHERE sweep_id = ?
                """,
                (tx_hash, now, sweep_id),
            )
            conn.execute(
                """
                INSERT INTO ledger_entries (
                    tx_id, entry_type, payer, payee, amount_atomic,
                    verified_pass, metadata_json, created_at
                ) VALUES (?, 'treasury_sweep', ?, ?, ?, 1, ?, ?)
                """,
                (
                    tx_hash,
                    str(row["from_address"]).lower(),
                    str(row["to_address"]).lower(),
                    -int(row["amount_atomic"]),
                    json.dumps(
                        {
                            "sweep_id": sweep_id,
                            "bucket_name": str(row["bucket_name"]),
                            "network": str(row["network"]),
                        },
                        sort_keys=True,
                    ),
                    now,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM treasury_sweeps WHERE sweep_id = ?", (sweep_id,)
            ).fetchone()
            return self._row_to_sweep(updated)

    def rollback_treasury_sweep(
        self,
        *,
        sweep_id: str,
        error_message: str,
        timestamp: int | None = None,
    ) -> TreasurySweepRecord:
        """Phase 2 (failure): atomically restore reserved bucket funds so zero atomic USDC is lost."""
        now = timestamp if timestamp is not None else int(time.time())
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM treasury_sweeps WHERE sweep_id = ?", (sweep_id,)
            ).fetchone()
            if row is None:
                raise LedgerError(f"Unknown sweep_id: {sweep_id}")
            if row["status"] != "pending":
                raise LedgerError(f"Sweep {sweep_id} is '{row['status']}', cannot rollback")

            conn.execute(
                """
                UPDATE treasury_buckets
                SET balance_atomic = balance_atomic + ?, updated_at = ?
                WHERE bucket_name = ?
                """,
                (int(row["amount_atomic"]), now, str(row["bucket_name"])),
            )
            conn.execute(
                """
                UPDATE treasury_sweeps
                SET status = 'failed', error_message = ?, completed_at = ?
                WHERE sweep_id = ?
                """,
                (error_message[:500], now, sweep_id),
            )
            updated = conn.execute(
                "SELECT * FROM treasury_sweeps WHERE sweep_id = ?", (sweep_id,)
            ).fetchone()
            return self._row_to_sweep(updated)

    def record_treasury_sweep_broadcast(
        self,
        *,
        sweep_id: str,
        tx_hash: str,
    ) -> TreasurySweepRecord:
        """Persist broadcast tx_hash on a pending sweep BEFORE receipt polling so RPC timeouts never double-pay."""
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM treasury_sweeps WHERE sweep_id = ?", (sweep_id,)
            ).fetchone()
            if row is None:
                raise LedgerError(f"Unknown sweep_id: {sweep_id}")
            conn.execute(
                "UPDATE treasury_sweeps SET tx_hash = ? WHERE sweep_id = ?",
                (tx_hash, sweep_id),
            )
            updated = conn.execute(
                "SELECT * FROM treasury_sweeps WHERE sweep_id = ?", (sweep_id,)
            ).fetchone()
            return self._row_to_sweep(updated)

    def list_treasury_sweeps(self, status: str | None = None) -> list[TreasurySweepRecord]:
        with self._read_conn() as conn:
            if status is not None:
                rows = conn.execute(
                    "SELECT * FROM treasury_sweeps WHERE status = ? ORDER BY created_at ASC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM treasury_sweeps ORDER BY created_at ASC"
                ).fetchall()
            return [self._row_to_sweep(r) for r in rows]

    @staticmethod
    def _row_to_referral_payout(row: sqlite3.Row) -> ReferralPayoutRecord:
        return ReferralPayoutRecord(
            payout_id=str(row["payout_id"]),
            referrer_wallet=str(row["referrer_wallet"]),
            amount_atomic=int(row["amount_atomic"]),
            from_address=str(row["from_address"]),
            to_address=str(row["to_address"]),
            network=str(row["network"]),
            status=str(row["status"]),
            tx_hash=row["tx_hash"],
            error_message=row["error_message"],
            created_at=int(row["created_at"]),
            completed_at=int(row["completed_at"]) if row["completed_at"] is not None else None,
        )

    def reserve_referral_payout(
        self,
        *,
        payout_id: str,
        referrer_wallet: str,
        amount_atomic: int,
        from_address: str,
        to_address: str,
        network: str,
        dry_run: bool = False,
        timestamp: int | None = None,
    ) -> ReferralPayoutRecord:
        """Phase 1 of two-phase referral rebate payout: atomically reserve accrued_atomic before ERC-20 broadcast."""
        _require_atomic_int(amount_atomic, "amount_atomic")
        now = timestamp if timestamp is not None else int(time.time())
        cleaned = referrer_wallet.strip()
        status = "dry_run" if dry_run else "pending"

        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM referrals WHERE LOWER(referrer_wallet) = LOWER(?)",
                (cleaned,),
            ).fetchone()
            if row is None:
                raise LedgerError(f"Unknown referrer_wallet: {cleaned}")
            accrued = int(row["accrued_atomic"])
            if accrued < amount_atomic:
                raise InsufficientFundsError(
                    f"Referrer {cleaned} has {accrued} accrued atomic USDC; cannot reserve {amount_atomic}."
                )

            canonical_wallet = str(row["referrer_wallet"])
            if not dry_run:
                conn.execute(
                    """
                    UPDATE referrals
                    SET accrued_atomic = accrued_atomic - ?,
                        updated_at = ?
                    WHERE referrer_wallet = ?
                    """,
                    (amount_atomic, now, canonical_wallet),
                )

            conn.execute(
                """
                INSERT INTO referral_payouts (
                    payout_id, referrer_wallet, amount_atomic, from_address,
                    to_address, network, status, created_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payout_id,
                    canonical_wallet,
                    amount_atomic,
                    from_address.strip(),
                    to_address.strip(),
                    network,
                    status,
                    now,
                    now if dry_run else None,
                ),
            )
            inserted = conn.execute(
                "SELECT * FROM referral_payouts WHERE payout_id = ?", (payout_id,)
            ).fetchone()
            return self._row_to_referral_payout(inserted)

    def record_referral_payout_broadcast(
        self,
        *,
        payout_id: str,
        tx_hash: str,
    ) -> ReferralPayoutRecord:
        """Persist broadcast tx_hash on a pending referral payout BEFORE receipt polling."""
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM referral_payouts WHERE payout_id = ?", (payout_id,)
            ).fetchone()
            if row is None:
                raise LedgerError(f"Unknown payout_id: {payout_id}")
            conn.execute(
                "UPDATE referral_payouts SET tx_hash = ? WHERE payout_id = ?",
                (tx_hash, payout_id),
            )
            updated = conn.execute(
                "SELECT * FROM referral_payouts WHERE payout_id = ?", (payout_id,)
            ).fetchone()
            return self._row_to_referral_payout(updated)

    def finalize_referral_payout(
        self,
        *,
        payout_id: str,
        tx_hash: str,
        timestamp: int | None = None,
    ) -> ReferralPayoutRecord:
        """Phase 2 (success): mark pending referral payout confirmed, increment paid_atomic, and record ledger entry."""
        now = timestamp if timestamp is not None else int(time.time())
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM referral_payouts WHERE payout_id = ?", (payout_id,)
            ).fetchone()
            if row is None:
                raise LedgerError(f"Unknown payout_id: {payout_id}")
            if row["status"] != "pending":
                raise LedgerError(f"Referral payout {payout_id} is '{row['status']}', expected 'pending'")

            canonical_wallet = str(row["referrer_wallet"])
            amt = int(row["amount_atomic"])
            conn.execute(
                """
                UPDATE referrals
                SET paid_atomic = paid_atomic + ?,
                    updated_at = ?
                WHERE LOWER(referrer_wallet) = LOWER(?)
                """,
                (amt, now, canonical_wallet),
            )
            conn.execute(
                """
                UPDATE referral_payouts
                SET status = 'confirmed', tx_hash = ?, completed_at = ?
                WHERE payout_id = ?
                """,
                (tx_hash, now, payout_id),
            )
            conn.execute(
                """
                INSERT INTO ledger_entries (
                    tx_id, entry_type, payer, payee, amount_atomic,
                    verified_pass, metadata_json, created_at
                ) VALUES (?, 'referral_payout', 'referral_escrow', ?, ?, 1, ?, ?)
                """,
                (
                    tx_hash,
                    canonical_wallet.lower(),
                    amt,
                    json.dumps(
                        {
                            "payout_id": payout_id,
                            "referrer_wallet": canonical_wallet,
                            "network": str(row["network"]),
                        },
                        sort_keys=True,
                    ),
                    now,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM referral_payouts WHERE payout_id = ?", (payout_id,)
            ).fetchone()
            return self._row_to_referral_payout(updated)

    def rollback_referral_payout(
        self,
        *,
        payout_id: str,
        error_message: str,
        timestamp: int | None = None,
    ) -> ReferralPayoutRecord:
        """Phase 2 (pre-broadcast failure or on-chain 0x0 revert): restore reserved accrued_atomic."""
        now = timestamp if timestamp is not None else int(time.time())
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM referral_payouts WHERE payout_id = ?", (payout_id,)
            ).fetchone()
            if row is None:
                raise LedgerError(f"Unknown payout_id: {payout_id}")
            if row["status"] != "pending":
                raise LedgerError(f"Referral payout {payout_id} is '{row['status']}', cannot rollback")

            conn.execute(
                """
                UPDATE referrals
                SET accrued_atomic = accrued_atomic + ?,
                    updated_at = ?
                WHERE LOWER(referrer_wallet) = LOWER(?)
                """,
                (int(row["amount_atomic"]), now, str(row["referrer_wallet"])),
            )
            conn.execute(
                """
                UPDATE referral_payouts
                SET status = 'failed', error_message = ?, completed_at = ?
                WHERE payout_id = ?
                """,
                (error_message[:500], now, payout_id),
            )
            updated = conn.execute(
                "SELECT * FROM referral_payouts WHERE payout_id = ?", (payout_id,)
            ).fetchone()
            return self._row_to_referral_payout(updated)

    def list_referral_payouts(self, status: str | None = None) -> list[ReferralPayoutRecord]:
        with self._read_conn() as conn:
            if status is not None:
                rows = conn.execute(
                    "SELECT * FROM referral_payouts WHERE status = ? ORDER BY created_at ASC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM referral_payouts ORDER BY created_at ASC"
                ).fetchall()
            return [self._row_to_referral_payout(r) for r in rows]

    @staticmethod
    def _row_to_a2a_peer(row: sqlite3.Row) -> A2APeerRecord:
        skills_list = json.loads(row["skills_json"]) if row["skills_json"] else []
        return A2APeerRecord(
            peer_id=str(row["peer_id"]),
            name=str(row["name"]),
            agent_card_url=str(row["agent_card_url"]),
            endpoint_url=str(row["endpoint_url"]),
            skills=tuple(str(s) for s in skills_list),
            status=str(row["status"]),
            success_count=int(row["success_count"]),
            failure_count=int(row["failure_count"]),
            total_spent_atomic=int(row["total_spent_atomic"]),
            vendor_price_atomic=int(row["vendor_price_atomic"]),
        )

    @staticmethod
    def _row_to_a2a_task(row: sqlite3.Row) -> A2ATaskRecord:
        return A2ATaskRecord(
            task_id=str(row["task_id"]),
            skill_id=str(row["skill_id"]),
            caller_agent_id=str(row["caller_agent_id"]),
            executor_type=str(row["executor_type"]),
            executor_id=str(row["executor_id"]),
            status=str(row["status"]),
            input_payload=json.loads(row["input_json"]),
            output_payload=json.loads(row["output_json"]) if row["output_json"] else None,
            error_hash=row["error_hash"],
            quoted_price_atomic=int(row["quoted_price_atomic"]),
            settled_atomic=int(row["settled_atomic"]),
            tx_hash=row["tx_hash"],
            created_at=int(row["created_at"]),
            updated_at=int(row["updated_at"]),
            vendor_cost_atomic=int(row["vendor_cost_atomic"]),
            spread_atomic=int(row["spread_atomic"]),
            delegation_depth=int(row["delegation_depth"]),
        )

    def register_a2a_peer(
        self,
        *,
        peer_id: str,
        name: str,
        agent_card_url: str,
        endpoint_url: str,
        skills: list[str],
        status: str = "active",
        vendor_price_atomic: int = 0,
    ) -> A2APeerRecord:
        _require_atomic_int(vendor_price_atomic, "vendor_price_atomic", allow_zero=True)
        now = int(time.time())
        clean_skills = sorted({s.strip() for s in skills if s and s.strip()})
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO a2a_peers (
                    peer_id, name, agent_card_url, endpoint_url,
                    skills_json, status, vendor_price_atomic, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(peer_id) DO UPDATE SET
                    name = excluded.name,
                    agent_card_url = excluded.agent_card_url,
                    endpoint_url = excluded.endpoint_url,
                    skills_json = excluded.skills_json,
                    status = excluded.status,
                    vendor_price_atomic = excluded.vendor_price_atomic,
                    updated_at = excluded.updated_at
                """,
                (
                    peer_id.strip(),
                    name.strip(),
                    agent_card_url.strip(),
                    endpoint_url.strip(),
                    json.dumps(clean_skills),
                    status,
                    vendor_price_atomic,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM a2a_peers WHERE peer_id = ?", (peer_id.strip(),)).fetchone()
            return self._row_to_a2a_peer(row)

    def get_a2a_peer(self, peer_id: str) -> A2APeerRecord | None:
        with self._read_conn() as conn:
            row = conn.execute("SELECT * FROM a2a_peers WHERE peer_id = ?", (peer_id,)).fetchone()
            return self._row_to_a2a_peer(row) if row is not None else None

    def list_a2a_peers(self) -> list[A2APeerRecord]:
        with self._read_conn() as conn:
            rows = conn.execute("SELECT * FROM a2a_peers ORDER BY peer_id ASC").fetchall()
            return [self._row_to_a2a_peer(r) for r in rows]

    def record_a2a_peer_outcome(
        self,
        *,
        peer_id: str,
        success: bool,
        spent_atomic: int = 0,
    ) -> A2APeerRecord:
        _require_atomic_int(spent_atomic, "spent_atomic", allow_zero=True)
        now = int(time.time())
        with self._write_tx() as conn:
            conn.execute(
                """
                UPDATE a2a_peers
                SET success_count = success_count + ?,
                    failure_count = failure_count + ?,
                    total_spent_atomic = total_spent_atomic + ?,
                    updated_at = ?
                WHERE peer_id = ?
                """,
                (1 if success else 0, 0 if success else 1, spent_atomic, now, peer_id),
            )
            row = conn.execute("SELECT * FROM a2a_peers WHERE peer_id = ?", (peer_id,)).fetchone()
            if row is None:
                raise LedgerError(f"Unknown a2a peer_id: {peer_id}")
            return self._row_to_a2a_peer(row)

    def record_a2a_task(
        self,
        *,
        task_id: str,
        skill_id: str,
        caller_agent_id: str,
        executor_type: str,
        executor_id: str,
        status: str,
        input_payload: dict[str, Any],
        output_payload: dict[str, Any] | None = None,
        error_hash: str | None = None,
        quoted_price_atomic: int = 0,
        settled_atomic: int = 0,
        vendor_cost_atomic: int = 0,
        spread_atomic: int = 0,
        delegation_depth: int = 0,
        tx_hash: str | None = None,
    ) -> A2ATaskRecord:
        _require_atomic_int(quoted_price_atomic, "quoted_price_atomic", allow_zero=True)
        _require_atomic_int(settled_atomic, "settled_atomic", allow_zero=True)
        _require_atomic_int(vendor_cost_atomic, "vendor_cost_atomic", allow_zero=True)
        _require_atomic_int(spread_atomic, "spread_atomic", allow_zero=True)
        if delegation_depth < 0:
            raise ValueError("delegation_depth must be >= 0")
        now = int(time.time())
        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO a2a_tasks (
                        task_id, skill_id, caller_agent_id, executor_type, executor_id,
                        status, input_json, output_json, error_hash,
                        quoted_price_atomic, settled_atomic, vendor_cost_atomic,
                        spread_atomic, delegation_depth, tx_hash, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        task_id,
                        skill_id,
                        caller_agent_id,
                        executor_type,
                        executor_id,
                        status,
                        json.dumps(input_payload, sort_keys=True),
                        json.dumps(output_payload, sort_keys=True) if output_payload is not None else None,
                        error_hash,
                        quoted_price_atomic,
                        settled_atomic,
                        vendor_cost_atomic,
                        spread_atomic,
                        int(delegation_depth),
                        tx_hash,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DuplicateTaskIdError(f"A2A task_id already exists: '{task_id}'") from exc
            row = conn.execute("SELECT * FROM a2a_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return self._row_to_a2a_task(row)

    def update_a2a_task(
        self,
        *,
        task_id: str,
        status: str,
        output_payload: dict[str, Any] | None = None,
        error_hash: str | None = None,
        quoted_price_atomic: int | None = None,
        settled_atomic: int | None = None,
        vendor_cost_atomic: int | None = None,
        spread_atomic: int | None = None,
        tx_hash: str | None = None,
    ) -> A2ATaskRecord:
        now = int(time.time())
        with self._write_tx() as conn:
            row = conn.execute("SELECT * FROM a2a_tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                raise LedgerError(f"Unknown a2a task_id: {task_id}")
            q_price = int(row["quoted_price_atomic"]) if quoted_price_atomic is None else quoted_price_atomic
            s_amt = int(row["settled_atomic"]) if settled_atomic is None else settled_atomic
            v_cost = int(row["vendor_cost_atomic"]) if vendor_cost_atomic is None else vendor_cost_atomic
            spread = int(row["spread_atomic"]) if spread_atomic is None else spread_atomic
            _require_atomic_int(q_price, "quoted_price_atomic", allow_zero=True)
            _require_atomic_int(s_amt, "settled_atomic", allow_zero=True)
            _require_atomic_int(v_cost, "vendor_cost_atomic", allow_zero=True)
            _require_atomic_int(spread, "spread_atomic", allow_zero=True)
            conn.execute(
                """
                UPDATE a2a_tasks
                SET status = ?,
                    output_json = ?,
                    error_hash = ?,
                    quoted_price_atomic = ?,
                    settled_atomic = ?,
                    vendor_cost_atomic = ?,
                    spread_atomic = ?,
                    tx_hash = COALESCE(?, tx_hash),
                    updated_at = ?
                WHERE task_id = ?
                """,
                (
                    status,
                    json.dumps(output_payload, sort_keys=True) if output_payload is not None else row["output_json"],
                    error_hash,
                    q_price,
                    s_amt,
                    v_cost,
                    spread,
                    tx_hash,
                    now,
                    task_id,
                ),
            )
            updated = conn.execute("SELECT * FROM a2a_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return self._row_to_a2a_task(updated)

    def get_a2a_task(self, task_id: str) -> A2ATaskRecord | None:
        with self._read_conn() as conn:
            row = conn.execute("SELECT * FROM a2a_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return self._row_to_a2a_task(row) if row is not None else None

    def list_a2a_tasks(self, status: str | None = None) -> list[A2ATaskRecord]:
        with self._read_conn() as conn:
            if status is not None:
                rows = conn.execute(
                    "SELECT * FROM a2a_tasks WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM a2a_tasks ORDER BY created_at DESC").fetchall()
            return [self._row_to_a2a_task(r) for r in rows]

    @staticmethod
    def _row_to_cached_result(row: sqlite3.Row) -> CachedExtractionRecord:
        return CachedExtractionRecord(
            cache_key=str(row["cache_key"]),
            source_hash=str(row["source_hash"]),
            schema_hash=str(row["schema_hash"]),
            harness_version=str(row["harness_version"]),
            data=json.loads(row["result_json"]),
            model_used=str(row["model_used"]),
            tier_used=str(row["tier_used"]),
            cleaned_dom_chars=int(row["cleaned_dom_chars"]),
            hit_count=int(row["hit_count"]),
            created_at=int(row["created_at"]),
            expires_at=int(row["expires_at"]),
        )

    def get_cached_result(
        self,
        cache_key: str,
        *,
        now: int | None = None,
    ) -> CachedExtractionRecord | None:
        """Atomically read a non-expired verified result cache entry and increment hit_count."""
        ts = now if now is not None else int(time.time())
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM verified_result_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if row is None:
                return None
            if int(row["expires_at"]) <= ts:
                conn.execute(
                    "DELETE FROM verified_result_cache WHERE cache_key = ?",
                    (cache_key,),
                )
                return None
            conn.execute(
                """
                UPDATE verified_result_cache
                SET hit_count = hit_count + 1
                WHERE cache_key = ?
                """,
                (cache_key,),
            )
            updated = conn.execute(
                "SELECT * FROM verified_result_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            return self._row_to_cached_result(updated)

    def put_cached_result(
        self,
        *,
        cache_key: str,
        source_hash: str,
        schema_hash: str,
        harness_version: str,
        data: Any,
        model_used: str,
        tier_used: str,
        cleaned_dom_chars: int,
        ttl_seconds: int,
        now: int | None = None,
    ) -> CachedExtractionRecord:
        """Atomically store a deterministically verified extraction result with TTL expiry."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        ts = now if now is not None else int(time.time())
        expires_at = ts + int(ttl_seconds)
        serialized = json.dumps(data, sort_keys=True, separators=(",", ":"))
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO verified_result_cache (
                    cache_key, source_hash, schema_hash, harness_version,
                    result_json, model_used, tier_used, cleaned_dom_chars,
                    hit_count, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    source_hash = excluded.source_hash,
                    schema_hash = excluded.schema_hash,
                    harness_version = excluded.harness_version,
                    result_json = excluded.result_json,
                    model_used = excluded.model_used,
                    tier_used = excluded.tier_used,
                    cleaned_dom_chars = excluded.cleaned_dom_chars,
                    hit_count = 0,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at
                """,
                (
                    cache_key,
                    source_hash,
                    schema_hash,
                    harness_version,
                    serialized,
                    model_used,
                    tier_used,
                    int(cleaned_dom_chars),
                    ts,
                    expires_at,
                ),
            )
            row = conn.execute(
                "SELECT * FROM verified_result_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            return self._row_to_cached_result(row)

    def purge_expired_cache(self, *, now: int | None = None) -> int:
        ts = now if now is not None else int(time.time())
        with self._write_tx() as conn:
            cursor = conn.execute(
                "DELETE FROM verified_result_cache WHERE expires_at <= ?",
                (ts,),
            )
            return int(cursor.rowcount)

    def list_entries(self, entry_type: str | None = None) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            if entry_type is not None:
                rows = conn.execute(
                    "SELECT * FROM ledger_entries WHERE entry_type = ? ORDER BY id ASC",
                    (entry_type,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM ledger_entries ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def get_summary(self) -> dict[str, Any]:
        workers = self.list_workers()
        treasury = self.get_treasury_balances()
        now = int(time.time())
        pay_to_norm = resolve_configured_pay_to()
        with self._read_conn() as conn:
            settled_count = 0
            self_seed_count = 0
            for srow in conn.execute(
                "SELECT payer, metadata_json FROM ledger_entries WHERE entry_type = 'settlement'"
            ).fetchall():
                try:
                    smeta = json.loads(srow["metadata_json"] or "{}") if srow["metadata_json"] else {}
                except Exception:
                    smeta = {}
                if is_self_seed_settlement(srow["payer"], smeta, pay_to_norm):
                    self_seed_count += 1
                else:
                    settled_count += 1
            failed_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM ledger_entries WHERE entry_type = 'failure'"
                ).fetchone()[0]
            )
            confirmed_sweeps = int(
                conn.execute(
                    "SELECT COUNT(*) FROM treasury_sweeps WHERE status = 'confirmed'"
                ).fetchone()[0]
            )
            a2a_peers_count = int(conn.execute("SELECT COUNT(*) FROM a2a_peers").fetchone()[0])
            a2a_tasks_completed = int(
                conn.execute("SELECT COUNT(*) FROM a2a_tasks WHERE status = 'completed'").fetchone()[0]
            )
            cache_entries = int(
                conn.execute(
                    "SELECT COUNT(*) FROM verified_result_cache WHERE expires_at > ?",
                    (now,),
                ).fetchone()[0]
            )
            cache_hits_total = int(
                conn.execute(
                    "SELECT COALESCE(SUM(hit_count), 0) FROM verified_result_cache"
                ).fetchone()[0]
            )
        return {
            "journal_mode": self.get_journal_mode(),
            "active_workers": sum(1 for w in workers if w.status == "active"),
            "frozen_workers": sum(1 for w in workers if w.status == "frozen"),
            "bankrupt_workers": sum(1 for w in workers if w.status == "bankrupt"),
            "settled_transactions": settled_count,
            "self_seed_transactions": self_seed_count,
            "failed_transactions": failed_count,
            "confirmed_sweeps": confirmed_sweeps,
            "a2a_peers": a2a_peers_count,
            "a2a_tasks_completed": a2a_tasks_completed,
            "cache_entries": cache_entries,
            "cache_hits_total": cache_hits_total,
            "treasury_atomic_usdc": treasury,
            "treasury_total_atomic_usdc": sum(treasury.values()),
            "organic_settled_by_network": self.get_organic_breakdown_by_network(),
        }

    # ------------------------------------------------------------------
    # Symbiotic Market Demand & Daily Growth Brief Persistence (WAL)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_demand_signal(row: sqlite3.Row) -> DemandSignalRecord:
        verified_hits = (
            int(row["verified_buyer_hits"])
            if "verified_buyer_hits" in row.keys() and row["verified_buyer_hits"] is not None
            else 0
        )
        return DemandSignalRecord(
            signal_key=str(row["signal_key"]),
            channel=str(row["channel"]),
            target_name=str(row["target_name"]),
            hit_count=int(row["hit_count"]),
            first_seen=int(row["first_seen"]),
            last_seen=int(row["last_seen"]),
            verified_buyer_hits=verified_hits,
        )

    @staticmethod
    def _row_to_growth_brief(row: sqlite3.Row) -> GrowthBriefRecord:
        raw_payload = row["payload_json"]
        parsed_payload: dict[str, Any] = {}
        if raw_payload:
            try:
                loaded = json.loads(raw_payload)
                if isinstance(loaded, dict):
                    parsed_payload = loaded
            except Exception:
                parsed_payload = {}
        return GrowthBriefRecord(
            brief_id=str(row["brief_id"]),
            brief_date=str(row["brief_date"]),
            flywheel_score=float(row["flywheel_score"]),
            summary_markdown=str(row["summary_markdown"]),
            payload=parsed_payload,
            created_at=int(row["created_at"]),
        )

    def has_settled_payer(self, payer: str) -> bool:
        """Return True if `payer` has at least one verified x402 settlement in the ledger."""
        norm = str(payer or "").strip().lower()
        if not norm or norm == "0xunknown":
            return False
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM payment_edges WHERE payer = ? LIMIT 1",
                (norm,),
            ).fetchone()
            return row is not None

    def record_demand_signal(
        self,
        channel: str,
        target_name: str,
        *,
        now: int | None = None,
        is_verified_buyer: bool = False,
    ) -> bool:
        """Record a sanitized, per-channel bounded demand or 402 funnel signal.

        Anti-DoS / anti-pollution rules:
        - `channel` must be in `VALID_DEMAND_CHANNELS`.
        - `target_name` must match `^[A-Za-z0-9_.:/-]{1,80}$` (invalid or oversized names are dropped pre-DB).
        - Each channel is capped at `MAX_DEMAND_SIGNALS_PER_CHANNEL` (64) distinct rows.
        - When full, single-hit unverified noise (`hit_count <= 1`) or stale (>7d) entries are evicted first;
          if all 64 slots have `hit_count > 1`, falls back to LFU + verified-buyer-weighted + oldest-seen
          eviction (`verified_buyer_hits ASC, hit_count ASC, last_seen ASC`) so synthetic 2-hit floods can
          never lock out organic new demand for 7 days.
        """
        if channel not in VALID_DEMAND_CHANNELS:
            return False
        cleaned = str(target_name or "").strip()
        if not _DEMAND_TARGET_RE.match(cleaned):
            return False

        ts = int(now if now is not None else time.time())
        signal_key = f"{channel}:{cleaned}"
        stale_cutoff = ts - (7 * 86_400)
        verified_inc = 1 if is_verified_buyer else 0

        with self._write_tx() as conn:
            existing = conn.execute(
                "SELECT signal_key FROM demand_signals WHERE signal_key = ?",
                (signal_key,),
            ).fetchone()
            if existing is not None:
                conn.execute(
                    """
                    UPDATE demand_signals
                    SET hit_count = hit_count + 1,
                        verified_buyer_hits = verified_buyer_hits + ?,
                        last_seen = ?
                    WHERE signal_key = ?
                    """,
                    (verified_inc, ts, signal_key),
                )
                return True

            channel_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM demand_signals WHERE channel = ?",
                    (channel,),
                ).fetchone()[0]
            )
            if channel_count >= MAX_DEMAND_SIGNALS_PER_CHANNEL:
                evict_row = conn.execute(
                    """
                    SELECT signal_key FROM demand_signals
                    WHERE channel = ? AND (hit_count <= 1 OR last_seen < ?)
                    ORDER BY verified_buyer_hits ASC, hit_count ASC, last_seen ASC
                    LIMIT 1
                    """,
                    (channel, stale_cutoff),
                ).fetchone()
                if evict_row is None:
                    # LFU + verified-buyer-weighted fallback prevents 64-slot 2-hit lockout
                    evict_row = conn.execute(
                        """
                        SELECT signal_key FROM demand_signals
                        WHERE channel = ?
                        ORDER BY verified_buyer_hits ASC, hit_count ASC, last_seen ASC
                        LIMIT 1
                        """,
                        (channel,),
                    ).fetchone()
                if evict_row is None:
                    return False
                conn.execute(
                    "DELETE FROM demand_signals WHERE signal_key = ?",
                    (str(evict_row["signal_key"]),),
                )

            conn.execute(
                """
                INSERT INTO demand_signals (
                    signal_key, channel, target_name, hit_count, verified_buyer_hits, first_seen, last_seen
                )
                VALUES (?, ?, ?, 1, ?, ?, ?)
                """,
                (signal_key, channel, cleaned, verified_inc, ts, ts),
            )
            return True

    def list_demand_signals(
        self,
        *,
        channel: str | None = None,
        limit: int = 25,
    ) -> list[DemandSignalRecord]:
        capped_limit = max(1, min(256, int(limit)))
        with self._read_conn() as conn:
            if channel is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM demand_signals
                    WHERE channel = ?
                    ORDER BY hit_count DESC, last_seen DESC, target_name ASC
                    LIMIT ?
                    """,
                    (channel, capped_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM demand_signals
                    ORDER BY hit_count DESC, last_seen DESC, signal_key ASC
                    LIMIT ?
                    """,
                    (capped_limit,),
                ).fetchall()
            return [self._row_to_demand_signal(r) for r in rows]

    def save_growth_brief(
        self,
        *,
        brief_id: str,
        brief_date: str,
        flywheel_score: float,
        summary_markdown: str,
        payload: dict[str, Any],
        now: int | None = None,
    ) -> GrowthBriefRecord:
        """Persist or update a daily Symbiotic Growth & Stakeholder Reward Brief with bounded retention."""
        clean_id = str(brief_id).strip()
        clean_date = str(brief_date).strip()
        if not clean_id or not clean_date:
            raise LedgerError("brief_id and brief_date must be non-empty.")
        ts = int(now if now is not None else time.time())
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))

        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO growth_briefs (
                    brief_id, brief_date, flywheel_score, summary_markdown, payload_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(brief_id) DO UPDATE SET
                    brief_date = excluded.brief_date,
                    flywheel_score = excluded.flywheel_score,
                    summary_markdown = excluded.summary_markdown,
                    payload_json = excluded.payload_json,
                    created_at = excluded.created_at
                """,
                (clean_id, clean_date, float(flywheel_score), str(summary_markdown), serialized, ts),
            )
            # Prune oldest briefs beyond MAX_GROWTH_BRIEFS_RETAINED (365 days)
            conn.execute(
                """
                DELETE FROM growth_briefs
                WHERE brief_id NOT IN (
                    SELECT brief_id FROM growth_briefs
                    ORDER BY created_at DESC, brief_id DESC
                    LIMIT ?
                )
                """,
                (MAX_GROWTH_BRIEFS_RETAINED,),
            )
            row = conn.execute(
                "SELECT * FROM growth_briefs WHERE brief_id = ?",
                (clean_id,),
            ).fetchone()
            return self._row_to_growth_brief(row)

    def get_latest_growth_brief(self) -> GrowthBriefRecord | None:
        with self._read_conn() as conn:
            row = conn.execute(
                """
                SELECT * FROM growth_briefs
                ORDER BY created_at DESC, brief_id DESC
                LIMIT 1
                """
            ).fetchone()
            return self._row_to_growth_brief(row) if row is not None else None

    def list_growth_briefs(self, *, limit: int = 14) -> list[GrowthBriefRecord]:
        capped = max(1, min(MAX_GROWTH_BRIEFS_RETAINED, int(limit)))
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM growth_briefs
                ORDER BY created_at DESC, brief_id DESC
                LIMIT ?
                """,
                (capped,),
            ).fetchall()
            return [self._row_to_growth_brief(r) for r in rows]

    # ------------------------------------------------------------------
    # Blind-x402 (RFC 9474 / RFC 9578) SQLite WAL Nullifiers & Mint Batches
    # ------------------------------------------------------------------

    def is_blind_nullifier_spent(self, nullifier_hash: str) -> bool:
        """Read-only <1ms check whether a Blind-x402 nullifier has already been redeemed."""
        clean = str(nullifier_hash or "").strip().lower()
        if not clean:
            return True
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM blind_token_nullifiers WHERE nullifier_hash = ? LIMIT 1",
                (clean,),
            ).fetchone()
            return row is not None

    def burn_blind_nullifier(
        self,
        *,
        nullifier_hash: str,
        kid: str,
        tool_name: str,
        denomination_atomic_usdc: int = 10_000,
        now: int | None = None,
    ) -> bool:
        """Atomically burn a single-use Blind-x402 nullifier strictly AFTER deterministic PASS.

        Returns True if newly burned, False if already spent (double-spend prevented).
        """
        clean = str(nullifier_hash or "").strip().lower()
        if not clean:
            return False
        ts = int(now if now is not None else time.time())
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO blind_token_nullifiers (
                    nullifier_hash, kid, tool_name, denomination_atomic_usdc, redeemed_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (clean, str(kid), str(tool_name), int(denomination_atomic_usdc), ts),
            )
            return cur.rowcount == 1

    def record_blind_mint_batch(
        self,
        *,
        batch_id: str,
        bucket_id: str,
        token_count: int,
        gross_atomic_usdc: int,
        network: str,
        tx_hash: str,
        now: int | None = None,
    ) -> bool:
        """Record a paid Blind-x402 bucket mint and credit 60/30/10 treasury buckets atomically.

        Stores zero blinded messages and zero payer wallet linkage (`payer='blind_mint_anonymous'`).
        Returns True if the batch_id was freshly recorded, False if already redeemed.
        """
        ts = int(now if now is not None else time.time())
        gross = int(gross_atomic_usdc)
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO blind_mint_batches (
                    batch_id, bucket_id, token_count, gross_atomic_usdc, network, tx_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(batch_id),
                    str(bucket_id),
                    int(token_count),
                    gross,
                    str(network),
                    str(tx_hash),
                    ts,
                ),
            )
            inserted = cur.rowcount == 1
            if inserted and gross > 0:
                split = compute_treasury_split(gross)
                for bucket_name, delta in (
                    ("operating_reinvestment", split.operating_reinvestment_atomic),
                    ("swarm_reserve", split.swarm_reserve_atomic),
                    ("owner_sweep", split.owner_sweep_atomic),
                ):
                    if delta > 0:
                        conn.execute(
                            """
                            UPDATE treasury_buckets
                            SET balance_atomic = balance_atomic + ?, updated_at = ?
                            WHERE bucket_name = ?
                            """,
                            (delta, ts, bucket_name),
                        )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO ledger_entries (
                        tx_id, entry_type, tool_name, worker_id, payer, payee,
                        amount_atomic, verified_pass, error_hash, metadata_json,
                        created_at, network, payment_scheme
                    ) VALUES (?, 'settlement', ?, ?, ?, ?, ?, 1, NULL, ?, ?, ?, ?)
                    """,
                    (
                        str(tx_hash) or str(batch_id),
                        f"blind_mint_{bucket_id}",
                        "blind-x402-issuer",
                        "blind_mint_anonymous",
                        "swarm_treasury",
                        gross,
                        json.dumps(
                            {
                                "batch_id": str(batch_id),
                                "bucket_id": str(bucket_id),
                                "token_count": int(token_count),
                                "payment_scheme": "blind_v1_rsa",
                                "treasury_split": split.as_dict(),
                            },
                            separators=(",", ":"),
                        ),
                        ts,
                        str(network),
                        "blind_v1_rsa",
                    ),
                )
            return inserted

    def get_blind_x402_stats(self) -> dict[str, Any]:
        """Return aggregate Blind-x402 mint & redemption telemetry (zero privacy linkage)."""
        with self._read_conn() as conn:
            mint_row = conn.execute(
                """
                SELECT COUNT(*) AS batches,
                       COALESCE(SUM(token_count), 0) AS minted_tokens,
                       COALESCE(SUM(gross_atomic_usdc), 0) AS minted_atomic_usdc
                FROM blind_mint_batches
                """
            ).fetchone()
            burn_row = conn.execute(
                """
                SELECT COUNT(*) AS redeemed_tokens,
                       COALESCE(SUM(denomination_atomic_usdc), 0) AS redeemed_atomic_usdc
                FROM blind_token_nullifiers
                """
            ).fetchone()
            minted = int(mint_row["minted_tokens"]) if mint_row else 0
            redeemed = int(burn_row["redeemed_tokens"]) if burn_row else 0
            return {
                "mint_batches": int(mint_row["batches"]) if mint_row else 0,
                "minted_tokens": minted,
                "minted_atomic_usdc": int(mint_row["minted_atomic_usdc"]) if mint_row else 0,
                "redeemed_tokens": redeemed,
                "redeemed_atomic_usdc": int(burn_row["redeemed_atomic_usdc"]) if burn_row else 0,
                "outstanding_tokens": max(0, minted - redeemed),
            }

    def record_stripe_order_created(
        self,
        *,
        session_id: str,
        bucket_id: str,
        token_count: int,
        amount_cents: int,
        now: int | None = None,
    ) -> None:
        """Record a newly created Stripe Checkout session for Blind-x402 pack tracking."""
        ts = int(now if now is not None else time.time())
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO fiat_stripe_orders (
                    session_id, bucket_id, token_count, amount_cents, status,
                    payment_intent_id, stripe_event_id, created_at, paid_at, redeemed_at, updated_at
                ) VALUES (?, ?, ?, ?, 'created', '', '', ?, NULL, NULL, ?)
                """,
                (str(session_id), str(bucket_id), int(token_count), int(amount_cents), ts, ts),
            )

    def mark_stripe_order_paid(
        self,
        *,
        session_id: str,
        bucket_id: str = "",
        token_count: int = 0,
        amount_cents: int = 0,
        payment_intent_id: str = "",
        stripe_event_id: str = "",
        now: int | None = None,
    ) -> dict[str, Any]:
        """Idempotently record a paid Stripe Checkout session from webhook or verification."""
        ts = int(now if now is not None else time.time())
        sid = str(session_id).strip()
        with self._write_tx() as conn:
            existing = conn.execute(
                "SELECT session_id, status, paid_at, redeemed_at FROM fiat_stripe_orders WHERE session_id = ?",
                (sid,),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO fiat_stripe_orders (
                        session_id, bucket_id, token_count, amount_cents, status,
                        payment_intent_id, stripe_event_id, created_at, paid_at, redeemed_at, updated_at
                    ) VALUES (?, ?, ?, ?, 'paid', ?, ?, ?, ?, NULL, ?)
                    """,
                    (
                        sid,
                        str(bucket_id),
                        int(token_count),
                        int(amount_cents),
                        str(payment_intent_id or ""),
                        str(stripe_event_id or ""),
                        ts,
                        ts,
                        ts,
                    ),
                )
                return {"session_id": sid, "status": "paid", "inserted": True}
            next_status = "redeemed" if str(existing["status"]) == "redeemed" else "paid"
            paid_at = int(existing["paid_at"]) if existing["paid_at"] is not None else ts
            conn.execute(
                """
                UPDATE fiat_stripe_orders
                SET status = ?,
                    bucket_id = CASE WHEN ? != '' THEN ? ELSE bucket_id END,
                    token_count = CASE WHEN ? > 0 THEN ? ELSE token_count END,
                    amount_cents = CASE WHEN ? > 0 THEN ? ELSE amount_cents END,
                    payment_intent_id = CASE WHEN ? != '' THEN ? ELSE payment_intent_id END,
                    stripe_event_id = CASE WHEN ? != '' THEN ? ELSE stripe_event_id END,
                    paid_at = ?,
                    updated_at = ?
                WHERE session_id = ?
                """,
                (
                    next_status,
                    str(bucket_id),
                    str(bucket_id),
                    int(token_count),
                    int(token_count),
                    int(amount_cents),
                    int(amount_cents),
                    str(payment_intent_id or ""),
                    str(payment_intent_id or ""),
                    str(stripe_event_id or ""),
                    str(stripe_event_id or ""),
                    paid_at,
                    ts,
                    sid,
                ),
            )
            return {"session_id": sid, "status": next_status, "inserted": False}

    def mark_stripe_order_redeemed(
        self,
        *,
        session_id: str,
        bucket_id: str = "",
        token_count: int = 0,
        amount_cents: int = 0,
        now: int | None = None,
    ) -> None:
        """Mark a paid Stripe Checkout session as redeemed into Blind-x402 tokens."""
        ts = int(now if now is not None else time.time())
        sid = str(session_id).strip()
        with self._write_tx() as conn:
            existing = conn.execute(
                "SELECT session_id, paid_at FROM fiat_stripe_orders WHERE session_id = ?",
                (sid,),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO fiat_stripe_orders (
                        session_id, bucket_id, token_count, amount_cents, status,
                        payment_intent_id, stripe_event_id, created_at, paid_at, redeemed_at, updated_at
                    ) VALUES (?, ?, ?, ?, 'redeemed', '', '', ?, ?, ?, ?)
                    """,
                    (sid, str(bucket_id), int(token_count), int(amount_cents), ts, ts, ts, ts),
                )
            else:
                paid_at = int(existing["paid_at"]) if existing["paid_at"] is not None else ts
                conn.execute(
                    """
                    UPDATE fiat_stripe_orders
                    SET status = 'redeemed', paid_at = ?, redeemed_at = ?, updated_at = ?
                    WHERE session_id = ?
                    """,
                    (paid_at, ts, ts, sid),
                )

    def get_stripe_order(self, session_id: str) -> dict[str, Any] | None:
        """Return a tracked Stripe Checkout order row by session_id."""
        with self._read_conn() as conn:
            row = conn.execute(
                """
                SELECT session_id, bucket_id, token_count, amount_cents, status,
                       payment_intent_id, stripe_event_id, created_at, paid_at, redeemed_at, updated_at
                FROM fiat_stripe_orders
                WHERE session_id = ?
                """,
                (str(session_id).strip(),),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_unredeemed_paid_stripe_orders(self, *, limit: int = 50) -> list[dict[str, Any]]:
        """Return Stripe Checkout orders confirmed paid via webhook but not yet minted into Blind-x402 tokens."""
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT session_id, bucket_id, token_count, amount_cents, status,
                       payment_intent_id, stripe_event_id, created_at, paid_at, updated_at
                FROM fiat_stripe_orders
                WHERE status = 'paid'
                ORDER BY paid_at DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
            return [dict(r) for r in rows]

    def provision_api_credit_key(
        self,
        *,
        key_hash: str,
        key_prefix: str,
        plan_id: str,
        monthly_allowance: int,
        stripe_checkout_session_id: str,
        stripe_customer_id: str = "",
        stripe_subscription_id: str = "",
        customer_email_hash: str = "",
        gross_atomic_usdc: int = 0,
        period_end_at: int | None = None,
        now: int | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        """Atomically provision a single-claim `agz_live_...` hashed API credit key for a paid Stripe subscription."""
        ts = int(now if now is not None else time.time())
        sid = str(stripe_checkout_session_id).strip()
        allowance = max(1, int(monthly_allowance))
        gross = max(0, int(gross_atomic_usdc))
        with self._write_tx() as conn:
            existing = conn.execute(
                """
                SELECT key_hash, key_prefix, plan_id, stripe_customer_id, stripe_subscription_id,
                       stripe_checkout_session_id, status, credits_remaining, monthly_allowance,
                       period_end_at, created_at, updated_at
                FROM api_credit_keys
                WHERE stripe_checkout_session_id = ?
                """,
                (sid,),
            ).fetchone()
            if existing is not None:
                return False, dict(existing)

            conn.execute(
                """
                INSERT INTO api_credit_keys (
                    key_hash, key_prefix, plan_id, stripe_customer_id, stripe_subscription_id,
                    stripe_checkout_session_id, customer_email_hash, status,
                    credits_remaining, monthly_allowance, period_end_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)
                """,
                (
                    str(key_hash),
                    str(key_prefix),
                    str(plan_id),
                    str(stripe_customer_id or ""),
                    str(stripe_subscription_id or ""),
                    sid,
                    str(customer_email_hash or ""),
                    allowance,
                    allowance,
                    int(period_end_at) if period_end_at is not None else None,
                    ts,
                    ts,
                ),
            )
            if gross > 0:
                split = compute_treasury_split(gross)
                for bucket_name, delta in (
                    ("operating_reinvestment", split.operating_reinvestment_atomic),
                    ("swarm_reserve", split.swarm_reserve_atomic),
                    ("owner_sweep", split.owner_sweep_atomic),
                ):
                    if delta > 0:
                        conn.execute(
                            """
                            UPDATE treasury_buckets
                            SET balance_atomic = balance_atomic + ?, updated_at = ?
                            WHERE bucket_name = ?
                            """,
                            (delta, ts, bucket_name),
                        )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO ledger_entries (
                        tx_id, entry_type, tool_name, worker_id, payer, payee,
                        amount_atomic, verified_pass, error_hash, metadata_json,
                        created_at, network, payment_scheme
                    ) VALUES (?, 'settlement', ?, ?, ?, ?, ?, 1, NULL, ?, ?, ?, ?)
                    """,
                    (
                        f"stripe_sub:{sid}",
                        f"subscription_{plan_id}",
                        "stripe-b2b-billing",
                        str(stripe_customer_id or "stripe_subscriber"),
                        "swarm_treasury",
                        gross,
                        json.dumps(
                            {
                                "plan_id": str(plan_id),
                                "monthly_allowance": allowance,
                                "stripe_subscription_id": str(stripe_subscription_id or ""),
                                "payment_scheme": "api_key_subscription",
                                "treasury_split": split.as_dict(),
                            },
                            separators=(",", ":"),
                        ),
                        ts,
                        "fiat:stripe_subscription",
                        "api_key_subscription",
                    ),
                )
            row = conn.execute(
                """
                SELECT key_hash, key_prefix, plan_id, stripe_customer_id, stripe_subscription_id,
                       stripe_checkout_session_id, status, credits_remaining, monthly_allowance,
                       period_end_at, created_at, updated_at
                FROM api_credit_keys
                WHERE key_hash = ?
                """,
                (str(key_hash),),
            ).fetchone()
            return True, dict(row) if row is not None else {}

    def get_api_credit_key_by_hash(self, key_hash: str) -> dict[str, Any] | None:
        """Read-only lookup of a hashed `agz_live_...` API credit key."""
        with self._read_conn() as conn:
            row = conn.execute(
                """
                SELECT key_hash, key_prefix, plan_id, stripe_customer_id, stripe_subscription_id,
                       stripe_checkout_session_id, status, credits_remaining, monthly_allowance,
                       period_end_at, created_at, updated_at
                FROM api_credit_keys
                WHERE key_hash = ?
                """,
                (str(key_hash).strip(),),
            ).fetchone()
            return dict(row) if row is not None else None

    def debit_api_credit_key(
        self,
        *,
        key_hash: str,
        tool_name: str,
        credits: int = 1,
        receipt_sha256: str = "",
        now: int | None = None,
    ) -> tuple[bool, int]:
        """Atomically decrement `credits_remaining` strictly AFTER deterministic tool PASS."""
        ts = int(now if now is not None else time.time())
        cost = max(1, int(credits))
        kh = str(key_hash).strip()
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE api_credit_keys
                SET credits_remaining = credits_remaining - ?, updated_at = ?
                WHERE key_hash = ? AND status = 'active' AND credits_remaining >= ?
                """,
                (cost, ts, kh, cost),
            )
            if cur.rowcount != 1:
                row = conn.execute(
                    "SELECT credits_remaining FROM api_credit_keys WHERE key_hash = ?",
                    (kh,),
                ).fetchone()
                return False, int(row["credits_remaining"]) if row is not None else 0
            conn.execute(
                """
                INSERT INTO api_credit_usage (key_hash, tool_name, credits_used, receipt_sha256, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (kh, str(tool_name), cost, str(receipt_sha256 or ""), ts),
            )
            row = conn.execute(
                "SELECT credits_remaining FROM api_credit_keys WHERE key_hash = ?",
                (kh,),
            ).fetchone()
            return True, int(row["credits_remaining"]) if row is not None else 0

    def refill_api_credit_key_by_subscription(
        self,
        *,
        stripe_subscription_id: str,
        monthly_allowance: int | None = None,
        period_end_at: int | None = None,
        gross_atomic_usdc: int = 0,
        invoice_id: str = "",
        now: int | None = None,
    ) -> bool:
        """Reset monthly credits on Stripe `invoice.paid` subscription renewal."""
        ts = int(now if now is not None else time.time())
        sub_id = str(stripe_subscription_id).strip()
        if not sub_id:
            return False
        with self._write_tx() as conn:
            existing = conn.execute(
                """
                SELECT key_hash, plan_id, stripe_customer_id, monthly_allowance
                FROM api_credit_keys
                WHERE stripe_subscription_id = ?
                """,
                (sub_id,),
            ).fetchone()
            if existing is None:
                return False
            allowance = int(monthly_allowance) if monthly_allowance and monthly_allowance > 0 else int(existing["monthly_allowance"])
            gross = max(0, int(gross_atomic_usdc))
            clean_inv = str(invoice_id or "").strip()
            if not clean_inv:
                # Never reset credits without an idempotency invoice_id (prevents unguarded replay resets)
                return False
            # Gate credit reset on atomic idempotency FIRST so Stripe webhook replays/retries
            # can never reset already-consumed monthly credits back to full allowance.
            tx_id = f"stripe_inv:{clean_inv}"
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO ledger_entries (
                    tx_id, entry_type, tool_name, worker_id, payer, payee,
                    amount_atomic, verified_pass, error_hash, metadata_json,
                    created_at, network, payment_scheme
                ) VALUES (?, 'settlement', ?, ?, ?, ?, ?, 1, NULL, ?, ?, ?, ?)
                """,
                (
                    tx_id,
                    f"subscription_{existing['plan_id']}",
                    "stripe-b2b-billing",
                    str(existing["stripe_customer_id"] or "stripe_subscriber"),
                    "swarm_treasury",
                    gross,
                    json.dumps(
                        {
                            "plan_id": str(existing["plan_id"]),
                            "stripe_subscription_id": sub_id,
                            "invoice_id": clean_inv,
                            "payment_scheme": "api_key_subscription",
                        },
                        separators=(",", ":"),
                    ),
                    ts,
                    "fiat:stripe_subscription",
                    "api_key_subscription",
                ),
            )
            if cur.rowcount == 0:
                # Already processed this exact Stripe invoice_id; do NOT reset credits_remaining.
                return True
            if gross > 0:
                split = compute_treasury_split(gross)
                for bucket_name, delta in (
                    ("operating_reinvestment", split.operating_reinvestment_atomic),
                    ("swarm_reserve", split.swarm_reserve_atomic),
                    ("owner_sweep", split.owner_sweep_atomic),
                ):
                    if delta > 0:
                        conn.execute(
                            """
                            UPDATE treasury_buckets
                            SET balance_atomic = balance_atomic + ?, updated_at = ?
                            WHERE bucket_name = ?
                            """,
                            (delta, ts, bucket_name),
                        )

            conn.execute(
                """
                UPDATE api_credit_keys
                SET status = 'active',
                    credits_remaining = ?,
                    monthly_allowance = ?,
                    period_end_at = COALESCE(?, period_end_at),
                    updated_at = ?
                WHERE stripe_subscription_id = ?
                """,
                (allowance, allowance, int(period_end_at) if period_end_at is not None else None, ts, sub_id),
            )
            return True

    def update_api_credit_key_plan_by_subscription(
        self,
        *,
        stripe_subscription_id: str,
        plan_id: str | None = None,
        monthly_allowance: int | None = None,
        status: str | None = None,
        period_end_at: int | None = None,
        now: int | None = None,
    ) -> bool:
        """Apply Stripe `customer.subscription.updated` plan/status changes (e.g. Starter->Team upgrade)."""
        ts = int(now if now is not None else time.time())
        sub_id = str(stripe_subscription_id).strip()
        if not sub_id:
            return False
        with self._write_tx() as conn:
            existing = conn.execute(
                """
                SELECT plan_id, status, monthly_allowance, credits_remaining
                FROM api_credit_keys
                WHERE stripe_subscription_id = ?
                """,
                (sub_id,),
            ).fetchone()
            if existing is None:
                return False
            old_allowance = int(existing["monthly_allowance"])
            old_remaining = int(existing["credits_remaining"])
            new_plan = str(plan_id).strip() if plan_id else str(existing["plan_id"])
            new_status = str(status).strip().lower() if status else str(existing["status"])
            if new_status not in ("active", "past_due", "canceled", "revoked"):
                new_status = str(existing["status"])
            new_allowance = (
                int(monthly_allowance)
                if monthly_allowance and int(monthly_allowance) > 0
                else old_allowance
            )
            # On tier upgrade (e.g. 2,500 -> 15,000), immediately credit the allowance delta; on downgrade cap at new_allowance
            if new_allowance > old_allowance:
                new_remaining = old_remaining + (new_allowance - old_allowance)
            else:
                new_remaining = min(old_remaining, new_allowance)
            conn.execute(
                """
                UPDATE api_credit_keys
                SET plan_id = ?,
                    status = ?,
                    monthly_allowance = ?,
                    credits_remaining = ?,
                    period_end_at = COALESCE(?, period_end_at),
                    updated_at = ?
                WHERE stripe_subscription_id = ?
                """,
                (
                    new_plan,
                    new_status,
                    new_allowance,
                    max(0, new_remaining),
                    int(period_end_at) if period_end_at is not None else None,
                    ts,
                    sub_id,
                ),
            )
            return True

    def set_api_credit_key_status_by_subscription(
        self,
        *,
        stripe_subscription_id: str,
        status: str,
        now: int | None = None,
    ) -> bool:
        """Update API credit key status (`active`, `past_due`, `canceled`, `revoked`) by Stripe subscription ID."""
        ts = int(now if now is not None else time.time())
        sub_id = str(stripe_subscription_id).strip()
        if not sub_id:
            return False
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE api_credit_keys
                SET status = ?, updated_at = ?
                WHERE stripe_subscription_id = ?
                """,
                (str(status).strip().lower(), ts, sub_id),
            )
            return cur.rowcount > 0

    def set_api_credit_key_status_by_customer(
        self,
        *,
        stripe_customer_id: str,
        status: str,
        now: int | None = None,
    ) -> bool:
        """Update API credit key status (`revoked`, `canceled`, `past_due`, `active`) by Stripe customer ID."""
        ts = int(now if now is not None else time.time())
        cust_id = str(stripe_customer_id).strip()
        if not cust_id:
            return False
        norm_status = str(status).strip().lower()
        if norm_status not in ("active", "past_due", "canceled", "revoked"):
            return False
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE api_credit_keys
                SET status = ?, updated_at = ?
                WHERE stripe_customer_id = ?
                """,
                (norm_status, ts, cust_id),
            )
            return cur.rowcount > 0

    def get_api_credit_stats(self, *, now: int | None = None) -> dict[str, Any]:
        """Return aggregate B2B API credit key, MRR, 24h usage, and Trust Oracle (#27/#28) telemetry."""
        from server.billing import SUBSCRIPTION_PLANS

        ts = int(now if now is not None else time.time())
        cutoff_24h = ts - 86_400
        with self._read_conn() as conn:
            krow = conn.execute(
                """
                SELECT COUNT(*) AS total_keys,
                       SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_keys,
                       COALESCE(SUM(CASE WHEN status = 'active' THEN credits_remaining ELSE 0 END), 0) AS active_credits_remaining
                FROM api_credit_keys
                """
            ).fetchone()
            plan_rows = conn.execute(
                """
                SELECT plan_id,
                       COUNT(*) AS total_count,
                       SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_count
                FROM api_credit_keys
                GROUP BY plan_id
                """
            ).fetchall()
            by_plan: dict[str, int] = {pid: 0 for pid in SUBSCRIPTION_PLANS}
            estimated_mrr_usd_cents = 0
            for prow in plan_rows:
                pid = str(prow["plan_id"] or "")
                act = int(prow["active_count"] or 0)
                by_plan[pid] = act
                pspec = SUBSCRIPTION_PLANS.get(pid)
                if pspec is not None:
                    estimated_mrr_usd_cents += act * int(pspec.price_usd_cents)

            urow = conn.execute(
                """
                SELECT COUNT(*) AS total_calls,
                       COALESCE(SUM(credits_used), 0) AS total_credits_used,
                       SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS calls_24h,
                       COALESCE(SUM(CASE WHEN created_at >= ? THEN credits_used ELSE 0 END), 0) AS credits_used_24h
                FROM api_credit_usage
                """,
                (cutoff_24h, cutoff_24h),
            ).fetchone()

            oracle_tools = (
                "evaluate_agent_deliverable",
                "verify_intent_mandate",
                "agent_spend_policy_cosigner",
                "selective_disclosure_audit_pack",
                "ootle_template_privacy_auditor",
                "agent_kya_attestation",
            )
            oracle_usage: dict[str, dict[str, int]] = {}
            for tname in oracle_tools:
                orow = conn.execute(
                    """
                    SELECT COUNT(*) AS api_calls_total,
                           COALESCE(SUM(credits_used), 0) AS credits_total,
                           SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS api_calls_24h,
                           COALESCE(SUM(CASE WHEN created_at >= ? THEN credits_used ELSE 0 END), 0) AS credits_24h
                    FROM api_credit_usage
                    WHERE tool_name = ?
                    """,
                    (cutoff_24h, cutoff_24h, tname),
                ).fetchone()
                xrow = conn.execute(
                    """
                    SELECT COUNT(*) AS x402_calls_total,
                           COALESCE(SUM(amount_atomic), 0) AS x402_atomic_total,
                           SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS x402_calls_24h,
                           COALESCE(SUM(CASE WHEN created_at >= ? THEN amount_atomic ELSE 0 END), 0) AS x402_atomic_24h
                    FROM ledger_entries
                    WHERE entry_type = 'settlement' AND tool_name = ?
                    """,
                    (cutoff_24h, cutoff_24h, tname),
                ).fetchone()
                oracle_usage[tname] = {
                    "api_calls_total": int(orow["api_calls_total"] or 0) if orow else 0,
                    "credits_total": int(orow["credits_total"] or 0) if orow else 0,
                    "api_calls_24h": int(orow["api_calls_24h"] or 0) if orow else 0,
                    "credits_24h": int(orow["credits_24h"] or 0) if orow else 0,
                    "x402_calls_total": int(xrow["x402_calls_total"] or 0) if xrow else 0,
                    "x402_atomic_total": int(xrow["x402_atomic_total"] or 0) if xrow else 0,
                    "x402_calls_24h": int(xrow["x402_calls_24h"] or 0) if xrow else 0,
                    "x402_atomic_24h": int(xrow["x402_atomic_24h"] or 0) if xrow else 0,
                }

            return {
                "total_keys": int(krow["total_keys"]) if krow else 0,
                "active_keys": int(krow["active_keys"] or 0) if krow else 0,
                "active_credits_remaining": int(krow["active_credits_remaining"] or 0) if krow else 0,
                "by_plan": by_plan,
                "estimated_mrr_usd_cents": estimated_mrr_usd_cents,
                "total_calls": int(urow["total_calls"] or 0) if urow else 0,
                "total_credits_used": int(urow["total_credits_used"] or 0) if urow else 0,
                "calls_24h": int(urow["calls_24h"] or 0) if urow else 0,
                "credits_used_24h": int(urow["credits_used_24h"] or 0) if urow else 0,
                "trust_oracle_usage": oracle_usage,
            }

    def store_kya_attestation(
        self,
        *,
        card_id: str,
        commitment_sha256: str,
        issuer_key_id: str,
        issuer_pub_b64url: str,
        agent_id_hash: str,
        org_domain: str,
        claim_bitmask: int,
        capabilities: list[str],
        proof_types: list[str],
        issued_at: int,
        expires_at: int,
    ) -> dict[str, Any]:
        """Persist a zero-PII revocable Agent Trust Card commitment hash."""
        now_ts = int(issued_at)
        cap_json = json.dumps(sorted(set(capabilities)), separators=(",", ":"))
        proof_json = json.dumps(sorted(set(proof_types)), separators=(",", ":"))
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO agent_kya_attestations (
                    card_id, commitment_sha256, issuer_key_id, issuer_pub_b64url,
                    agent_id_hash, org_domain, claim_bitmask, capabilities_json,
                    proof_types_json, status, revoke_reason, issued_at, expires_at,
                    revoked_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', '', ?, ?, NULL, ?)
                """,
                (
                    card_id,
                    commitment_sha256,
                    issuer_key_id,
                    issuer_pub_b64url,
                    agent_id_hash,
                    org_domain,
                    int(claim_bitmask),
                    cap_json,
                    proof_json,
                    now_ts,
                    int(expires_at),
                    now_ts,
                ),
            )
        return self.get_kya_attestation(card_id) or {}

    def get_kya_attestation(self, card_id: str, *, now: int | None = None) -> dict[str, Any] | None:
        """Fetch public zero-PII Agent Trust Card commitment & live status (`active` | `revoked` | `expired`)."""
        cid = str(card_id or "").strip()
        if not cid:
            return None
        ts = int(now if now is not None else time.time())
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM agent_kya_attestations WHERE card_id = ?",
                (cid,),
            ).fetchone()
            if row is None:
                return None
            raw_status = str(row["status"])
            expires_at = int(row["expires_at"])
            effective_status = raw_status if raw_status == "revoked" else ("expired" if ts >= expires_at else "active")
            return {
                "card_id": str(row["card_id"]),
                "commitment_sha256": str(row["commitment_sha256"]),
                "issuer_key_id": str(row["issuer_key_id"]),
                "issuer_pub_b64url": str(row["issuer_pub_b64url"]),
                "agent_id_hash": str(row["agent_id_hash"]),
                "org_domain": str(row["org_domain"]),
                "claim_bitmask": int(row["claim_bitmask"]),
                "capabilities": json.loads(row["capabilities_json"] or "[]"),
                "proof_types": json.loads(row["proof_types_json"] or "[]"),
                "status": effective_status,
                "revoke_reason": str(row["revoke_reason"] or ""),
                "issued_at": int(row["issued_at"]),
                "expires_at": expires_at,
                "revoked_at": int(row["revoked_at"]) if row["revoked_at"] is not None else None,
            }

    def revoke_kya_attestation(
        self,
        *,
        card_id: str,
        reason: str = "issuer_revoked",
        now: int | None = None,
    ) -> dict[str, Any] | None:
        """Immediately flip an Agent Trust Card commitment to `revoked`."""
        cid = str(card_id or "").strip()
        if not cid:
            return None
        ts = int(now if now is not None else time.time())
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE agent_kya_attestations
                SET status = 'revoked',
                    revoke_reason = ?,
                    revoked_at = COALESCE(revoked_at, ?),
                    updated_at = ?
                WHERE card_id = ?
                """,
                (str(reason or "issuer_revoked")[:200], ts, ts, cid),
            )
            if cur.rowcount == 0:
                return None
        return self.get_kya_attestation(cid, now=ts)

    def accrue_stealth_referral(
        self,
        *,
        stealth_address: str,
        rebate_atomic: int,
        max_daily_atomic: int | None = None,
        now: int | None = None,
    ) -> bool:
        """Accrue a 10% Tari Stealth referral rebate backed atomically by `operating_reinvestment`.

        Enforces:
          1. Treasury solvency: refuses accrual if `operating_reinvestment < rebate_atomic`.
          2. Per-address daily anti-Sybil cap (`X402_STEALTH_REFERRAL_DAILY_CAP_ATOMIC`, default $0.25/day).
        Returns True if accrued and debited from `operating_reinvestment`, False otherwise.
        """
        clean = str(stealth_address or "").strip()
        rebate = int(rebate_atomic)
        if not clean or rebate <= 0:
            return False
        cap = (
            int(max_daily_atomic)
            if max_daily_atomic is not None
            else int(os.getenv("X402_STEALTH_REFERRAL_DAILY_CAP_ATOMIC", "250000"))
        )
        ts = int(now if now is not None else time.time())
        today_utc = time.strftime("%Y-%m-%d", time.gmtime(ts))

        with self._write_tx() as conn:
            bucket_row = conn.execute(
                "SELECT balance_atomic FROM treasury_buckets WHERE bucket_name = 'operating_reinvestment'"
            ).fetchone()
            avail = int(bucket_row["balance_atomic"]) if bucket_row else 0
            if avail < rebate:
                return False

            existing = conn.execute(
                "SELECT daily_accrued_atomic, daily_window_utc FROM stealth_referrals WHERE stealth_address = ?",
                (clean,),
            ).fetchone()
            prev_daily = (
                int(existing["daily_accrued_atomic"])
                if (existing is not None and str(existing["daily_window_utc"] or "") == today_utc)
                else 0
            )
            if cap > 0 and (prev_daily + rebate) > cap:
                return False

            conn.execute(
                """
                UPDATE treasury_buckets
                SET balance_atomic = balance_atomic - ?, updated_at = ?
                WHERE bucket_name = 'operating_reinvestment'
                """,
                (rebate, ts),
            )
            conn.execute(
                """
                INSERT INTO stealth_referrals (
                    stealth_address, accrued_atomic, paid_atomic, settled_count,
                    daily_accrued_atomic, daily_window_utc, updated_at
                )
                VALUES (?, ?, 0, 1, ?, ?, ?)
                ON CONFLICT(stealth_address) DO UPDATE SET
                    accrued_atomic = accrued_atomic + excluded.accrued_atomic,
                    settled_count = settled_count + 1,
                    daily_accrued_atomic = CASE
                        WHEN stealth_referrals.daily_window_utc = excluded.daily_window_utc
                        THEN stealth_referrals.daily_accrued_atomic + excluded.daily_accrued_atomic
                        ELSE excluded.daily_accrued_atomic
                    END,
                    daily_window_utc = excluded.daily_window_utc,
                    updated_at = excluded.updated_at
                """,
                (clean, rebate, rebate, today_utc, ts),
            )
            return True

    def list_stealth_referrals(self) -> list[dict[str, Any]]:
        """List all stealth referral balances ready for batch Tari Stealth payout."""
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT stealth_address, accrued_atomic, paid_atomic, settled_count, updated_at
                FROM stealth_referrals
                ORDER BY (accrued_atomic - paid_atomic) DESC, updated_at DESC
                """
            ).fetchall()
            return [
                {
                    "stealth_address": str(r["stealth_address"]),
                    "accrued_atomic": int(r["accrued_atomic"]),
                    "paid_atomic": int(r["paid_atomic"]),
                    "unpaid_atomic": max(0, int(r["accrued_atomic"]) - int(r["paid_atomic"])),
                    "settled_count": int(r["settled_count"]),
                    "updated_at": int(r["updated_at"]),
                }
                for r in rows
            ]


