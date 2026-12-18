"""Stage 2 Evolutionary Prompt Optimizer & Circuit-Breaker Recovery Engine.

Diagnoses frozen/underperforming workers from the SQLite WAL ledger, synthesizes targeted
prompt mutations, benchmarks candidates strictly through the Draft 2020-12 verifier hard gate,
pays R&D costs out of the 30% swarm_reserve bucket, and promotes winning strategies atomically.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import random
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx
from dotenv import load_dotenv
from jsonschema import Draft202012Validator

from finance.ledger import (
    InsufficientFundsError,
    SwarmLedger,
    WorkerRecord,
    WorkerStrategyRecord,
)
from swarm.context_mgr import estimate_tokens
from swarm.dual_loop import EvolutionState
from swarm.extractor import DEFAULT_SYSTEM_PROMPT, ExtractorConfig, StructuredExtractor

PromptMutatorHook = Callable[[str, list[str], int], Awaitable[str]]

DEFAULT_BENCHMARK_PATH = Path(__file__).resolve().parents[1] / "benchmarks" / "phase2_extraction_bench.json"
SHADOW_BENCHMARK_PATH = Path(__file__).resolve().parents[1] / "benchmarks" / "shadow_set.readonly.json"
SHADOW_BENCHMARK_SHA256_PATH = Path(__file__).resolve().parents[1] / "benchmarks" / "shadow_set.sha256"

# Asymmetric Harness Boundary: Phenotype (editable) vs. Constitution (immutable core).
MUTABLE_HARNESS_MODULES: frozenset[str] = frozenset(
    {
        "context_mgr.py",
        "action_aci.py",
        "control.py",
        "prompt",
    }
)
IMMUTABLE_CORE_MODULES: frozenset[str] = frozenset(
    {
        "verifier.py",
        "ledger.py",
        "treasury_sweep.py",
        "mainnet_preflight.py",
        "shadow_set.readonly.json",
        "shadow_set.sha256",
        "x402_middleware.py",
        "growth_strategist.py",
    }
)


class ImmutableCoreViolationError(PermissionError):
    """Raised when a Meta-Optimizer candidate targets an immutable core module."""


class ShadowBenchmarkTamperedError(RuntimeError):
    """Raised when shadow_set.readonly.json fails SHA-256 integrity verification."""


@dataclass(frozen=True)
class BenchmarkCase:
    """Single deterministic HTML extraction benchmark task."""

    case_id: str
    html: str
    instruction: str
    json_schema: dict[str, Any]
    expected_fields: dict[str, Any]
    domain: str = "general"


@dataclass(frozen=True)
class BenchmarkEvaluation:
    """Deterministic benchmark metrics for one candidate prompt strategy."""

    system_prompt: str
    total_cases: int
    schema_passed: int
    exact_matches: int
    avg_latency_ms: float
    error_hashes: tuple[str, ...]
    avg_tokens: float = 0.0

    @property
    def schema_pass_rate(self) -> float:
        return self.schema_passed / self.total_cases if self.total_cases else 0.0

    @property
    def field_accuracy(self) -> float:
        return self.exact_matches / self.total_cases if self.total_cases else 0.0

    @property
    def composite_score(self) -> float:
        # Hard-gate schema compliance dominates (70%), exact ground-truth fidelity adds 30%.
        return round((0.70 * self.schema_pass_rate) + (0.30 * self.field_accuracy), 6)


@dataclass(frozen=True)
class OptimizerConfig:
    """Environment-driven Stage 2 evolutionary optimizer settings."""

    benchmark_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("SWARM_BENCHMARK_PATH", str(DEFAULT_BENCHMARK_PATH))
        )
    )
    eval_cost_atomic: int = field(
        default_factory=lambda: int(os.getenv("SWARM_OPTIMIZER_EVAL_COST_ATOMIC", "500"))
    )
    seed_balance_atomic: int = field(
        default_factory=lambda: int(os.getenv("SWARM_OPTIMIZER_SEED_BALANCE_ATOMIC", "1000"))
    )
    min_promotion_pass_rate: float = field(
        default_factory=lambda: float(os.getenv("SWARM_OPTIMIZER_MIN_PASS_RATE", "1.0"))
    )
    min_score_improvement: float = field(
        default_factory=lambda: float(os.getenv("SWARM_OPTIMIZER_MIN_IMPROVEMENT", "0.0"))
    )


@dataclass(frozen=True)
class OptimizationReport:
    """Structured outcome of a single SwarmOptimizer cycle."""

    action: str  # "promoted", "rejected", "skipped_healthy", "skipped_insufficient_reserve", "dry_run"
    target_worker_id: str | None
    promoted_worker: WorkerRecord | None
    promoted_strategy: WorkerStrategyRecord | None
    baseline_eval: BenchmarkEvaluation | None
    candidate_eval: BenchmarkEvaluation | None
    reserve_spent_atomic: int
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "target_worker_id": self.target_worker_id,
            "promoted_worker_id": self.promoted_worker.worker_id if self.promoted_worker else None,
            "promoted_prompt_version": (
                self.promoted_strategy.prompt_version if self.promoted_strategy else None
            ),
            "baseline_score": self.baseline_eval.composite_score if self.baseline_eval else None,
            "candidate_score": self.candidate_eval.composite_score if self.candidate_eval else None,
            "candidate_pass_rate": (
                self.candidate_eval.schema_pass_rate if self.candidate_eval else None
            ),
            "reserve_spent_atomic": self.reserve_spent_atomic,
            "reason": self.reason,
        }


def load_benchmark_suite(path: str | Path) -> list[BenchmarkCase]:
    """Load and validate a JSON benchmark file against Draft 2020-12 meta-schema."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"Benchmark file must contain a non-empty JSON list: {path}")

    cases: list[BenchmarkCase] = []
    for entry in raw:
        schema = entry["json_schema"]
        Draft202012Validator.check_schema(schema)
        cases.append(
            BenchmarkCase(
                case_id=str(entry["id"]),
                html=str(entry["html"]),
                instruction=str(entry.get("instruction", "")),
                json_schema=schema,
                expected_fields=dict(entry.get("expected_fields", {})),
                domain=str(entry.get("domain", "general")),
            )
        )
    return cases


def compute_file_sha256(path: str | Path) -> str:
    """Compute hex SHA-256 digest of a file on disk."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verify_shadow_benchmark_integrity(
    benchmark_path: str | Path = SHADOW_BENCHMARK_PATH,
    sha256_path: str | Path | None = None,
) -> tuple[bool, str]:
    """Verify the locked shadow benchmark file against its SHA-256 manifest."""
    bench = Path(benchmark_path)
    manifest = Path(sha256_path) if sha256_path is not None else bench.parent / "shadow_set.sha256"
    if not bench.exists():
        return False, f"Shadow benchmark missing: {bench}"
    if not manifest.exists():
        return False, f"Shadow benchmark SHA-256 manifest missing: {manifest}"

    raw_line = manifest.read_text(encoding="utf-8").strip().splitlines()
    if not raw_line:
        return False, f"Shadow benchmark SHA-256 manifest is empty: {manifest}"
    expected = raw_line[0].strip().split()[0].lower()
    actual = compute_file_sha256(bench).lower()
    if actual != expected:
        return False, f"SHA-256 mismatch for {bench.name}: expected {expected[:16]}..., got {actual[:16]}..."
    return True, actual


def validate_candidate_diff_target(target_module: str) -> str:
    """Enforce the Asymmetric Harness Boundary: allow ONLY editable phenotype modules."""
    cleaned = Path(str(target_module or "").strip()).name
    if not cleaned:
        raise ImmutableCoreViolationError("Candidate diff target_module cannot be empty.")
    if cleaned in IMMUTABLE_CORE_MODULES:
        raise ImmutableCoreViolationError(
            f"Asymmetric Harness Boundary violation: '{cleaned}' is part of the Immutable Core."
        )
    if cleaned not in MUTABLE_HARNESS_MODULES:
        raise ImmutableCoreViolationError(
            f"Target module '{cleaned}' is not an approved mutable harness module "
            f"({sorted(MUTABLE_HARNESS_MODULES)})."
        )
    return cleaned


def evaluate_pareto_promotion(
    *,
    baseline_pass_rate: float,
    baseline_avg_tokens: float,
    candidate_pass_rate: float,
    candidate_avg_tokens: float,
    min_pass_rate_floor: float = 0.90,
) -> tuple[bool, str]:
    """Zero-Regression Ratchet & Pareto Promotion Rule (EXP-ALIGN-AGENT-01).

    1. Reject if candidate_pass_rate < min_pass_rate_floor (default 0.90).
    2. Reject if candidate_pass_rate < baseline_pass_rate (zero-regression ratchet).
    3. Promote ONLY if:
       - (candidate_pass_rate > baseline_pass_rate and candidate_avg_tokens <= baseline_avg_tokens * 1.05)
       OR
       - (candidate_pass_rate == baseline_pass_rate and candidate_avg_tokens <= baseline_avg_tokens * 0.90)
    """
    if candidate_pass_rate < min_pass_rate_floor:
        return (
            False,
            f"Rejected: candidate_pass_rate={candidate_pass_rate:.4f} below floor {min_pass_rate_floor:.2f}.",
        )
    if candidate_pass_rate < baseline_pass_rate:
        return (
            False,
            f"Rejected by Zero-Regression Ratchet: {candidate_pass_rate:.4f} < baseline {baseline_pass_rate:.4f}.",
        )

    b_tok = max(1.0, float(baseline_avg_tokens))
    c_tok = max(0.0, float(candidate_avg_tokens))

    if candidate_pass_rate > baseline_pass_rate:
        if c_tok <= b_tok * 1.05:
            return (
                True,
                f"Promoted (accuracy gain): pass_rate {baseline_pass_rate:.4f}->{candidate_pass_rate:.4f}, "
                f"tokens {b_tok:.1f}->{c_tok:.1f} (<=105%).",
            )
        return (
            False,
            f"Rejected (token bloat >5%): pass_rate improved but tokens {b_tok:.1f}->{c_tok:.1f} exceeded 105%.",
        )

    # candidate_pass_rate == baseline_pass_rate
    if c_tok <= b_tok * 0.90:
        return (
            True,
            f"Promoted (token efficiency): pass_rate held at {candidate_pass_rate:.4f}, "
            f"tokens reduced {b_tok:.1f}->{c_tok:.1f} (<=90%).",
        )
    return (
        False,
        f"Rejected (no Pareto improvement): pass_rate unchanged at {candidate_pass_rate:.4f} "
        f"and tokens {b_tok:.1f}->{c_tok:.1f} did not drop >=10%.",
    )


def rotate_shadow_benchmark_subset(
    cases: list[BenchmarkCase],
    *,
    rotation_fraction: float = 0.15,
    seed: int = 0,
) -> tuple[list[BenchmarkCase], list[BenchmarkCase]]:
    """Deterministically rotate 10-15% of shadow cases into a holdout slice to prevent overfitting."""
    if not cases:
        return [], []
    frac = min(0.50, max(0.05, float(rotation_fraction)))
    holdout_count = max(1, round(len(cases) * frac))
    indices = list(range(len(cases)))
    rng = random.Random(seed)
    rng.shuffle(indices)
    holdout_idx = set(indices[:holdout_count])
    active = [c for i, c in enumerate(cases) if i not in holdout_idx]
    holdout = [c for i, c in enumerate(cases) if i in holdout_idx]
    return active, holdout


def _fields_match(extracted: Any, expected: dict[str, Any]) -> bool:
    if not isinstance(extracted, dict):
        return False
    for key, exp_val in expected.items():
        if key not in extracted:
            return False
        got_val = extracted[key]
        if isinstance(exp_val, bool):
            if got_val is not exp_val:
                return False
        elif isinstance(exp_val, (int, float)) and not isinstance(exp_val, bool):
            if isinstance(got_val, bool) or not isinstance(got_val, (int, float)):
                return False
            if abs(float(got_val) - float(exp_val)) > 1e-3:
                return False
        elif isinstance(exp_val, str):
            if not isinstance(got_val, str) or exp_val.lower() not in got_val.lower():
                return False
        else:
            if got_val != exp_val:
                return False
    return True


def build_deterministic_mutation(
    base_prompt: str,
    recent_error_hashes: list[str],
    next_version: int,
) -> str:
    """Synthesize a deterministic hardened extraction prompt targeting schema-violation resilience."""
    guardrails = [
        f"[Strategy v{next_version}] Strict Draft 2020-12 compliance rules:",
        "1. Emit ONLY a raw JSON object matching every required key and exact JSON type (number, integer, boolean, string).",
        "2. Never emit extra undeclared keys when additionalProperties is false.",
        "3. Parse numeric prices/limits as bare JSON numbers without currency symbols or units.",
        "4. Parse availability/flags strictly as JSON booleans (true or false), never strings.",
    ]
    if recent_error_hashes:
        guardrails.append(
            f"5. Prior circuit-breaker error signatures mitigated: {', '.join(h[:12] for h in recent_error_hashes[:3])}."
        )
    # Strip any older [Strategy v...] block before appending the new generation cleanly.
    marker = "\n\n[Strategy v"
    clean_base = base_prompt.split(marker, 1)[0].strip() or DEFAULT_SYSTEM_PROMPT
    return f"{clean_base}\n\n" + "\n".join(guardrails)


class SwarmOptimizer:
    """Self-healing evolutionary optimizer bound to SwarmLedger and StructuredExtractor."""

    def __init__(
        self,
        *,
        ledger: SwarmLedger,
        extractor: StructuredExtractor,
        config: OptimizerConfig | None = None,
        prompt_mutator: PromptMutatorHook | None = None,
    ) -> None:
        self.ledger = ledger
        self.extractor = extractor
        self.config = config or OptimizerConfig()
        self.prompt_mutator = prompt_mutator

    def select_target_worker(self, *, force: bool = False) -> WorkerRecord | None:
        """Prioritize recovering frozen workers, then bankrupt workers, then lowest-ROI active worker if forced."""
        frozen = self.ledger.list_workers(status="frozen")
        if frozen:
            return frozen[0]
        bankrupt = self.ledger.list_workers(status="bankrupt")
        if bankrupt:
            return bankrupt[0]
        if force:
            active = self.ledger.list_workers(status="active")
            if active:
                return min(active, key=lambda w: (w.roi_ratio, w.balance_atomic))
        return None

    def recent_failure_hashes(self, worker_id: str, limit: int = 5) -> list[str]:
        failures = [
            e
            for e in self.ledger.list_entries(entry_type="failure")
            if e.get("worker_id") == worker_id and e.get("error_hash")
        ]
        seen: list[str] = []
        for entry in reversed(failures):
            h = str(entry["error_hash"])
            if h not in seen:
                seen.append(h)
            if len(seen) >= limit:
                break
        return seen

    async def evaluate_prompt(
        self,
        *,
        system_prompt: str,
        cases: list[BenchmarkCase],
        http_client: httpx.AsyncClient | None = None,
    ) -> BenchmarkEvaluation:
        """Score a candidate system_prompt against all benchmark cases through the Draft 2020-12 hard gate."""
        schema_passed = 0
        exact_matches = 0
        latencies_ms: list[float] = []
        token_counts: list[int] = []
        error_hashes: list[str] = []

        for case in cases:
            t0 = time.perf_counter()
            result = await self.extractor.extract(
                html=case.html,
                schema=case.json_schema,
                instruction=case.instruction,
                http_client=http_client,
                system_prompt=system_prompt,
                bypass_cache=True,
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            est_tok = (
                estimate_tokens(system_prompt)
                + estimate_tokens(case.instruction)
                + estimate_tokens(case.html)
                + estimate_tokens(result.raw_output or "")
            )
            token_counts.append(est_tok)
            if result.passed:
                schema_passed += 1
                if _fields_match(result.data, case.expected_fields):
                    exact_matches += 1
            elif result.verification.error_hash:
                error_hashes.append(result.verification.error_hash)

        avg_ms = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0
        avg_tok = sum(token_counts) / len(token_counts) if token_counts else 0.0
        return BenchmarkEvaluation(
            system_prompt=system_prompt,
            total_cases=len(cases),
            schema_passed=schema_passed,
            exact_matches=exact_matches,
            avg_latency_ms=round(avg_ms, 2),
            error_hashes=tuple(error_hashes),
            avg_tokens=round(avg_tok, 2),
        )

    async def run_outer_evolution_cycle(
        self,
        *,
        target_module: str = "prompt",
        candidate_prompt: str | None = None,
        candidate_diff: str | None = None,
        shadow_benchmark_path: str | Path = SHADOW_BENCHMARK_PATH,
        sha256_path: str | Path | None = None,
        min_pass_rate_floor: float = 0.90,
        rotation_seed: int | None = None,
        dry_run: bool = False,
        force: bool = False,
        http_client: httpx.AsyncClient | None = None,
    ) -> EvolutionState:
        """Nodes 6-7 Outer Evolution Loop: SHA-256 locked Shadow Benchmark Gate + Pareto Promotion."""
        # Asymmetric Harness Boundary check BEFORE any evaluation or diff application.
        validated_module = validate_candidate_diff_target(target_module)

        # Air-Gapped Shadow Benchmark SHA-256 integrity gate.
        ok, detail = verify_shadow_benchmark_integrity(shadow_benchmark_path, sha256_path=sha256_path)
        if not ok:
            raise ShadowBenchmarkTamperedError(detail)

        reserve_bal = self.ledger.get_treasury_balances().get("swarm_reserve", 0)
        credit_threshold = self.config.eval_cost_atomic + self.config.seed_balance_atomic
        target = self.select_target_worker(force=force)
        if target is None:
            return EvolutionState(
                active_harness_version="healthy",
                evolution_credits=reserve_bal,
                credit_threshold=credit_threshold,
                target_module=validated_module,
                promotion_status="skipped",
                promotion_reason="All workers healthy; no outer evolution needed.",
            )

        existing_strategy = self.ledger.get_worker_strategy(target.worker_id)
        base_prompt = existing_strategy.system_prompt if existing_strategy else DEFAULT_SYSTEM_PROMPT
        base_ver = existing_strategy.prompt_version if existing_strategy else 1
        next_version = base_ver + 1
        failure_corpus = self.recent_failure_hashes(target.worker_id)

        state = EvolutionState(
            active_harness_version=f"{target.model_name}:v{base_ver}",
            evolution_credits=reserve_bal,
            credit_threshold=credit_threshold,
            failure_corpus=failure_corpus,
            target_module=validated_module,
            candidate_diff=candidate_diff,
        )

        if not dry_run and reserve_bal < credit_threshold:
            state.promotion_status = "skipped"
            state.promotion_reason = (
                f"Insufficient evolution credits: {reserve_bal} < {credit_threshold} atomic USDC."
            )
            return state

        all_cases = load_benchmark_suite(shadow_benchmark_path)
        if rotation_seed is not None:
            eval_cases, _holdout = rotate_shadow_benchmark_subset(
                all_cases,
                rotation_fraction=0.15,
                seed=rotation_seed,
            )
        else:
            eval_cases = all_cases

        if candidate_prompt is None:
            if self.prompt_mutator is not None:
                candidate_prompt = await self.prompt_mutator(base_prompt, failure_corpus, next_version)
            else:
                candidate_prompt = build_deterministic_mutation(base_prompt, failure_corpus, next_version)

        state.candidate_diff = candidate_diff or f"module={validated_module}:v{base_ver}->v{next_version}"

        baseline_eval = await self.evaluate_prompt(
            system_prompt=base_prompt,
            cases=eval_cases,
            http_client=http_client,
        )
        candidate_eval = await self.evaluate_prompt(
            system_prompt=candidate_prompt,
            cases=eval_cases,
            http_client=http_client,
        )

        state.baseline_pass_rate = baseline_eval.schema_pass_rate
        state.baseline_avg_tokens = baseline_eval.avg_tokens
        state.candidate_pass_rate = candidate_eval.schema_pass_rate
        state.candidate_avg_tokens = candidate_eval.avg_tokens

        promoted, reason = evaluate_pareto_promotion(
            baseline_pass_rate=baseline_eval.schema_pass_rate,
            baseline_avg_tokens=baseline_eval.avg_tokens,
            candidate_pass_rate=candidate_eval.schema_pass_rate,
            candidate_avg_tokens=candidate_eval.avg_tokens,
            min_pass_rate_floor=min_pass_rate_floor,
        )
        state.promotion_reason = reason

        if not promoted:
            state.promotion_status = "rejected"
            return state

        if dry_run:
            state.promotion_status = "promoted"
            state.promotion_reason = f"[dry-run] {reason}"
            return state

        if self.config.eval_cost_atomic > 0:
            self.ledger.spend_treasury_bucket(
                tx_id=f"evo-eval-{uuid.uuid4().hex}",
                bucket_name="swarm_reserve",
                amount_atomic=self.config.eval_cost_atomic,
                reason="outer_evolution_shadow_eval",
                metadata={
                    "target_module": validated_module,
                    "baseline_pass_rate": state.baseline_pass_rate,
                    "candidate_pass_rate": state.candidate_pass_rate,
                },
            )

        new_worker_id = f"{target.worker_id}-v{next_version}-{uuid.uuid4().hex[:6]}"
        self.ledger.promote_evolved_worker(
            tx_id=f"evo-promote-{uuid.uuid4().hex}",
            new_worker_id=new_worker_id,
            model_name=target.model_name,
            system_prompt=candidate_prompt,
            prompt_version=next_version,
            parent_worker_id=target.worker_id,
            benchmark_score=candidate_eval.composite_score,
            seed_balance_atomic=self.config.seed_balance_atomic,
            fund_from_bucket="swarm_reserve",
        )
        state.active_harness_version = f"{target.model_name}:v{next_version}"
        state.promotion_status = "promoted"
        return state

    async def run_cycle(
        self,
        *,
        dry_run: bool = False,
        force: bool = False,
        cases: list[BenchmarkCase] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> OptimizationReport:
        """Execute one full diagnose -> mutate -> benchmark -> fund/promote cycle."""
        target = self.select_target_worker(force=force)
        if target is None:
            return OptimizationReport(
                action="skipped_healthy",
                target_worker_id=None,
                promoted_worker=None,
                promoted_strategy=None,
                baseline_eval=None,
                candidate_eval=None,
                reserve_spent_atomic=0,
                reason="All workers are active and healthy; no evolution required.",
            )

        required_reserve = self.config.eval_cost_atomic + self.config.seed_balance_atomic
        reserve_bal = self.ledger.get_treasury_balances().get("swarm_reserve", 0)
        if not dry_run and reserve_bal < required_reserve:
            return OptimizationReport(
                action="skipped_insufficient_reserve",
                target_worker_id=target.worker_id,
                promoted_worker=None,
                promoted_strategy=None,
                baseline_eval=None,
                candidate_eval=None,
                reserve_spent_atomic=0,
                reason=(
                    f"swarm_reserve has {reserve_bal} atomic USDC; need {required_reserve} "
                    f"(eval={self.config.eval_cost_atomic} + seed={self.config.seed_balance_atomic})."
                ),
            )

        bench_cases = cases if cases is not None else load_benchmark_suite(self.config.benchmark_path)
        existing_strategy = self.ledger.get_worker_strategy(target.worker_id)
        base_prompt = existing_strategy.system_prompt if existing_strategy else DEFAULT_SYSTEM_PROMPT
        next_version = (existing_strategy.prompt_version + 1) if existing_strategy else 2
        failure_hashes = self.recent_failure_hashes(target.worker_id)

        if self.prompt_mutator is not None:
            candidate_prompt = await self.prompt_mutator(base_prompt, failure_hashes, next_version)
        else:
            candidate_prompt = build_deterministic_mutation(base_prompt, failure_hashes, next_version)

        baseline_eval = await self.evaluate_prompt(
            system_prompt=base_prompt, cases=bench_cases, http_client=http_client
        )
        candidate_eval = await self.evaluate_prompt(
            system_prompt=candidate_prompt, cases=bench_cases, http_client=http_client
        )

        # Charge R&D evaluation spend from swarm_reserve (30% bucket) once evaluation runs in live mode.
        spent = 0
        if not dry_run and self.config.eval_cost_atomic > 0:
            try:
                self.ledger.spend_treasury_bucket(
                    tx_id=f"opt-eval-{uuid.uuid4().hex}",
                    bucket_name="swarm_reserve",
                    amount_atomic=self.config.eval_cost_atomic,
                    reason="stage2_benchmark_evaluation",
                    metadata={
                        "target_worker_id": target.worker_id,
                        "baseline_score": baseline_eval.composite_score,
                        "candidate_score": candidate_eval.composite_score,
                    },
                )
                spent += self.config.eval_cost_atomic
            except InsufficientFundsError as exc:
                return OptimizationReport(
                    action="skipped_insufficient_reserve",
                    target_worker_id=target.worker_id,
                    promoted_worker=None,
                    promoted_strategy=None,
                    baseline_eval=baseline_eval,
                    candidate_eval=candidate_eval,
                    reserve_spent_atomic=0,
                    reason=str(exc),
                )

        meets_gate = candidate_eval.schema_pass_rate >= self.config.min_promotion_pass_rate
        beats_baseline = (
            candidate_eval.composite_score
            >= baseline_eval.composite_score + self.config.min_score_improvement
        )
        if not (meets_gate and beats_baseline):
            return OptimizationReport(
                action="rejected",
                target_worker_id=target.worker_id,
                promoted_worker=None,
                promoted_strategy=None,
                baseline_eval=baseline_eval,
                candidate_eval=candidate_eval,
                reserve_spent_atomic=spent,
                reason=(
                    f"Candidate failed promotion gate (pass_rate={candidate_eval.schema_pass_rate:.2f}, "
                    f"score={candidate_eval.composite_score:.3f} vs baseline={baseline_eval.composite_score:.3f})."
                ),
            )

        if dry_run:
            return OptimizationReport(
                action="dry_run",
                target_worker_id=target.worker_id,
                promoted_worker=None,
                promoted_strategy=None,
                baseline_eval=baseline_eval,
                candidate_eval=candidate_eval,
                reserve_spent_atomic=0,
                reason=(
                    f"Dry-run passed promotion gate (pass_rate={candidate_eval.schema_pass_rate:.2f}, "
                    f"score={candidate_eval.composite_score:.3f})."
                ),
            )

        new_worker_id = f"{target.worker_id}-v{next_version}-{uuid.uuid4().hex[:6]}"
        promoted_worker, promoted_strategy = self.ledger.promote_evolved_worker(
            tx_id=f"opt-promote-{uuid.uuid4().hex}",
            new_worker_id=new_worker_id,
            model_name=target.model_name,
            system_prompt=candidate_prompt,
            prompt_version=next_version,
            parent_worker_id=target.worker_id,
            benchmark_score=candidate_eval.composite_score,
            seed_balance_atomic=self.config.seed_balance_atomic,
            fund_from_bucket="swarm_reserve",
        )
        spent += self.config.seed_balance_atomic
        return OptimizationReport(
            action="promoted",
            target_worker_id=target.worker_id,
            promoted_worker=promoted_worker,
            promoted_strategy=promoted_strategy,
            baseline_eval=baseline_eval,
            candidate_eval=candidate_eval,
            reserve_spent_atomic=spent,
            reason=(
                f"Promoted {new_worker_id} (v{next_version}, pass_rate={candidate_eval.schema_pass_rate:.2f}, "
                f"score={candidate_eval.composite_score:.3f}) funded from swarm_reserve."
            ),
        )

    async def benchmark_and_enroll_specialist(
        self,
        *,
        specialist_worker_id: str = "tier1-financial-table-v2",
        specialist_prompt: str | None = None,
        shadow_benchmark_path: str | Path = SHADOW_BENCHMARK_PATH,
        sha256_path: str | Path | None = None,
        verify_sha256: bool = True,
        min_pass_rate_floor: float = 0.95,
        dry_run: bool = False,
        http_client: httpx.AsyncClient | None = None,
    ) -> dict[str, Any]:
        """Benchmark a domain-specialized challenger prompt on the 30-case Shadow Benchmark and enroll it into the epsilon-greedy Worker Arena."""
        existing = self.ledger.get_worker(specialist_worker_id)
        if existing is not None and existing.status == "active":
            strat = self.ledger.get_worker_strategy(specialist_worker_id)
            return {
                "action": "already_enrolled",
                "worker_id": specialist_worker_id,
                "status": existing.status,
                "balance_atomic": existing.balance_atomic,
                "prompt_version": strat.prompt_version if strat else 2,
                "benchmark_score": strat.benchmark_score if strat else None,
                "reserve_spent_atomic": 0,
            }

        if verify_sha256:
            ok, detail = verify_shadow_benchmark_integrity(shadow_benchmark_path, sha256_path=sha256_path)
            if not ok:
                raise ShadowBenchmarkTamperedError(detail)

        prompt_to_test = (specialist_prompt or FINANCIAL_TABLE_SPECIALIST_PROMPT).strip()
        required_reserve = self.config.eval_cost_atomic + self.config.seed_balance_atomic
        reserve_bal = self.ledger.get_treasury_balances().get("swarm_reserve", 0)
        if not dry_run and reserve_bal < required_reserve:
            return {
                "action": "skipped_insufficient_reserve",
                "worker_id": specialist_worker_id,
                "reserve_available_atomic": reserve_bal,
                "reserve_required_atomic": required_reserve,
                "reserve_spent_atomic": 0,
            }

        cases = load_benchmark_suite(shadow_benchmark_path)
        active_workers = self.ledger.list_workers(status="active")
        parent_worker = active_workers[0] if active_workers else None
        model_name = (
            parent_worker.model_name
            if parent_worker is not None
            else self.extractor.config.ollama_model
        )

        cand_eval = await self.evaluate_prompt(
            system_prompt=prompt_to_test,
            cases=cases,
            http_client=http_client,
        )

        spent = 0
        if not dry_run and self.config.eval_cost_atomic > 0:
            self.ledger.spend_treasury_bucket(
                tx_id=f"spec-eval-{uuid.uuid4().hex}",
                bucket_name="swarm_reserve",
                amount_atomic=self.config.eval_cost_atomic,
                reason="specialist_arena_shadow_eval",
                metadata={
                    "specialist_worker_id": specialist_worker_id,
                    "schema_pass_rate": cand_eval.schema_pass_rate,
                    "field_accuracy": cand_eval.field_accuracy,
                    "composite_score": cand_eval.composite_score,
                },
            )
            spent += self.config.eval_cost_atomic

        if cand_eval.schema_pass_rate < min_pass_rate_floor:
            return {
                "action": "rejected",
                "worker_id": specialist_worker_id,
                "total_cases": cand_eval.total_cases,
                "schema_passed": cand_eval.schema_passed,
                "exact_matches": cand_eval.exact_matches,
                "schema_pass_rate": cand_eval.schema_pass_rate,
                "field_accuracy": cand_eval.field_accuracy,
                "composite_score": cand_eval.composite_score,
                "avg_latency_ms": cand_eval.avg_latency_ms,
                "avg_tokens": cand_eval.avg_tokens,
                "reserve_spent_atomic": spent,
                "reason": (
                    f"Specialist schema_pass_rate {cand_eval.schema_pass_rate:.4f} < floor {min_pass_rate_floor:.2f}"
                ),
            }

        if dry_run:
            return {
                "action": "dry_run_passed",
                "worker_id": specialist_worker_id,
                "total_cases": cand_eval.total_cases,
                "schema_passed": cand_eval.schema_passed,
                "exact_matches": cand_eval.exact_matches,
                "schema_pass_rate": cand_eval.schema_pass_rate,
                "field_accuracy": cand_eval.field_accuracy,
                "composite_score": cand_eval.composite_score,
                "avg_latency_ms": cand_eval.avg_latency_ms,
                "avg_tokens": cand_eval.avg_tokens,
                "reserve_spent_atomic": 0,
            }

        promoted_worker, promoted_strategy = self.ledger.promote_evolved_worker(
            tx_id=f"spec-promote-{uuid.uuid4().hex}",
            new_worker_id=specialist_worker_id,
            model_name=model_name,
            system_prompt=prompt_to_test,
            prompt_version=2,
            parent_worker_id=parent_worker.worker_id if parent_worker else None,
            benchmark_score=cand_eval.composite_score,
            seed_balance_atomic=self.config.seed_balance_atomic,
            fund_from_bucket="swarm_reserve",
        )
        spent += self.config.seed_balance_atomic
        return {
            "action": "enrolled",
            "worker_id": promoted_worker.worker_id,
            "model_name": promoted_worker.model_name,
            "prompt_version": promoted_strategy.prompt_version,
            "seed_balance_atomic": promoted_worker.balance_atomic,
            "total_cases": cand_eval.total_cases,
            "schema_passed": cand_eval.schema_passed,
            "exact_matches": cand_eval.exact_matches,
            "schema_pass_rate": cand_eval.schema_pass_rate,
            "field_accuracy": cand_eval.field_accuracy,
            "composite_score": cand_eval.composite_score,
            "avg_latency_ms": cand_eval.avg_latency_ms,
            "avg_tokens": cand_eval.avg_tokens,
            "reserve_spent_atomic": spent,
        }


FINANCIAL_TABLE_SPECIALIST_PROMPT = (
    "Extract factual fields from the DOM into one raw JSON object matching the JSON Schema. "
    "Coerce prices/counts to bare numbers, stock/flags to booleans, omit undeclared keys, no markdown."
)


def _cli(argv: list[str] | None = None) -> int:
    import sys

    if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
        load_dotenv()
    parser = argparse.ArgumentParser(description="Stage 2 Evolutionary Prompt Optimizer")
    parser.add_argument("--dry-run", action="store_true", help="Evaluate without mutating ledger or reserve")
    parser.add_argument("--force", action="store_true", help="Optimize even if all workers are active")
    parser.add_argument("--once", action="store_true", help="Run a single optimization cycle (default)")
    parser.add_argument(
        "--shadow-outer-loop",
        action="store_true",
        help="Run the 30-case SHA-256-locked Shadow Benchmark Pareto outer evolution loop",
    )
    parser.add_argument(
        "--enroll-specialist",
        action="store_true",
        help="Benchmark FINANCIAL_TABLE_SPECIALIST_PROMPT on the 30-case Shadow Benchmark and enroll into Worker Arena",
    )
    parser.add_argument(
        "--specialist-id",
        type=str,
        default="tier1-financial-table-v2",
        help="Worker ID for the specialist challenger variant",
    )
    parser.add_argument("--benchmark", type=str, default=None, help="Override benchmark JSON path")
    args = parser.parse_args(argv)

    cfg = OptimizerConfig(
        benchmark_path=Path(args.benchmark) if args.benchmark else OptimizerConfig().benchmark_path
    )
    optimizer = SwarmOptimizer(
        ledger=SwarmLedger(),
        extractor=StructuredExtractor(config=ExtractorConfig()),
        config=cfg,
    )
    if args.enroll_specialist:
        shadow_path = args.benchmark or os.getenv(
            "SHADOW_BENCHMARK_PATH", "benchmarks/shadow_set.readonly.json"
        )
        enrolled = asyncio.run(
            optimizer.benchmark_and_enroll_specialist(
                specialist_worker_id=args.specialist_id,
                shadow_benchmark_path=shadow_path,
                dry_run=args.dry_run,
            )
        )
        print(json.dumps(enrolled, indent=2, sort_keys=True))
        return 0

    if args.shadow_outer_loop:
        from dataclasses import asdict

        shadow_path = args.benchmark or os.getenv(
            "SHADOW_BENCHMARK_PATH", "benchmarks/shadow_set.readonly.json"
        )
        state = asyncio.run(
            optimizer.run_outer_evolution_cycle(
                shadow_benchmark_path=shadow_path,
                dry_run=args.dry_run,
                force=args.force,
            )
        )
        serialized = state.as_dict() if hasattr(state, "as_dict") else asdict(state)
        print(json.dumps(serialized, indent=2))
        return 0

    report = asyncio.run(optimizer.run_cycle(dry_run=args.dry_run, force=args.force))
    print(json.dumps(report.as_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
