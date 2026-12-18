"""Mutable Harness Module #3 (Phenotype): Pre-Flight Budget Gate, Progressive
Model Routing, and Error-Hash Circuit Breaker routing policy.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

HARNESS_MODULE_NAME = "control.py"


@dataclass(frozen=True)
class LoopControlConfig:
    """Environment-driven inner-loop budget, retry, and circuit-breaker limits."""

    token_budget_max: int = 8_000
    max_retries: int = 2
    circuit_breaker_threshold: int = 2
    tier2_escalation_enabled: bool = False
    tier1_model: str = "qwen2.5:3b"
    tier2_model: str = "frontier-tier2"

    @classmethod
    def from_env(cls) -> "LoopControlConfig":
        return cls(
            token_budget_max=max(256, int(os.getenv("LOOP_TOKEN_BUDGET_MAX", "8000"))),
            max_retries=max(0, int(os.getenv("LOOP_MAX_RETRIES", "2"))),
            circuit_breaker_threshold=max(
                1, int(os.getenv("LOOP_CIRCUIT_BREAKER_THRESHOLD", "2"))
            ),
            tier2_escalation_enabled=os.getenv("TIER2_ESCALATION_ENABLED", "false").lower()
            == "true",
            tier1_model=os.getenv("OLLAMA_MODEL", "qwen2.5:3b"),
            tier2_model=os.getenv("TIER2_MODEL", "") or "frontier-tier2",
        )


@dataclass(frozen=True)
class RoutingDecision:
    """Deterministic control-plane decision at Node 1 or Node 5."""

    action: str  # "run_actor", "commit", "retry", "escalate"
    permission_tier: str  # "SANDBOX", "COMMIT_READY", "ESCALATED"
    model_tier: str  # "tier1_local", "tier2_frontier"
    model_name: str
    reason: str


def select_progressive_model(
    *,
    retry_count: int,
    config: LoopControlConfig,
) -> tuple[str, str]:
    """Progressive routing: Tier 1 small/local model first; Tier 2 escalation only on targeted retries."""
    if retry_count >= 1 and config.tier2_escalation_enabled:
        return "tier2_frontier", config.tier2_model
    return "tier1_local", config.tier1_model


def evaluate_preflight_budget(
    *,
    tokens_used: int,
    token_budget_max: int,
    retry_count: int,
    max_retries: int,
    consecutive_error_count: int,
    config: LoopControlConfig,
) -> RoutingDecision:
    """Node 1 Pre-Flight Budget Gate before invoking the Sandboxed Actor."""
    tier_label, model_name = select_progressive_model(
        retry_count=retry_count,
        config=config,
    )
    if tokens_used >= token_budget_max:
        return RoutingDecision(
            action="escalate",
            permission_tier="ESCALATED",
            model_tier=tier_label,
            model_name=model_name,
            reason=f"token_budget_exhausted:{tokens_used}/{token_budget_max}",
        )
    if retry_count > max_retries:
        return RoutingDecision(
            action="escalate",
            permission_tier="ESCALATED",
            model_tier=tier_label,
            model_name=model_name,
            reason=f"max_retries_exceeded:{retry_count}/{max_retries}",
        )
    if consecutive_error_count >= config.circuit_breaker_threshold:
        return RoutingDecision(
            action="escalate",
            permission_tier="ESCALATED",
            model_tier=tier_label,
            model_name=model_name,
            reason=(
                f"circuit_breaker_tripped:{consecutive_error_count}/"
                f"{config.circuit_breaker_threshold}"
            ),
        )
    return RoutingDecision(
        action="run_actor",
        permission_tier="SANDBOX",
        model_tier=tier_label,
        model_name=model_name,
        reason="preflight_budget_ok",
    )


def route_after_verification(
    *,
    tier1_passed: bool,
    critic_enabled: bool,
    critic_verdict: str | None,
    tokens_used: int,
    token_budget_max: int,
    retry_count: int,
    max_retries: int,
    consecutive_error_count: int,
    config: LoopControlConfig,
) -> RoutingDecision:
    """Node 5 Commit / Escalation Gate after Tier 1 (and optional Tier 2 Critic)."""
    next_tier_label, next_model_name = select_progressive_model(
        retry_count=retry_count + 1,
        config=config,
    )

    if tier1_passed and (not critic_enabled or critic_verdict == "PASS"):
        cur_tier, cur_model = select_progressive_model(retry_count=retry_count, config=config)
        return RoutingDecision(
            action="commit",
            permission_tier="COMMIT_READY",
            model_tier=cur_tier,
            model_name=cur_model,
            reason="verified_commit_ready",
        )

    if consecutive_error_count >= config.circuit_breaker_threshold:
        return RoutingDecision(
            action="escalate",
            permission_tier="ESCALATED",
            model_tier=next_tier_label,
            model_name=next_model_name,
            reason=(
                f"circuit_breaker_tripped:{consecutive_error_count}/"
                f"{config.circuit_breaker_threshold}"
            ),
        )

    if tokens_used >= token_budget_max:
        return RoutingDecision(
            action="escalate",
            permission_tier="ESCALATED",
            model_tier=next_tier_label,
            model_name=next_model_name,
            reason=f"token_budget_exhausted:{tokens_used}/{token_budget_max}",
        )

    if retry_count >= max_retries:
        return RoutingDecision(
            action="escalate",
            permission_tier="ESCALATED",
            model_tier=next_tier_label,
            model_name=next_model_name,
            reason=f"max_retries_exceeded:{retry_count}/{max_retries}",
        )

    return RoutingDecision(
        action="retry",
        permission_tier="SANDBOX",
        model_tier=next_tier_label,
        model_name=next_model_name,
        reason="retry_with_feedback",
    )
