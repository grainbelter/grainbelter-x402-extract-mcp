"""Mutable Harness Module #2 (Phenotype): Sandboxed Actor-Computer Interface (ACI)
and physically isolated non-LLM CommitNode.

Enforces the Asymmetric Harness Boundary:
- In SANDBOX tier, write/commit/payment/treasury tools are physically absent.
- Only when the Commit/Escalation Gate transitions permission_tier to COMMIT_READY
  after Tier 1 deterministic PASS (and Tier 2 Critic PASS if enabled) may the
  non-LLM CommitNode execute.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

HARNESS_MODULE_NAME = "action_aci.py"

SANDBOX_ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "read_dom",
        "extract_json",
        "inspect_schema",
        "validate_local",
    }
)

FORBIDDEN_IN_SANDBOX: frozenset[str] = frozenset(
    {
        "write_file",
        "commit_result",
        "settle_payment",
        "sign_eip3009",
        "sweep_treasury",
        "modify_benchmark",
        "modify_verifier",
    }
)


class PermissionTierError(PermissionError):
    """Raised when an Actor or caller attempts an action forbidden at its permission tier."""


@dataclass(frozen=True)
class CommitReceipt:
    """Deterministic output produced by the non-LLM CommitNode."""

    committed: bool
    permission_tier: str
    artifact: Any
    commit_handler_result: Any | None = None
    reason: str = "committed"


class ActionACI:
    """Sandboxed Actor-Computer Interface exposing strictly read/extract actions in SANDBOX."""

    def __init__(self, permission_tier: str = "SANDBOX") -> None:
        self.permission_tier = permission_tier
        self._sandbox_tools: tuple[str, ...] = tuple(sorted(SANDBOX_ALLOWED_ACTIONS))

    def available_tools(self) -> tuple[str, ...]:
        """Return the exact tool names physically registered for the current permission tier."""
        if self.permission_tier == "SANDBOX":
            return self._sandbox_tools
        if self.permission_tier == "COMMIT_READY":
            return self._sandbox_tools + ("commit_result",)
        # ESCALATED tier has zero mutating or actor tools.
        return ()

    def assert_action_allowed(self, action_name: str) -> None:
        """Physically block forbidden actions in SANDBOX or ESCALATED tiers."""
        if self.permission_tier == "SANDBOX":
            if action_name in FORBIDDEN_IN_SANDBOX or action_name not in SANDBOX_ALLOWED_ACTIONS:
                raise PermissionTierError(
                    f"Action '{action_name}' is physically absent in SANDBOX tier."
                )
        elif self.permission_tier == "ESCALATED":
            raise PermissionTierError(
                f"Action '{action_name}' is blocked because loop is ESCALATED."
            )
        elif self.permission_tier == "COMMIT_READY":
            if action_name in FORBIDDEN_IN_SANDBOX - {"commit_result"}:
                raise PermissionTierError(
                    f"Action '{action_name}' is never exposed to the loop runtime."
                )
        else:
            raise PermissionTierError(f"Unknown permission tier: {self.permission_tier}")


class CommitNode:
    """Non-LLM deterministic commit gate.

    Executes only when permission_tier == 'COMMIT_READY', tier1_passed is True,
    and critic_verdict is None (disabled) or 'PASS'.
    """

    def execute(
        self,
        *,
        permission_tier: str,
        tier1_passed: bool,
        critic_verdict: str | None,
        artifact: Any,
        on_commit: Callable[[Any], Any] | None = None,
    ) -> CommitReceipt:
        if permission_tier != "COMMIT_READY":
            raise PermissionTierError(
                f"CommitNode requires permission_tier='COMMIT_READY', got '{permission_tier}'."
            )
        if not tier1_passed:
            raise PermissionTierError(
                "CommitNode refused execution: Tier 1 deterministic verification did not pass."
            )
        if critic_verdict is not None and critic_verdict != "PASS":
            raise PermissionTierError(
                f"CommitNode refused execution: Tier 2 Critic verdict was '{critic_verdict}'."
            )
        handler_result = on_commit(artifact) if on_commit is not None else None
        return CommitReceipt(
            committed=True,
            permission_tier="COMMIT_READY",
            artifact=artifact,
            commit_handler_result=handler_result,
            reason="non_llm_commit_succeeded",
        )


def strip_actor_history_for_critic(
    *,
    task_spec: Mapping[str, Any],
    artifact: Any,
    json_schema: Mapping[str, Any],
) -> dict[str, Any]:
    """Construct a sterile critic payload containing zero Actor CoT, turns, or retry logs."""
    return {
        "task_spec": {
            "instruction": str(task_spec.get("instruction", "")),
            "source_excerpt": str(task_spec.get("source_excerpt", "")),
        },
        "json_schema": dict(json_schema),
        "candidate_artifact": artifact,
    }
