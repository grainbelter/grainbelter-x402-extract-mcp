"""Shared result and error-builder types for all deterministic micro-service tools.

Kept in a leaf module with zero dependency on `swarm.tools` or `swarm.tools_anti_re`
so any tool submodule can be imported standalone without circular imports.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from swarm.verifier import (
    VerificationIssue,
    VerificationResult,
    compute_error_hash,
)


@dataclass(frozen=True)
class ToolExecutionResult:
    """Unified deterministic outcome returned by all micro-service tools."""

    passed: bool
    tool_name: str
    data: dict[str, Any] | None
    verification: VerificationResult
    tier_used: str = "deterministic"
    model_used: str = "deterministic"
    cache_hit: bool = False


def _fail(tool_name: str, validator: str, constraint: str, message: str) -> ToolExecutionResult:
    issue = VerificationIssue(
        path="/",
        schema_path="/",
        validator=validator,
        constraint=constraint,
        message=message,
    )
    ver = VerificationResult(
        passed=False,
        data=None,
        errors=[issue],
        error_hash=compute_error_hash([issue]),
    )
    return ToolExecutionResult(passed=False, tool_name=tool_name, data=None, verification=ver)
