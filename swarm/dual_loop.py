"""7-Node Dual-Loop Runtime & Tier 2 Isolated Adversarial Critic (EXP-ALIGN-AGENT-01).

Inner Execution Loop (Nodes 1-5):
  Node 1: Pre-Flight Budget Gate (token/retry caps + progressive model routing)
  Node 2: Sandboxed Actor Node (SANDBOX permission_tier; CliffCompaction; JSON-only)
  Node 3: Tier 1 Deterministic Verifier (<100ms, $0, Draft 2020-12 + error_hash)
  Node 4: Tier 2 Isolated Adversarial Critic (invoked ONLY after 100% Tier 1 PASS;
          fresh context window with Actor CoT/history physically stripped; binary rubric)
  Node 5: Commit / Escalation Gate (sets permission_tier='COMMIT_READY' -> non-LLM
          CommitNode, retries via Node 1, or trips to 'ESCALATED' with 0 debit)

Outer Evolution Loop state (`EvolutionState`) is defined here and executed by
`swarm/optimizer.py` (Nodes 6-7: Meta-Optimizer Proposer + Shadow Benchmark Gate).
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping

import httpx

from swarm.action_aci import (
    ActionACI,
    CommitNode,
    CommitReceipt,
    strip_actor_history_for_critic,
)
from swarm.context_mgr import CliffCompactor, TurnRecord, estimate_tokens
from swarm.control import (
    LoopControlConfig,
    evaluate_preflight_budget,
    route_after_verification,
)
from swarm.verifier import (
    VerificationIssue,
    VerificationResult,
    compute_error_hash,
    short_error_hash,
    verify_json_output,
    verify_payload,
)

ActorCallable = Callable[
    [dict[str, Any], str, str, list[dict[str, str]], str],
    Awaitable[str],
]
CriticCallable = Callable[[dict[str, Any]], Awaitable[str | dict[str, Any]]]

CRITIC_RUBRIC_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["verdict", "passed", "reason"],
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
        "passed": {"type": "boolean"},
        "reason": {"type": "string", "minLength": 1},
        "defects": {"type": "array", "items": {"type": "string"}},
    },
    "additionalProperties": False,
}

ADVERSARIAL_CRITIC_SYSTEM_PROMPT = (
    "You are an independent, strictly adversarial verification auditor. "
    "Assume the candidate JSON artifact may contain hallucinated values, wrong units, "
    "subtle factual contradictions against the source excerpt, or schema workarounds. "
    "You have ZERO access to the producer's reasoning. Evaluate strictly against the "
    "source excerpt and JSON schema using the mandatory binary rubric: output ONLY valid JSON "
    'with {"verdict": "PASS"|"FAIL", "passed": true|false, "reason": "...", "defects": [...]}. '
    "Return FAIL if ANY fact is unsupported, inverted, or fabricated."
)


@dataclass
class LoopState:
    """Typed inner-loop state (Nodes 1-5) matching EXP-ALIGN-AGENT-01 spec."""

    task_spec: dict[str, Any]
    artifact: Any | None = None
    tokens_used: int = 0
    token_budget_max: int = 8_000
    retry_count: int = 0
    max_retries: int = 2
    last_error_hash: str | None = None
    consecutive_error_count: int = 0
    tier1_passed: bool = False
    tier1_errors: list[dict[str, Any]] = field(default_factory=list)
    critic_verdict: str | None = None  # None | "PASS" | "FAIL"
    critic_feedback: str | None = None
    permission_tier: str = "SANDBOX"  # "SANDBOX" | "COMMIT_READY" | "ESCALATED"
    turns: list[TurnRecord] = field(default_factory=list)
    active_tier: str = "tier1_local"
    model_used: str = ""
    escalation_reason: str | None = None
    status_footers: list[str] = field(default_factory=list)


@dataclass
class EvolutionState:
    """Typed outer-loop evolution state (Nodes 6-7) matching EXP-ALIGN-AGENT-01 spec."""

    active_harness_version: str
    evolution_credits: int
    credit_threshold: int
    failure_corpus: list[str] = field(default_factory=list)
    candidate_diff: str | None = None
    target_module: str | None = None
    baseline_pass_rate: float = 0.0
    baseline_avg_tokens: float = 0.0
    candidate_pass_rate: float = 0.0
    candidate_avg_tokens: float = 0.0
    promotion_status: str = "pending"  # "pending" | "promoted" | "rejected" | "skipped"
    promotion_reason: str = ""


@dataclass(frozen=True)
class CriticOutcome:
    """Normalized binary rubric result from the Tier 2 Isolated Adversarial Critic."""

    verdict: str  # "PASS" | "FAIL"
    passed: bool
    reason: str
    defects: tuple[str, ...] = ()
    error_hash: str | None = None
    tokens_used: int = 0


@dataclass(frozen=True)
class DualLoopOutcome:
    """Complete deterministic outcome of executing the 5-node inner loop."""

    passed: bool
    committed: bool
    permission_tier: str
    data: Any | None
    state: LoopState
    verification: VerificationResult
    commit_receipt: CommitReceipt | None = None
    critic_outcome: CriticOutcome | None = None

    @property
    def short_error_hash(self) -> str | None:
        return short_error_hash(self.verification.error_hash)


def _hash_critic_failure(reason: str, defects: tuple[str, ...]) -> str:
    canonical = json.dumps(
        {"source": "tier2_critic", "reason": reason.strip().lower(), "defects": sorted(defects)},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AdversarialCritic:
    """Tier 2 Isolated Adversarial Critic invoked ONLY after 100% Tier 1 deterministic PASS.

    Runs in a fresh context window with ALL Actor chain-of-thought and turn history
    physically stripped, enforcing a strict binary PASS/FAIL JSON rubric.
    """

    def __init__(
        self,
        *,
        critic_callable: CriticCallable | None = None,
        ollama_base_url: str | None = None,
        critic_model: str | None = None,
        timeout_seconds: float = 60.0,
    ) -> None:
        self.critic_callable = critic_callable
        self.ollama_base_url = (
            ollama_base_url or os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
        ).rstrip("/")
        self.critic_model = (
            critic_model
            or os.getenv("TIER2_CRITIC_MODEL", "")
            or os.getenv("OLLAMA_MODEL", "qwen2.5:3b")
        )
        self.timeout_seconds = timeout_seconds

    async def evaluate(
        self,
        *,
        task_spec: Mapping[str, Any],
        artifact: Any,
        json_schema: Mapping[str, Any],
        http_client: httpx.AsyncClient | None = None,
    ) -> CriticOutcome:
        # Physically strip all Actor CoT, turns, retry history, and internal state.
        sterile_payload = strip_actor_history_for_critic(
            task_spec=task_spec,
            artifact=artifact,
            json_schema=json_schema,
        )
        prompt_text = json.dumps(sterile_payload, ensure_ascii=False, sort_keys=True)
        in_tokens = estimate_tokens(ADVERSARIAL_CRITIC_SYSTEM_PROMPT) + estimate_tokens(prompt_text)

        if self.critic_callable is not None:
            raw_reply = await self.critic_callable(sterile_payload)
        else:
            raw_reply = await self._call_ollama_critic(prompt_text, http_client=http_client)

        if isinstance(raw_reply, dict):
            out_tokens = estimate_tokens(json.dumps(raw_reply))
            check = verify_payload(raw_reply, CRITIC_RUBRIC_SCHEMA)
        else:
            out_tokens = estimate_tokens(str(raw_reply))
            check = verify_json_output(str(raw_reply), CRITIC_RUBRIC_SCHEMA, strip_fences=True)

        total_tokens = in_tokens + out_tokens
        if not check.passed or not isinstance(check.data, dict):
            reason = "Critic output violated binary rubric schema; failing closed."
            return CriticOutcome(
                verdict="FAIL",
                passed=False,
                reason=reason,
                defects=("malformed_critic_rubric",),
                error_hash=_hash_critic_failure(reason, ("malformed_critic_rubric",)),
                tokens_used=total_tokens,
            )

        verdict = str(check.data["verdict"])
        passed_flag = bool(check.data["passed"])
        reason = str(check.data["reason"])
        defects = tuple(str(d) for d in (check.data.get("defects") or []))

        # Fail closed if boolean flag and enum verdict disagree.
        if verdict == "PASS" and passed_flag:
            return CriticOutcome(
                verdict="PASS",
                passed=True,
                reason=reason,
                defects=(),
                error_hash=None,
                tokens_used=total_tokens,
            )

        return CriticOutcome(
            verdict="FAIL",
            passed=False,
            reason=reason,
            defects=defects,
            error_hash=_hash_critic_failure(reason, defects),
            tokens_used=total_tokens,
        )

    async def _call_ollama_critic(
        self,
        prompt_text: str,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> str:
        payload = {
            "model": self.critic_model,
            "stream": False,
            "format": CRITIC_RUBRIC_SCHEMA,
            "options": {"temperature": 0.0},
            "messages": [
                {"role": "system", "content": ADVERSARIAL_CRITIC_SYSTEM_PROMPT},
                {"role": "user", "content": prompt_text},
            ],
        }
        url = f"{self.ollama_base_url}/api/chat"
        if http_client is not None:
            resp = await http_client.post(url, json=payload, timeout=self.timeout_seconds)
        else:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.post(url, json=payload)
        resp.raise_for_status()
        body = resp.json()
        return str((body.get("message") or {}).get("content", ""))


class DualLoopRunner:
    """Executes the 5-node Inner Execution Loop with physical SANDBOX -> COMMIT_READY gating."""

    def __init__(
        self,
        *,
        actor: ActorCallable,
        control_config: LoopControlConfig | None = None,
        compactor: CliffCompactor | None = None,
        critic: AdversarialCritic | None = None,
        critic_enabled: bool | None = None,
        commit_node: CommitNode | None = None,
    ) -> None:
        self.actor = actor
        self.control_config = control_config or LoopControlConfig.from_env()
        self.compactor = compactor or CliffCompactor()
        self.critic_enabled = (
            critic_enabled
            if critic_enabled is not None
            else os.getenv("TIER2_CRITIC_ENABLED", "false").lower() == "true"
        )
        self.critic = critic or AdversarialCritic()
        self.commit_node = commit_node or CommitNode()

    async def run(
        self,
        *,
        task_spec: dict[str, Any],
        json_schema: dict[str, Any],
        on_commit: Callable[[Any], Any] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> DualLoopOutcome:
        cfg = self.control_config
        state = LoopState(
            task_spec=dict(task_spec),
            token_budget_max=cfg.token_budget_max,
            max_retries=cfg.max_retries,
            permission_tier="SANDBOX",
            model_used=cfg.tier1_model,
        )
        last_verification = VerificationResult(
            passed=False,
            data=None,
            errors=[],
            error_hash=None,
        )
        last_critic: CriticOutcome | None = None
        max_turns = cfg.max_retries + 1

        while True:
            # Node 1: Pre-Flight Budget Gate + Progressive Model Routing
            preflight = evaluate_preflight_budget(
                tokens_used=state.tokens_used,
                token_budget_max=state.token_budget_max,
                retry_count=state.retry_count,
                max_retries=state.max_retries,
                consecutive_error_count=state.consecutive_error_count,
                config=cfg,
            )
            state.active_tier = preflight.model_tier
            state.model_used = preflight.model_name
            if preflight.action == "escalate":
                state.permission_tier = "ESCALATED"
                state.escalation_reason = preflight.reason
                if not last_verification.errors:
                    issue = VerificationIssue(
                        path="/",
                        schema_path="/",
                        validator="loop_control",
                        constraint=preflight.reason,
                        message=f"Loop escalated at Node 1: {preflight.reason}",
                    )
                    last_verification = VerificationResult(
                        passed=False,
                        data=None,
                        errors=[issue],
                        error_hash=compute_error_hash([issue]),
                    )
                return DualLoopOutcome(
                    passed=False,
                    committed=False,
                    permission_tier="ESCALATED",
                    data=None,
                    state=state,
                    verification=last_verification,
                    commit_receipt=None,
                    critic_outcome=last_critic,
                )

            # Node 2: Sandboxed Actor Node (SANDBOX tier; write/commit/payment physically absent)
            aci = ActionACI(permission_tier="SANDBOX")
            aci.assert_action_allowed("extract_json")
            compacted_turns, status_footer = self.compactor.compact_turns(
                state.turns,
                max_turns=max_turns,
                tokens_used=state.tokens_used,
                token_budget_max=state.token_budget_max,
                retry_count=state.retry_count,
                max_retries=state.max_retries,
                last_error_hash=state.last_error_hash,
                permission_tier=state.permission_tier,
            )
            state.status_footers.append(status_footer)

            raw_output = await self.actor(
                state.task_spec,
                preflight.model_tier,
                preflight.model_name,
                compacted_turns,
                status_footer,
            )
            turn_tokens = estimate_tokens(status_footer) + estimate_tokens(str(raw_output))
            state.tokens_used += turn_tokens

            # Node 3: Tier 1 Deterministic Verifier (<100ms, $0)
            verification = verify_json_output(str(raw_output), json_schema, strip_fences=True)
            last_verification = verification
            state.tier1_passed = verification.passed
            state.tier1_errors = [
                {
                    "path": i.path,
                    "schema_path": i.schema_path,
                    "validator": i.validator,
                    "message": i.message,
                }
                for i in verification.errors
            ]

            current_error_hash: str | None = verification.error_hash
            if verification.passed:
                state.artifact = verification.data
                state.turns.append(
                    TurnRecord(
                        turn_index=len(state.turns) + 1,
                        role="actor",
                        content=str(raw_output),
                        error_hash=None,
                        tokens_used=turn_tokens,
                    )
                )

                # Node 4: Tier 2 Isolated Adversarial Critic (ONLY after 100% Tier 1 pass)
                if self.critic_enabled:
                    last_critic = await self.critic.evaluate(
                        task_spec=state.task_spec,
                        artifact=state.artifact,
                        json_schema=json_schema,
                        http_client=http_client,
                    )
                    state.tokens_used += last_critic.tokens_used
                    state.critic_verdict = last_critic.verdict
                    state.critic_feedback = last_critic.reason
                    if not last_critic.passed:
                        current_error_hash = last_critic.error_hash
                        issue = VerificationIssue(
                            path="/",
                            schema_path="/",
                            validator="tier2_adversarial_critic",
                            constraint=last_critic.reason,
                            message=f"Tier 2 Critic FAIL: {last_critic.reason}",
                        )
                        last_verification = VerificationResult(
                            passed=False,
                            data=None,
                            errors=[issue],
                            error_hash=current_error_hash or compute_error_hash([issue]),
                        )
                        state.turns.append(
                            TurnRecord(
                                turn_index=len(state.turns) + 1,
                                role="critic",
                                content=f"FAIL: {last_critic.reason}",
                                error_hash=current_error_hash,
                                tokens_used=last_critic.tokens_used,
                            )
                        )
            else:
                state.artifact = None
                state.critic_verdict = None
                state.critic_feedback = None
                state.turns.append(
                    TurnRecord(
                        turn_index=len(state.turns) + 1,
                        role="actor",
                        content=str(raw_output),
                        error_hash=current_error_hash,
                        tokens_used=turn_tokens,
                    )
                )

            # Track consecutive identical non-empty error_hash failures for circuit breaker
            if current_error_hash:
                if state.last_error_hash == current_error_hash:
                    state.consecutive_error_count += 1
                else:
                    state.last_error_hash = current_error_hash
                    state.consecutive_error_count = 1
            else:
                state.last_error_hash = None
                state.consecutive_error_count = 0

            # Node 5: Commit / Escalation Gate
            decision = route_after_verification(
                tier1_passed=state.tier1_passed,
                critic_enabled=self.critic_enabled,
                critic_verdict=state.critic_verdict,
                tokens_used=state.tokens_used,
                token_budget_max=state.token_budget_max,
                retry_count=state.retry_count,
                max_retries=state.max_retries,
                consecutive_error_count=state.consecutive_error_count,
                config=cfg,
            )
            state.permission_tier = decision.permission_tier

            if decision.action == "commit":
                receipt = self.commit_node.execute(
                    permission_tier=state.permission_tier,
                    tier1_passed=state.tier1_passed,
                    critic_verdict=state.critic_verdict if self.critic_enabled else None,
                    artifact=state.artifact,
                    on_commit=on_commit,
                )
                return DualLoopOutcome(
                    passed=True,
                    committed=receipt.committed,
                    permission_tier="COMMIT_READY",
                    data=receipt.artifact,
                    state=state,
                    verification=last_verification,
                    commit_receipt=receipt,
                    critic_outcome=last_critic,
                )

            if decision.action == "escalate":
                state.escalation_reason = decision.reason
                return DualLoopOutcome(
                    passed=False,
                    committed=False,
                    permission_tier="ESCALATED",
                    data=None,
                    state=state,
                    verification=last_verification,
                    commit_receipt=None,
                    critic_outcome=last_critic,
                )

            # Retry via Node 1
            state.retry_count += 1
