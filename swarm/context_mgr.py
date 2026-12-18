"""Mutable Harness Module #1 (Phenotype): CliffCompaction context manager.

Implements head-tail observation masking for turns older than the recent window
(default >2 turns old) plus a dynamic Turn-and-Edit Status Footer appended every turn
to prevent context bloat and agent thrashing inside the 7-Node Dual-Loop runtime.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Sequence

HARNESS_MODULE_NAME = "context_mgr.py"


def estimate_tokens(text: str) -> int:
    """Fast deterministic token estimator (~4 chars/token) for budget accounting."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 4))


@dataclass(frozen=True)
class TurnRecord:
    """Single inner-loop turn recorded before CliffCompaction."""

    turn_index: int
    role: str  # "actor", "verifier", "critic", "observation"
    content: str
    error_hash: str | None = None
    tokens_used: int = 0
    edited_modules: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class CliffCompactionConfig:
    """Parameters governing head-tail masking and status footers."""

    recent_turns_to_keep: int = 2
    head_chars: int = 160
    tail_chars: int = 120
    mask_threshold_chars: int = 320


class CliffCompactor:
    """Apply CliffCompaction protocol: mask turns >2 old and append live status footer."""

    def __init__(self, config: CliffCompactionConfig | None = None) -> None:
        self.config = config or CliffCompactionConfig()

    def mask_observation(self, text: str) -> str:
        """Apply head-tail observation masking when text exceeds mask_threshold_chars."""
        cleaned = str(text or "")
        cfg = self.config
        if len(cleaned) <= cfg.mask_threshold_chars:
            return cleaned
        head = cleaned[: cfg.head_chars]
        tail = cleaned[-cfg.tail_chars :] if cfg.tail_chars > 0 else ""
        masked_len = max(0, len(cleaned) - len(head) - len(tail))
        return f"{head}\n...[CliffCompaction masked {masked_len} chars]...\n{tail}"

    def build_status_footer(
        self,
        *,
        turn: int,
        max_turns: int,
        tokens_used: int,
        token_budget_max: int,
        retry_count: int,
        max_retries: int,
        last_error_hash: str | None,
        edited_modules: Sequence[str] = (),
        permission_tier: str = "SANDBOX",
    ) -> str:
        """Build the mandatory dynamic Turn-and-Edit Status Footer appended every turn."""
        short_hash = (last_error_hash or "none")[:16]
        mods = ",".join(edited_modules) if edited_modules else "none"
        remaining_tokens = max(0, token_budget_max - tokens_used)
        return (
            f"[TURN-STATUS] turn={turn}/{max_turns} | retries={retry_count}/{max_retries} | "
            f"tokens={tokens_used}/{token_budget_max} (rem={remaining_tokens}) | "
            f"last_error_hash={short_hash} | edited={mods} | tier={permission_tier}"
        )

    def compact_turns(
        self,
        turns: Sequence[TurnRecord],
        *,
        max_turns: int,
        tokens_used: int,
        token_budget_max: int,
        retry_count: int,
        max_retries: int,
        last_error_hash: str | None,
        edited_modules: Sequence[str] = (),
        permission_tier: str = "SANDBOX",
    ) -> tuple[list[dict[str, str]], str]:
        """Compact historical turns (>recent_turns_to_keep old) and append the status footer."""
        total = len(turns)
        keep_from = max(0, total - self.config.recent_turns_to_keep)
        compacted: list[dict[str, str]] = []

        for idx, rec in enumerate(turns):
            is_old = idx < keep_from
            content = self.mask_observation(rec.content) if is_old else rec.content
            compacted.append(
                {
                    "role": rec.role,
                    "turn": str(rec.turn_index),
                    "masked": "true" if (is_old and content != rec.content) else "false",
                    "content": content,
                }
            )

        footer = self.build_status_footer(
            turn=total,
            max_turns=max_turns,
            tokens_used=tokens_used,
            token_budget_max=token_budget_max,
            retry_count=retry_count,
            max_retries=max_retries,
            last_error_hash=last_error_hash,
            edited_modules=edited_modules,
            permission_tier=permission_tier,
        )
        return compacted, footer
