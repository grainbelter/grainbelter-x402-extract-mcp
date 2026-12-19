#!/usr/bin/env python3
"""Lightweight, fail-open Antigravity lifecycle hook for Model Router telemetry.

Registered in ~/.gemini/config/hooks.json under PreInvocation and Stop so the
Antigravity Model Router side panel can display direct Antigravity / Orchestrator
(Neon, Helium, Carbon, Hydrogen) requests alongside Colab GPU and Local Ollama calls.

Always prints `{}` on stdout and exits 0 so it never blocks or slows Antigravity.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

EVENTS_FILE = Path.home() / ".gemini" / "router_events.jsonl"
HOOK_STATE_FILE = Path.home() / ".gemini" / "router_hook_state.json"
MAX_EVENTS = 300

_SECRET_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9_]{12,}|ya29\.[A-Za-z0-9._-]{16,}|AIza[0-9A-Za-z_-]{20,}"
    r"|sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_preview(text: str, max_len: int = 110) -> str:
    clean = " ".join((text or "").split())
    clean = _SECRET_RE.sub("[REDACTED]", clean)
    if len(clean) > max_len:
        return clean[: max_len - 1].rstrip() + "…"
    return clean


def _friendly_model_label(raw_model: str) -> str:
    m = (raw_model or "").strip()
    if not m or m.lower() == "auto":
        return "Antigravity Orchestrator (Auto)"
    lower = m.lower()
    if "orchestrator" in lower:
        return f"Antigravity {m}"
    if any(k in lower for k in ("neon", "helium", "carbon", "hydrogen", "gemini", "claude")):
        return m
    return f"Antigravity ({m})"


def _load_hook_state() -> dict[str, Any]:
    if not HOOK_STATE_FILE.is_file():
        return {}
    try:
        data = json.loads(HOOK_STATE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_hook_state(state: dict[str, Any]) -> None:
    HOOK_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    # Keep state tiny (last 40 conversations)
    if len(state) > 40:
        keys = list(state.keys())[-40:]
        state = {k: state[k] for k in keys}
    fd, tmp = tempfile.mkstemp(prefix=".router_hook_state.", dir=str(HOOK_STATE_FILE.parent))
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, HOOK_STATE_FILE)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _append_event(event: dict[str, Any]) -> None:
    EVENTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    existing: list[str] = []
    if EVENTS_FILE.is_file():
        try:
            existing = [
                ln for ln in EVENTS_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()
            ]
        except Exception:
            existing = []
    existing.append(json.dumps(event, separators=(",", ":")))
    if len(existing) > MAX_EVENTS:
        existing = existing[-MAX_EVENTS:]
    fd, tmp = tempfile.mkstemp(prefix=".router_events.", dir=str(EVENTS_FILE.parent))
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(existing) + "\n")
        os.replace(tmp, EVENTS_FILE)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def process_hook_payload(payload: dict[str, Any]) -> bool:
    """Process one Antigravity hook stdin payload. Returns True if an event was logged."""
    event_name = str(payload.get("hookEventName") or "").strip()
    conv_id = str(payload.get("conversationId") or "default")[:64]
    raw_model = str(payload.get("modelName") or "auto")
    model_label = _friendly_model_label(raw_model)

    if event_name == "PreInvocation":
        inv_num = payload.get("invocationNum", 0)
        try:
            inv_num_int = int(inv_num)
        except (TypeError, ValueError):
            inv_num_int = 0

        state = _load_hook_state()
        prev = state.get(conv_id) if isinstance(state.get(conv_id), dict) else {}
        prev_model = prev.get("model")

        # Log at the start of each user turn (invocationNum == 0) OR whenever
        # Orchestrator switches models mid-turn (e.g. Neon Planner -> Helium Executor).
        should_log = (inv_num_int == 0) or (prev_model is not None and prev_model != raw_model)
        state[conv_id] = {
            "model": raw_model,
            "inv": inv_num_int,
            "updated_at": _now_iso(),
        }
        _save_hook_state(state)

        if not should_log:
            return False

        reason = (
            f"Orchestrator model switch ({prev_model} -> {raw_model})"
            if inv_num_int > 0 and prev_model and prev_model != raw_model
            else "Direct Antigravity Orchestrator turn"
        )
        _append_event(
            {
                "id": f"evt_{uuid.uuid4().hex[:10]}",
                "ts": _now_iso(),
                "source": "hook",
                "target": "antigravity",
                "subtarget": "orchestrator",
                "model": model_label,
                "raw_model": raw_model,
                "gpu": None,
                "port": None,
                "complexity": "orchestrator",
                "posture": None,
                "status": "ok",
                "duration_ms": None,
                "task_preview": _sanitize_preview(str(payload.get("lastUserInput") or "")),
                "reason": reason,
                "conversation_id": conv_id,
                "invocation_num": inv_num_int,
                "cu_balance": None,
            }
        )
        return True

    if event_name == "Stop":
        # Clear per-turn last-model tracker cleanly on turn end
        state = _load_hook_state()
        if conv_id in state:
            state.pop(conv_id, None)
            _save_hook_state(state)
        return False

    return False


def main() -> int:
    try:
        raw = sys.stdin.read()
        if raw.strip():
            payload = json.loads(raw)
            if isinstance(payload, dict):
                process_hook_payload(payload)
    except Exception:
        pass
    # Strictly fail-open: always return valid empty protojson object
    sys.stdout.write("{}\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
