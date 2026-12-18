#!/usr/bin/env python3
"""Verify active local Ollama daemon and configured Tier 1 model."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from swarm.extractor import check_ollama_ready  # noqa: E402


async def _main() -> int:
    load_dotenv(ROOT / ".env")
    status = await check_ollama_ready(
        base_url=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
        model=os.getenv("OLLAMA_MODEL", "qwen2.5:3b"),
    )
    print(json.dumps(status, indent=2))
    return 0 if status["reachable"] and status["model_available"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
