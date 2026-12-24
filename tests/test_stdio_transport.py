"""Tests for --stdio MCP transport mode used by local stdio clients and Glama mcp-proxy."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def test_stdio_transport_handshake_and_tools_list(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONUNBUFFERED": "1",
        "LEDGER_DB_PATH": str(tmp_path / "stdio_ledger.db"),
    }
    proc = subprocess.Popen(
        [sys.executable, "-u", "-m", "server.main", "--stdio"],
        cwd=str(repo_root),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdin is not None
        assert proc.stdout is not None

        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pytest-stdio", "version": "1.0"},
            },
        }
        proc.stdin.write(json.dumps(init_req) + "\n")
        proc.stdin.flush()

        init_line = proc.stdout.readline()
        assert init_line, "Expected JSON-RPC initialize response on stdout"
        init_resp = json.loads(init_line)
        assert init_resp["id"] == 1
        assert init_resp["result"]["serverInfo"]["name"] == "x402-extract-mcp"

        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            + "\n"
        )
        proc.stdin.flush()

        tools_line = proc.stdout.readline()
        assert tools_line, "Expected JSON-RPC tools/list response on stdout"
        tools_resp = json.loads(tools_line)
        assert tools_resp["id"] == 2
        tools = tools_resp["result"]["tools"]
        assert len(tools) == 32
        tool_names = {t["name"] for t in tools}
        assert "extract_structured_json" in tool_names
        assert "firewall_payload" in tool_names
        assert "verify_checkout_guardrail" in tool_names
        assert "base_onchain_intel" in tool_names
        url_tools = {
            "extract_structured_json",
            "extract_table_json",
            "clean_html_markdown",
            "classify_content_json",
            "summarize_structured_json",
            "base_onchain_intel",
            "solana_onchain_intel",
            "crypto_market_brief",
            "audit_x402_endpoint",
            "web_research_search",
        }
        for t in tools:
            ann = t.get("annotations") or {}
            assert ann.get("readOnlyHint") is True, t["name"]
            assert ann.get("destructiveHint") is False, t["name"]
            assert ann.get("idempotentHint") is True, t["name"]
            assert ann.get("openWorldHint") is (t["name"] in url_tools), t["name"]

        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {}}) + "\n"
        )
        proc.stdin.flush()
        ping_resp = json.loads(proc.stdout.readline())
        assert ping_resp == {"jsonrpc": "2.0", "id": 3, "result": {}}

        proc.stdin.close()
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
