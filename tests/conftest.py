"""Shared pytest configuration.

Legacy suites predate the x402 v2 MCP transport-spec signaling (JSON-RPC ``isError`` result
carrying ``PaymentRequired``) and assert raw HTTP 402 on ``/mcp``. They run with
``X402_MCP_PAYMENT_SIGNALING=http402`` (still a supported production mode). Tests marked
``mcp_jsonrpc_signaling`` exercise the spec-compliant default instead.
"""

from __future__ import annotations

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "mcp_jsonrpc_signaling: run with the default x402 v2 MCP-spec JSON-RPC payment-required signaling",
    )


@pytest.fixture(autouse=True)
def _mcp_payment_signaling_mode(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CDP_API_KEY_ID", raising=False)
    monkeypatch.delenv("CDP_API_KEY_SECRET", raising=False)
    if request.node.get_closest_marker("mcp_jsonrpc_signaling") is not None:
        monkeypatch.delenv("X402_MCP_PAYMENT_SIGNALING", raising=False)
    else:
        monkeypatch.setenv("X402_MCP_PAYMENT_SIGNALING", "http402")
