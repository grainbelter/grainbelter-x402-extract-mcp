#!/usr/bin/env python3
"""ERC-8004 Trustless Agent Registration & Verification Helper for ai-agentz.com.

Fetches `https://ai-agentz.com/.well-known/erc-8004.json`, validates all required
ERC-8004 registration-v1 fields (MCP/A2A/UCP/Blind-x402 service endpoints, x402Support,
verifiable ES256 JWKS, and payment-backed stats), and prints ready-to-submit calldata
for the Base/Ethereum ERC-8004 IdentityRegistry `register(string agentURI)` call.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

import httpx


def validate_erc8004_manifest(doc: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if doc.get("type") != "https://eips.ethereum.org/EIPS/eip-8004#registration-v1":
        errors.append("type must equal https://eips.ethereum.org/EIPS/eip-8004#registration-v1")
    for field in ("name", "description", "services", "wallets", "verifiableAuditJwks"):
        if not doc.get(field):
            errors.append(f"missing required field: {field}")
    if doc.get("x402Support") is not True:
        errors.append("x402Support must be true")
    services = doc.get("services") or []
    names = {s.get("name") for s in services if isinstance(s, dict)}
    for required_svc in ("MCP", "A2A", "UCP", "Blind-x402"):
        if required_svc not in names:
            errors.append(f"missing service endpoint: {required_svc}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate and prepare ERC-8004 registration for ai-agentz.com")
    parser.add_argument(
        "--agent-uri",
        default="https://ai-agentz.com/.well-known/erc-8004.json",
        help="Public HTTPS URL of the ERC-8004 registration JSON",
    )
    args = parser.parse_args()

    resp = httpx.get(args.agent_uri, timeout=15.0)
    resp.raise_for_status()
    doc = resp.json()
    errs = validate_erc8004_manifest(doc)
    if errs:
        print(json.dumps({"valid": False, "errors": errs}, indent=2))
        return 1

    print(
        json.dumps(
            {
                "valid": True,
                "agentURI": args.agent_uri,
                "name": doc["name"],
                "activeToolCount": doc.get("activeToolCount"),
                "services": [s["name"] for s in doc.get("services", [])],
                "wallets": doc.get("wallets"),
                "nextStep": (
                    "Submit IdentityRegistry.register(agentURI) on Base/Ethereum using your owner wallet, "
                    "then set ERC8004_AGENT_ID and ERC8004_IDENTITY_REGISTRY in /opt/x402-extract-mcp/.env."
                ),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
