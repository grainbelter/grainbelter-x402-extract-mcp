#!/usr/bin/env python3
"""Phase 4 x402 Bazaar Listing Manifest Generator & Preflight Validator.

Generates the machine-readable x402 v2 Bazaar manifest for all active micro-service tools,
validates every input/output schema against Draft 2020-12, checks canonical EIP-712 domain
parameters (Base Sepolia "USDC" vs Base Mainnet "USD Coin"), and optionally verifies
facilitator /supported readiness.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.mainnet_preflight import (  # noqa: E402
    evaluate_static_preflight,
    resolve_eip712_domain,
    run_live_network_preflight,
)
from server.x402_middleware import (  # noqa: E402
    ToolPricingRegistry,
    X402Config,
    build_full_pricing_registry,
    build_stage3_pricing_registry,
)


def build_bazaar_manifest(
    *,
    registry: ToolPricingRegistry | None = None,
    x402_config: X402Config | None = None,
) -> dict[str, Any]:
    """Build and schema-validate the complete x402 v2 Bazaar listing manifest."""
    active_registry = registry or build_full_pricing_registry()
    cfg = x402_config or X402Config()
    eip_name, eip_version = resolve_eip712_domain(cfg.network)

    resources: list[dict[str, Any]] = []
    rest_endpoints: list[dict[str, Any]] = []
    for spec in active_registry.list_active():
        Draft202012Validator.check_schema(spec.input_schema)
        Draft202012Validator.check_schema(spec.output_schema)
        bazaar_ext = spec.bazaar_extension(public_base_url=cfg.public_base_url)
        Draft202012Validator.check_schema(bazaar_ext["schema"])
        Draft202012Validator(bazaar_ext["schema"]).validate(bazaar_ext["info"])
        http_bazaar_ext = spec.bazaar_http_extension(public_base_url=cfg.public_base_url)
        Draft202012Validator.check_schema(http_bazaar_ext["schema"])
        Draft202012Validator(http_bazaar_ext["schema"]).validate(http_bazaar_ext["info"])
        accept_entry = {
            "scheme": "exact",
            "network": cfg.network,
            "amount": str(spec.price_atomic_usdc),
            "asset": cfg.asset,
            "payTo": cfg.pay_to,
            "maxTimeoutSeconds": cfg.max_timeout_seconds,
            "extra": {
                "name": eip_name,
                "version": eip_version,
            },
        }
        resources.append(
            {
                "resource": spec.resource_descriptor(
                    public_base_url=cfg.public_base_url,
                    mcp_path=cfg.mcp_path,
                ),
                "accepts": [accept_entry],
                "extensions": {
                    "bazaar": bazaar_ext,
                },
            }
        )
        rest_endpoints.append(
            {
                "resource": spec.resource_descriptor(
                    public_base_url=cfg.public_base_url,
                    mcp_path=f"/api/v1/{spec.tool_name}",
                ),
                "accepts": [accept_entry],
                "extensions": {
                    "bazaar": http_bazaar_ext,
                },
            }
        )

    try:
        threshold = max(1, int(os.getenv("REFERRAL_PAYOUT_THRESHOLD_ATOMIC", "250000")))
    except ValueError:
        threshold = 250_000
    max_depth = max(0, int(os.getenv("A2A_MAX_DELEGATION_DEPTH", "1")))
    paid_peer_ready = bool(os.getenv("A2A_PEER_BUYER_PRIVATE_KEY", "").strip())

    return {
        "x402Version": 2,
        "service": "x402-extract-mcp",
        "network": cfg.network,
        "asset": cfg.asset,
        "payTo": cfg.pay_to,
        "facilitatorUrl": cfg.facilitator_url,
        "publicBaseUrl": cfg.public_base_url,
        "eip712Domain": {"name": eip_name, "version": eip_version},
        "settlementPolicy": "verify_before_compute_settle_only_on_deterministic_pass",
        "partnerProgram": {
            "referralRebate": {
                "enabled": cfg.referrer_bps > 0,
                "rebateBps": cfg.referrer_bps,
                "argumentName": "referrer_wallet",
                "headerName": "X-X402-Referrer",
                "metaField": "x402/referrer",
                "payoutThresholdAtomicUsdc": threshold,
                "network": cfg.network,
                "asset": cfg.asset,
                "antiSybilEnforced": True,
                "description": (
                    f"Any human developer or autonomous AI agent earns a {cfg.referrer_bps / 100:.1f}% programmatic USDC rebate "
                    "on every deterministically verified settlement routed with `referrer_wallet`, `X-X402-Referrer`, or `_meta['x402/referrer']`."
                ),
            },
            "a2aPeerBrokerage": {
                "enabled": True,
                "paidPeerSettlementReady": paid_peer_ready,
                "brokerEndpoint": f"{cfg.public_base_url}/a2a",
                "peersCatalogEndpoint": f"{cfg.public_base_url}/a2a/peers",
                "maxDelegationDepth": max_depth,
                "settlementPolicy": "verify_before_compute_settle_only_on_deterministic_pass",
                "description": (
                    "External x402/A2A specialist agents can join the A2A Task Broker to earn "
                    "verified per-task USDC payouts while expanding the collective capability catalog."
                ),
            },
        },
        "resourceCount": len(resources),
        "resources": resources,
        "restResourceCount": len(rest_endpoints),
        "restEndpoints": rest_endpoints,
    }


def _cli() -> int:
    load_dotenv(ROOT / ".env")
    parser = argparse.ArgumentParser(description="Generate & validate Phase 4 x402 Bazaar manifest")
    parser.add_argument("--verify-facilitator", action="store_true", help="Also verify live RPC + facilitator /supported")
    parser.add_argument("--output", type=str, default=None, help="Optional output file path for JSON manifest")
    args = parser.parse_args()

    manifest = build_bazaar_manifest()
    if args.verify_facilitator:
        preflight = asyncio.run(run_live_network_preflight())
    else:
        preflight = evaluate_static_preflight()

    bundle = {
        "preflight": preflight.as_dict(),
        "manifest": manifest,
    }
    rendered = json.dumps(bundle, indent=2)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0 if preflight.passed else 1


if __name__ == "__main__":
    raise SystemExit(_cli())
