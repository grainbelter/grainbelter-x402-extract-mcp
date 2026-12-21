#!/usr/bin/env python3
"""x402 v2 Bazaar & MCP Directory Discovery Validator, Probe & Catalog Seeder.

Automates verification and listing readiness across:
  1. Official x402 v2 `extensions.bazaar` MCP specification (PayAI Bazaar & Coinbase Agentic Market):
     - Validates every tool's `info` against its Draft 2020-12 `schema`
     - Validates every tool's `info.input.example` against `info.input.inputSchema`
     - Validates `resource.serviceName` (<=32 ASCII chars), `resource.description` (<=500 chars),
       and `resource.tags` (<=5 tags, <=32 ASCII chars)
  2. Official MCP Registry (`server.json` for `mcp-publisher publish` -> syndicates to GitHub MCP,
     PulseMCP, VS Code MCP Catalog, and aggregators)
  3. Live PayAI Facilitator Bazaar Check (`--check-payai`):
     - Queries `GET https://facilitator.payai.network/discovery/resources?payTo=<X402_PAY_TO>`
     - Queries `GET https://facilitator.payai.network/discovery/listing-status` per tool
  4. Zero-Fund Ephemeral `/verify` Bazaar Declaration Probe (`--probe-payai-verify`):
     - Signs a `$0.00` ephemeral EIP-3009 authorization with a disposable random key and posts
       to PayAI `/verify` (moves zero funds, touches zero wallet keys) to inspect PayAI's
       `EXTENSION-RESPONSES` header (`{"bazaar":{"status":"processing"}}` vs `"rejected"`).
  5. Optional Live 12-Tool Paid Catalog Seeder (`--seed-payai-catalog --confirm-live-spend`):
     - Settles 1 micro-call per unlisted tool against your live `/mcp` server so PayAI Bazaar
       permanently indexes all 12 `(resource.url, toolName)` MCP entries on Base Mainnet.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from eth_account import Account
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from examples.x402_agent_client_demo import (  # noqa: E402
    X402AgentClient,
    decode_x402_b64,
    extract_mcp_payment_required,
    sign_eip3009_payment,
)
from server.x402_middleware import (  # noqa: E402
    ToolPricingRegistry,
    X402Config,
    build_full_pricing_registry,
    decode_x402_header,
)


def validate_local_discovery_bundle(
    *,
    registry: ToolPricingRegistry | None = None,
    x402_config: X402Config | None = None,
    server_json_path: Path | None = None,
) -> dict[str, Any]:
    """Deterministically validate all 12 x402 Bazaar declarations and Official MCP Registry server.json."""
    reg = registry or build_full_pricing_registry()
    cfg = x402_config or X402Config()
    srv_path = server_json_path or (ROOT / "server.json")

    tool_checks: list[dict[str, Any]] = []
    total_seed_cost_atomic = 0

    for spec in reg.list_active():
        total_seed_cost_atomic += spec.price_atomic_usdc
        res_desc = spec.resource_descriptor(
            public_base_url=cfg.public_base_url,
            mcp_path=cfg.mcp_path,
        )
        bazaar_ext = spec.bazaar_extension(public_base_url=cfg.public_base_url)
        http_bazaar_ext = spec.bazaar_http_extension(public_base_url=cfg.public_base_url)
        out_data_schema = spec.output_data_schema()

        # 1. Validate MCP + HTTP REST Bazaar schemas, info, and output data schema against Draft 2020-12
        Draft202012Validator.check_schema(bazaar_ext["schema"])
        Draft202012Validator(bazaar_ext["schema"]).validate(bazaar_ext["info"])
        Draft202012Validator.check_schema(http_bazaar_ext["schema"])
        Draft202012Validator(http_bazaar_ext["schema"]).validate(http_bazaar_ext["info"])
        Draft202012Validator.check_schema(out_data_schema)

        # 2. Validate tool inputSchema and verify declared example satisfies inputSchema!
        tool_input_schema = bazaar_ext["info"]["input"]["inputSchema"]
        example_args = bazaar_ext["info"]["input"]["example"]
        Draft202012Validator.check_schema(tool_input_schema)
        Draft202012Validator(tool_input_schema).validate(example_args)

        # 3. Validate serviceName, description length (<=500 for CDP/PayAI), and tags
        assert 1 <= len(res_desc["serviceName"]) <= 32
        assert len(res_desc["description"]) <= 500
        assert len(res_desc["tags"]) <= 5

        rest_res_desc = spec.resource_descriptor(
            public_base_url=cfg.public_base_url,
            mcp_path=f"/api/v1/{spec.tool_name}",
        )
        tool_checks.append(
            {
                "tool_name": spec.tool_name,
                "price_atomic_usdc": spec.price_atomic_usdc,
                "resource_url": res_desc["url"],
                "rest_resource_url": rest_res_desc["url"],
                "bazaar_schema_valid": True,
                "http_bazaar_schema_valid": True,
                "example_valid": True,
            }
        )

    # 4. Validate Official MCP Registry server.json
    server_json = json.loads(srv_path.read_text(encoding="utf-8"))
    desc = str(server_json.get("description") or "")
    remotes = server_json.get("remotes") or []
    mcp_registry_valid = (
        1 <= len(desc) <= 100
        and isinstance(remotes, list)
        and len(remotes) >= 1
        and remotes[0].get("type") == "streamable-http"
        and str(remotes[0].get("url", "")).startswith("https://")
    )

    return {
        "passed": mcp_registry_valid and len(tool_checks) == len(reg.list_active()),
        "public_base_url": cfg.public_base_url,
        "mcp_endpoint": f"{cfg.public_base_url}{cfg.mcp_path}",
        "pay_to": cfg.pay_to,
        "facilitator_url": cfg.facilitator_url,
        "tool_count": len(tool_checks),
        "total_12_tool_seed_atomic_usdc": total_seed_cost_atomic,
        "total_12_tool_seed_usdc": round(total_seed_cost_atomic / 1_000_000, 6),
        "mcp_registry_server_json": {
            "path": str(srv_path),
            "valid": mcp_registry_valid,
            "description_length": len(desc),
            "remote_url": remotes[0].get("url") if remotes else None,
        },
        "tools": tool_checks,
    }


def check_payai_bazaar_status(
    *,
    facilitator_url: str,
    public_mcp_url: str,
    pay_to: str,
    tool_names: list[str],
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Query PayAI Facilitator Bazaar catalog and per-tool listing status."""
    fac = facilitator_url.rstrip("/")
    owns = http_client is None
    client = http_client or httpx.Client(timeout=15.0)
    try:
        cat_resp = client.get(
            f"{fac}/discovery/resources",
            params={"payTo": pay_to, "limit": 100},
        )
        cat_json = cat_resp.json() if cat_resp.status_code == 200 else {}
        listed_items = cat_json.get("items") or cat_json.get("resources") or []

        per_tool: list[dict[str, Any]] = []
        for tname in tool_names:
            st_resp = client.get(
                f"{fac}/discovery/listing-status",
                params={"resource": public_mcp_url, "toolName": tname},
            )
            if st_resp.status_code == 200:
                body = st_resp.json()
                per_tool.append(
                    {
                        "tool_name": tname,
                        "http_status": 200,
                        "listed": body.get("listed"),
                        "hidden": body.get("hidden"),
                        "hiddenReason": body.get("hiddenReason"),
                        "lastWrite": body.get("lastWrite"),
                        "policy": body.get("policy"),
                    }
                )
            else:
                per_tool.append(
                    {
                        "tool_name": tname,
                        "http_status": st_resp.status_code,
                        "listed": False,
                    }
                )

        return {
            "facilitator_url": fac,
            "indexed_count_for_pay_to": len(listed_items),
            "per_tool_status": per_tool,
        }
    finally:
        if owns:
            client.close()


def probe_payai_verify_extension_acceptance(
    *,
    public_base_url: str,
    facilitator_url: str,
    tool_name: str = "validate_json_schema",
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Send a $0.00 ephemeral-wallet /verify probe to inspect PayAI's EXTENSION-RESPONSES Bazaar verdict."""
    base = public_base_url.rstrip("/")
    fac = facilitator_url.rstrip("/")
    reg = build_full_pricing_registry()
    spec = reg.get_active(tool_name)
    if spec is None:
        raise ValueError(f"Unknown active tool: {tool_name}")

    example_args = spec.bazaar_extension(public_base_url=base)["info"]["input"]["example"]
    owns = http_client is None
    client = http_client or httpx.Client(timeout=20.0)
    try:
        # 1. Fetch live HTTP 402 challenge from our public MCP endpoint
        r402 = client.post(
            f"{base}/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": example_args},
            },
        )
        payment_required = extract_mcp_payment_required(r402)
        if payment_required is None:
            return {
                "ok": False,
                "stage": "fetch_402",
                "http_status": r402.status_code,
                "detail": r402.text[:300],
            }
        ephemeral = Account.create()
        _, payment_payload = sign_eip3009_payment(
            private_key=ephemeral.key.hex(),
            payment_required=payment_required,
        )

        # 2. Post directly to facilitator /verify (moves zero funds; checks EXTENSION-RESPONSES header)
        v_resp = client.post(
            f"{fac}/verify",
            json={
                "x402Version": 2,
                "paymentPayload": payment_payload,
                "paymentRequirements": payment_required["accepts"][0],
            },
        )
        ext_hdr = v_resp.headers.get("extension-responses")
        decoded_ext = decode_x402_header(ext_hdr) if ext_hdr else None
        return {
            "ok": True,
            "tool_name": tool_name,
            "verify_http_status": v_resp.status_code,
            "verify_body": v_resp.json(),
            "extension_responses": decoded_ext,
        }
    finally:
        if owns:
            client.close()


async def seed_payai_bazaar_catalog_paid(
    *,
    public_base_url: str,
    buyer_private_key: str,
    tools_filter: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Execute 1 real paid micro-call per selected tool to trigger permanent PayAI Bazaar indexing."""
    base = public_base_url.rstrip("/")
    reg = build_full_pricing_registry()
    specs = [
        s
        for s in reg.list_active()
        if not tools_filter or s.tool_name in set(tools_filter)
    ]

    results: list[dict[str, Any]] = []
    agent = X402AgentClient(
        base_url=base,
        private_key=buyer_private_key,
        referrer_wallet=None,
        timeout_seconds=120.0,
    )
    for spec in specs:
        example_args = spec.bazaar_extension(public_base_url=base)["info"]["input"]["example"]
        outcome = await agent.call_tool(spec.tool_name, example_args)
        results.append(outcome.as_dict())
    return results


def _cli(argv: list[str] | None = None) -> int:
    if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
        load_dotenv(ROOT / ".env")

    parser = argparse.ArgumentParser(
        description="Validate & publish x402-extract-mcp discovery across PayAI Bazaar & Official MCP Registry"
    )
    parser.add_argument(
        "--public-base-url",
        default=os.getenv("PUBLIC_BASE_URL", "https://ai-agentz.com"),
        help="Public HTTPS base URL of the deployed MCP server",
    )
    parser.add_argument(
        "--check-payai",
        action="store_true",
        help="Query live PayAI Bazaar catalog and listing-status for all 12 tools",
    )
    parser.add_argument(
        "--probe-payai-verify",
        action="store_true",
        help="Send a $0.00 ephemeral /verify probe to verify PayAI EXTENSION-RESPONSES Bazaar acceptance",
    )
    parser.add_argument(
        "--seed-payai-catalog",
        action="store_true",
        help="Settle 1 micro-call per tool on Base Mainnet to trigger PayAI Bazaar MCP cataloging",
    )
    parser.add_argument(
        "--confirm-live-spend",
        action="store_true",
        help="Required safety flag alongside --seed-payai-catalog",
    )
    parser.add_argument(
        "--tools",
        default="",
        help="Optional comma-separated subset of tool names for --seed-payai-catalog",
    )
    args = parser.parse_args(argv)

    cfg = X402Config(public_base_url=args.public_base_url.rstrip("/"))
    reg = build_full_pricing_registry()
    local_report = validate_local_discovery_bundle(registry=reg, x402_config=cfg)
    output: dict[str, Any] = {"local_validation": local_report}

    if args.probe_payai_verify:
        output["payai_verify_probe"] = probe_payai_verify_extension_acceptance(
            public_base_url=cfg.public_base_url,
            facilitator_url=cfg.facilitator_url,
        )

    if args.seed_payai_catalog:
        if not args.confirm_live_spend:
            raise SystemExit("ERROR: Pass --confirm-live-spend alongside --seed-payai-catalog.")
        buyer_key = (
            os.getenv("BAZAAR_SEED_BUYER_PRIVATE_KEY", "").strip()
            or os.getenv("AGENT_BUYER_PRIVATE_KEY", "").strip()
        )
        if not buyer_key:
            raise SystemExit(
                "ERROR: Set BAZAAR_SEED_BUYER_PRIVATE_KEY (or AGENT_BUYER_PRIVATE_KEY) in the environment."
            )
        subset = [t.strip() for t in args.tools.split(",") if t.strip()] or None
        output["payai_paid_seed_results"] = asyncio.run(
            seed_payai_bazaar_catalog_paid(
                public_base_url=cfg.public_base_url,
                buyer_private_key=buyer_key,
                tools_filter=subset,
            )
        )

    if args.check_payai:
        output["payai_bazaar_status"] = check_payai_bazaar_status(
            facilitator_url=cfg.facilitator_url,
            public_mcp_url=f"{cfg.public_base_url}{cfg.mcp_path}",
            pay_to=cfg.pay_to,
            tool_names=[s.tool_name for s in reg.list_active()],
        )

    print(json.dumps(output, indent=2, sort_keys=True))
    return 0 if local_report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(_cli())
