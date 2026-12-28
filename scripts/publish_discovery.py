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
from server.cdp_auth import (  # noqa: E402
    CDP_FACILITATOR_URL,
    CdpJwtSigner,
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
    """Deterministically validate all active x402 Bazaar declarations and Official MCP Registry server.json."""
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
        "facilitator_url": cfg.facilitator_urls[0] if cfg.facilitator_urls else cfg.facilitator_url,
        "facilitator_urls": list(cfg.facilitator_urls),
        "cdp_bazaar_auth_ready": cfg.cdp_signer is not None,
        "tool_count": len(tool_checks),
        "total_12_tool_seed_atomic_usdc": total_seed_cost_atomic,
        "total_12_tool_seed_usdc": round(total_seed_cost_atomic / 1_000_000, 6),
        "total_catalog_seed_atomic_usdc": total_seed_cost_atomic,
        "total_catalog_seed_usdc": round(total_seed_cost_atomic / 1_000_000, 6),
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


def check_cdp_bazaar_status(
    *,
    pay_to: str,
    public_base_url: str,
    cdp_facilitator_url: str = CDP_FACILITATOR_URL,
    http_client: httpx.Client | None = None,
    max_pages: int = 80,
    page_limit: int = 1000,
    expected_count: int | None = None,
) -> dict[str, Any]:
    """Query Coinbase CDP x402 Bazaar public `/discovery/resources` catalog for indexed endpoints."""
    fac = cdp_facilitator_url.rstrip("/")
    norm_base = public_base_url.strip().rstrip("/").lower()
    norm_pay_to = pay_to.strip().lower()
    owns = http_client is None
    client = http_client or httpx.Client(timeout=20.0)
    matched_urls: list[str] = []
    seen_labels: set[str] = set()
    rest_urls: list[str] = []
    mcp_urls: list[str] = []
    scanned = 0
    last_status = 0
    total_catalog: int | None = None
    eff_limit = max(1, int(page_limit))

    def _ingest_items(items: list[Any]) -> None:
        nonlocal scanned
        scanned += len(items)
        for item in items:
            if not isinstance(item, dict):
                continue
            res_field = item.get("resource")
            res_url = (
                str(res_field.get("url") or "")
                if isinstance(res_field, dict)
                else str(res_field or "")
            ).strip()
            accepts = item.get("accepts") if isinstance(item.get("accepts"), list) else []
            pay_to_hit = bool(norm_pay_to) and any(
                isinstance(acc, dict)
                and str(acc.get("payTo") or "").strip().lower() == norm_pay_to
                for acc in accepts
            )
            host_hit = bool(norm_base) and res_url.lower().startswith(norm_base)
            if pay_to_hit or host_hit:
                item_type = str(item.get("type") or "").strip().lower()
                label = res_url or (item_type or "unknown")
                dedup_key = f"{item_type}:{label}"
                if dedup_key in seen_labels:
                    continue
                seen_labels.add(dedup_key)
                matched_urls.append(label)
                base_path = res_url.split("#", 1)[0].rstrip("/")
                if "/api/v1/" in res_url:
                    rest_urls.append(label)
                elif item_type == "mcp" or base_path.endswith("/mcp"):
                    mcp_urls.append(label)

    scan_complete = False
    try:
        resp0 = client.get(
            f"{fac}/discovery/resources",
            params={"limit": eff_limit, "offset": 0},
        )
        last_status = resp0.status_code
        if resp0.status_code == 200:
            scan_complete = True
            body0 = resp0.json()
            items0 = body0.get("items") or body0.get("resources") or []
            if isinstance(items0, list) and items0:
                _ingest_items(items0)
                pagination = body0.get("pagination") if isinstance(body0.get("pagination"), dict) else {}
                raw_total = pagination.get("total")
                if isinstance(raw_total, int) and raw_total > 0:
                    total_catalog = raw_total

                step = max(1, len(items0))
                remaining_budget = max(0, max_pages - 1)
                done_early = expected_count is not None and len(matched_urls) >= expected_count
                has_more = (
                    (total_catalog is not None and total_catalog > step)
                    or len(items0) >= eff_limit
                )
                if not done_early and has_more and remaining_budget > 0:
                    if total_catalog is not None and total_catalog > max_pages * step:
                        head_pages = max(1, remaining_budget // 4)
                        tail_pages = max(1, remaining_budget - head_pages)
                        head_offsets = [i * step for i in range(1, head_pages + 1)]
                        tail_start = max(
                            (head_pages + 1) * step,
                            ((total_catalog - tail_pages * step) // step) * step,
                        )
                        tail_offsets = list(range(tail_start, total_catalog + step, step))
                        offsets = sorted(set(head_offsets + tail_offsets))
                    else:
                        offsets = [i * step for i in range(1, remaining_budget + 1)]

                    for offset in offsets:
                        if total_catalog is not None and offset >= total_catalog:
                            break
                        if expected_count is not None and len(matched_urls) >= expected_count:
                            break
                        resp = client.get(
                            f"{fac}/discovery/resources",
                            params={"limit": eff_limit, "offset": offset},
                        )
                        last_status = resp.status_code
                        if resp.status_code != 200:
                            scan_complete = False
                            break
                        body = resp.json()
                        items = body.get("items") or body.get("resources") or []
                        if not isinstance(items, list) or not items:
                            break
                        _ingest_items(items)
                        if len(items) < step:
                            break

        return {
            "facilitator_url": fac,
            "http_status": last_status,
            "scan_complete": scan_complete if last_status == 200 else False,
            "catalog_total_resources": total_catalog,
            "total_catalog_scanned": scanned,
            "indexed_count_for_service": len(matched_urls),
            "indexed_rest_count": len(rest_urls),
            "indexed_mcp_count": len(mcp_urls),
            "matched_resources": sorted(matched_urls),
        }
    finally:
        if owns:
            client.close()


def probe_cdp_supported(
    *,
    cdp_signer: CdpJwtSigner | None,
    cdp_facilitator_url: str = CDP_FACILITATOR_URL,
    expected_network: str = "eip155:8453",
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Authenticate `GET /supported` against Coinbase CDP Facilitator ($0.00 cost) to verify API keys."""
    if cdp_signer is None:
        return {
            "ok": False,
            "reason": "missing_or_invalid_cdp_credentials",
            "detail": "Set CDP_API_KEY_ID and CDP_API_KEY_SECRET in .env.",
        }
    fac = cdp_facilitator_url.rstrip("/")
    target_url = f"{fac}/supported"
    headers = cdp_signer.build_auth_headers("GET", target_url)
    owns = http_client is None
    client = http_client or httpx.Client(timeout=15.0)
    try:
        resp = client.get(target_url, headers=headers)
        body: dict[str, Any] = {}
        try:
            parsed = resp.json()
            if isinstance(parsed, dict):
                body = parsed
        except Exception:
            body = {}
        kinds = body.get("kinds") if isinstance(body.get("kinds"), list) else []
        supported_networks = sorted(
            {
                str(k.get("network")).strip()
                for k in kinds
                if isinstance(k, dict) and k.get("network")
            }
        )
        norm_expected = expected_network.strip().lower()
        accepted_aliases = (
            {norm_expected, "base"} if norm_expected == "eip155:8453" else {norm_expected}
        )
        supports_expected = any(n.lower() in accepted_aliases for n in supported_networks)
        return {
            "ok": resp.status_code == 200 and supports_expected,
            "http_status": resp.status_code,
            "algorithm": cdp_signer.algorithm,
            "expected_network": expected_network,
            "supports_expected_network": supports_expected,
            "supported_networks": supported_networks,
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
    include_rest: bool = False,
    include_mcp: bool = True,
) -> list[dict[str, Any]]:
    """Execute 1 real paid micro-call per selected MCP/REST tool to trigger permanent PayAI Bazaar indexing."""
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
    if include_rest:
        for spec in specs:
            rest_body = spec.bazaar_http_extension(public_base_url=base)["info"]["input"]["body"]
            outcome = await agent.call_rest_tool(spec.tool_name, rest_body)
            results.append({"channel": "rest", **outcome.as_dict()})
    if include_mcp:
        for spec in specs:
            example_args = spec.bazaar_extension(public_base_url=base)["info"]["input"]["example"]
            outcome = await agent.call_tool(spec.tool_name, example_args)
            results.append({"channel": "mcp", **outcome.as_dict()})
    return results


async def seed_cdp_bazaar_catalog_paid(
    *,
    public_base_url: str,
    buyer_private_key: str,
    tools_filter: list[str] | None = None,
    include_rest: bool = True,
    include_mcp: bool = True,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Settle 1 micro-call per REST + MCP endpoint so Coinbase CDP Bazaar auto-indexes all 32 endpoints.

    When `buyer_private_key` controls `X402_PAY_TO`, each EIP-3009 transfer settles `payTo -> payTo`
    for $0.00 net USDC balance change (gas sponsored by CDP Facilitator) and is isolated as
    `is_self_seed=True` in `finance/ledger.db`.
    """
    base = public_base_url.rstrip("/")
    reg = build_full_pricing_registry()
    specs = [
        s
        for s in reg.list_active()
        if not tools_filter or s.tool_name in set(tools_filter)
    ]

    agent = X402AgentClient(
        base_url=base,
        private_key=buyer_private_key,
        referrer_wallet=None,
        http_client=http_client,
        timeout_seconds=120.0,
    )

    rest_results: list[dict[str, Any]] = []
    mcp_results: list[dict[str, Any]] = []

    if include_rest:
        for spec in specs:
            rest_body = spec.bazaar_http_extension(public_base_url=base)["info"]["input"]["body"]
            outcome = await agent.call_rest_tool(spec.tool_name, rest_body)
            rest_results.append(outcome.as_dict())

    if include_mcp:
        for spec in specs:
            mcp_args = spec.bazaar_extension(public_base_url=base)["info"]["input"]["example"]
            outcome = await agent.call_tool(spec.tool_name, mcp_args)
            mcp_results.append(outcome.as_dict())

    return {
        "rest_attempted": len(rest_results),
        "rest_settled_count": sum(1 for r in rest_results if r.get("settled")),
        "mcp_attempted": len(mcp_results),
        "mcp_settled_count": sum(1 for r in mcp_results if r.get("settled")),
        "rest_results": rest_results,
        "mcp_results": mcp_results,
    }


def _resolve_seed_buyer_private_key(*, for_cdp: bool = False) -> str:
    if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
        treasury_env_file = os.getenv("TREASURY_ENV_FILE", "/etc/x402-treasury.env").strip()
        if treasury_env_file and os.path.isfile(treasury_env_file) and os.access(treasury_env_file, os.R_OK):
            load_dotenv(treasury_env_file, override=False)
    receiver_key = os.getenv("SWARM_RECEIVER_PRIVATE_KEY", "").strip()
    if not for_cdp and receiver_key:
        # In dual-facilitator mode ([CDP, PayAI]), self-sending from X402_PAY_TO triggers CDP's
        # `self_send_not_allowed` failover directly onto PayAI Facilitator ($0.00 net USDC).
        return receiver_key
    explicit = (
        os.getenv("BAZAAR_SEED_BUYER_PRIVATE_KEY", "").strip()
        or os.getenv("AGENT_BUYER_PRIVATE_KEY", "").strip()
        or os.getenv("A2A_PEER_BUYER_PRIVATE_KEY", "").strip()
    )
    if explicit:
        return explicit
    if for_cdp:
        return ""
    return receiver_key


def _cli(argv: list[str] | None = None) -> int:
    if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
        load_dotenv(ROOT / ".env")

    parser = argparse.ArgumentParser(
        description="Validate & publish x402-extract-mcp discovery across Coinbase CDP Bazaar, PayAI Bazaar & Official MCP Registry"
    )
    parser.add_argument(
        "--public-base-url",
        default=os.getenv("PUBLIC_BASE_URL", "https://ai-agentz.com"),
        help="Public HTTPS base URL of the deployed MCP server",
    )
    parser.add_argument(
        "--check-payai",
        action="store_true",
        help="Query live PayAI Bazaar catalog and listing-status for all active tools",
    )
    parser.add_argument(
        "--check-cdp",
        action="store_true",
        help="Query Coinbase CDP x402 Bazaar public /discovery/resources catalog for indexed REST & MCP endpoints",
    )
    parser.add_argument(
        "--probe-payai-verify",
        action="store_true",
        help="Send a $0.00 ephemeral /verify probe to verify PayAI EXTENSION-RESPONSES Bazaar acceptance",
    )
    parser.add_argument(
        "--probe-cdp-supported",
        action="store_true",
        help="Authenticate GET /supported against Coinbase CDP Facilitator ($0.00 cost) to verify CDP API credentials",
    )
    parser.add_argument(
        "--seed-payai-catalog",
        action="store_true",
        help="Settle 1 micro-call per MCP tool on Base Mainnet to trigger PayAI Bazaar MCP cataloging",
    )
    parser.add_argument(
        "--seed-cdp-catalog",
        action="store_true",
        help="Settle 1 circular micro-call across all active REST + MCP endpoints to trigger Coinbase CDP Bazaar indexing",
    )
    parser.add_argument(
        "--rest-only",
        action="store_true",
        help="When used with --seed-cdp-catalog, seed only the REST /api/v1/<tool> endpoints",
    )
    parser.add_argument(
        "--mcp-only",
        action="store_true",
        help="When used with --seed-cdp-catalog, seed only the MCP tools/call endpoints",
    )
    parser.add_argument(
        "--confirm-live-spend",
        action="store_true",
        help="Required safety flag alongside --seed-payai-catalog or --seed-cdp-catalog",
    )
    parser.add_argument(
        "--tools",
        default="",
        help="Optional comma-separated subset of tool names for catalog seeding",
    )
    args = parser.parse_args(argv)

    cfg = X402Config(public_base_url=args.public_base_url.rstrip("/"))
    reg = build_full_pricing_registry()
    local_report = validate_local_discovery_bundle(registry=reg, x402_config=cfg)
    output: dict[str, Any] = {"local_validation": local_report}

    if args.probe_payai_verify:
        payai_fac = (
            cfg.facilitator_url
            if "payai.network" in cfg.facilitator_url
            else "https://facilitator.payai.network"
        )
        output["payai_verify_probe"] = probe_payai_verify_extension_acceptance(
            public_base_url=cfg.public_base_url,
            facilitator_url=payai_fac,
        )

    if args.probe_cdp_supported:
        output["cdp_supported_probe"] = probe_cdp_supported(
            cdp_signer=cfg.cdp_signer,
            expected_network=cfg.network,
        )

    if args.seed_payai_catalog:
        if not args.confirm_live_spend:
            raise SystemExit("ERROR: Pass --confirm-live-spend alongside --seed-payai-catalog.")
        buyer_key = _resolve_seed_buyer_private_key(for_cdp=False)
        if not buyer_key:
            raise SystemExit(
                "ERROR: Set BAZAAR_SEED_BUYER_PRIVATE_KEY (or AGENT_BUYER_PRIVATE_KEY / TREASURY_ENV_FILE) in the environment."
            )
        subset = [t.strip() for t in args.tools.split(",") if t.strip()] or None
        inc_rest = True if args.rest_only else False
        inc_mcp = False if args.rest_only else True
        output["payai_paid_seed_results"] = asyncio.run(
            seed_payai_bazaar_catalog_paid(
                public_base_url=cfg.public_base_url,
                buyer_private_key=buyer_key,
                tools_filter=subset,
                include_rest=inc_rest,
                include_mcp=inc_mcp,
            )
        )

    if args.seed_cdp_catalog:
        if not args.confirm_live_spend:
            raise SystemExit("ERROR: Pass --confirm-live-spend alongside --seed-cdp-catalog.")
        if cfg.cdp_signer is None:
            raise SystemExit(
                "ERROR: Valid CDP_API_KEY_ID and CDP_API_KEY_SECRET must be configured before --seed-cdp-catalog."
            )
        buyer_key = _resolve_seed_buyer_private_key(for_cdp=True)
        if not buyer_key:
            raise SystemExit(
                "ERROR: Coinbase CDP enforces from != payTo (`self_send_not_allowed`). Set BAZAAR_SEED_BUYER_PRIVATE_KEY (distinct from X402_PAY_TO) in TREASURY_ENV_FILE or env."
            )
        if Account.from_key(buyer_key).address.strip().lower() == cfg.pay_to.strip().lower():
            raise SystemExit(
                "ERROR: Coinbase CDP rejects self-sends (`from == payTo`). Use a distinct BAZAAR_SEED_BUYER_PRIVATE_KEY."
            )
        subset = [t.strip() for t in args.tools.split(",") if t.strip()] or None
        inc_rest = True if not args.mcp_only else False
        inc_mcp = True if not args.rest_only else False
        output["cdp_paid_seed_results"] = asyncio.run(
            seed_cdp_bazaar_catalog_paid(
                public_base_url=cfg.public_base_url,
                buyer_private_key=buyer_key,
                tools_filter=subset,
                include_rest=inc_rest,
                include_mcp=inc_mcp,
            )
        )

    if args.check_payai:
        payai_fac = (
            cfg.facilitator_url
            if "payai.network" in cfg.facilitator_url
            else "https://facilitator.payai.network"
        )
        output["payai_bazaar_status"] = check_payai_bazaar_status(
            facilitator_url=payai_fac,
            public_mcp_url=f"{cfg.public_base_url}{cfg.mcp_path}",
            pay_to=cfg.pay_to,
            tool_names=[s.tool_name for s in reg.list_active()],
        )

    if args.check_cdp:
        output["cdp_bazaar_status"] = check_cdp_bazaar_status(
            pay_to=cfg.pay_to,
            public_base_url=cfg.public_base_url,
        )

    print(json.dumps(output, indent=2, sort_keys=True))
    return 0 if local_report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(_cli())
