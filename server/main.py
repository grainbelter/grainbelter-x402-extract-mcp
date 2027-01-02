"""Stateless FastMCP x402 server exposing 26 active micro-service tools (Cleanroom, Anti-RE Shield,
x402 Trust & Extraction), A2A Task Broker (/a2a), /shield, /health, and /.well-known/* discovery.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sys
import time
from contextlib import asynccontextmanager
from html import escape as _html_escape
from typing import Any

import anyio
import httpx
import uvicorn
from dotenv import load_dotenv
from mcp import types
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from starlette.routing import Mount, Route

from finance.ledger import DuplicateTaskIdError, NoActiveWorkersError, SwarmLedger
from server.agent_card import load_or_create_signing_key, sign_agent_card
from server.mainnet_preflight import resolve_eip712_domain
from server.metrics import SwarmMetrics
from server.x402_middleware import (
    ToolPricingRegistry,
    X402Config,
    X402PaymentMiddleware,
    build_full_pricing_registry,
    build_phase1_pricing_registry,
    build_stage3_pricing_registry,
)
from swarm.a2a_broker import A2ABroker, PeerPaymentSigner
from swarm.extractor import (
    ExtractorConfig,
    SSRFBlockedError,
    StructuredExtractor,
    compute_harness_version,
)
from swarm.tools import ToolExecutionResult

if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
    load_dotenv()


_CANONICAL_PUBLIC_HOSTS = frozenset({"ai-agentz.com", "mcpmultitool.com"})
_LOCAL_DEV_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]", "testserver", "test"})


def _extract_normalized_host(headers: Any) -> str:
    """Return normalized lowercase hostname (without port) from X-Forwarded-Host or Host."""
    raw = ""
    if hasattr(headers, "get"):
        raw = str(headers.get("x-forwarded-host") or headers.get("host") or "").strip()
    if "," in raw:
        raw = raw.split(",", 1)[0].strip()
    if raw.startswith("["):
        end = raw.find("]")
        return raw[: end + 1].lower() if end != -1 else raw.lower()
    if ":" in raw:
        raw = raw.split(":", 1)[0]
    return raw.strip().lower()


def _build_transport_security(public_base_url: str | None = None) -> TransportSecuritySettings:
    """Protect localhost HTTP dev mode against DNS rebinding while allowing dual-host public HTTPS MCP clients."""
    allowed_hosts = [
        "127.0.0.1:*",
        "localhost:*",
        "[::1]:*",
        "ai-agentz.com",
        "ai-agentz.com:*",
        "mcpmultitool.com",
        "mcpmultitool.com:*",
    ]
    allowed_origins = [
        "http://127.0.0.1:*",
        "http://localhost:*",
        "http://[::1]:*",
        "https://ai-agentz.com",
        "https://ai-agentz.com:*",
        "https://mcpmultitool.com",
        "https://mcpmultitool.com:*",
    ]
    public_url = (os.getenv("PUBLIC_BASE_URL", "").strip() or (public_base_url or "").strip())
    is_public_https = False
    if public_url:
        try:
            parsed_pub = httpx.URL(public_url)
            host = parsed_pub.host
            if host and host not in ("127.0.0.1", "localhost", "::1"):
                if host not in allowed_hosts:
                    allowed_hosts.append(f"{host}:*")
                    allowed_hosts.append(host)
                if parsed_pub.scheme == "https":
                    is_public_https = True
                    if f"https://{host}" not in allowed_origins:
                        allowed_origins.append(f"https://{host}")
                        allowed_origins.append(f"https://{host}:*")
        except Exception:
            pass

    extra_origins = os.getenv("MCP_ALLOWED_ORIGINS", "").strip()
    for raw_orig in extra_origins.split(","):
        cleaned_orig = raw_orig.strip()
        if cleaned_orig and cleaned_orig not in allowed_origins:
            allowed_origins.append(cleaned_orig)

    # On public HTTPS origins (behind TLS + wildcard CORS on stateless cookie-free /mcp),
    # disable strict Origin rejection by default so browser-based x402/MCP clients
    # (Glama Inspector, x402scan, Poncho, web wallets) do not get HTTP 403 Invalid Origin.
    raw_rebinding = os.getenv("MCP_ENABLE_DNS_REBINDING_PROTECTION", "").strip().lower()
    if raw_rebinding in ("1", "true", "yes"):
        enable_rebinding = True
    elif raw_rebinding in ("0", "false", "no"):
        enable_rebinding = False
    else:
        enable_rebinding = not is_public_https

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=enable_rebinding,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


def _default_pricing_registry() -> ToolPricingRegistry:
    mode = os.getenv("SWARM_STAGE", "4").strip().lower()
    if mode == "1":
        return build_phase1_pricing_registry()
    if mode == "3":
        return build_stage3_pricing_registry()
    return build_full_pricing_registry()


def _format_mcp_tool_result(
    *,
    worker_id: str,
    prompt_version: int,
    res: ToolExecutionResult,
) -> types.CallToolResult:
    if not res.passed:
        error_payload = {
            "verified": False,
            "worker_id": worker_id,
            "tier_used": res.tier_used,
            "model_used": res.model_used,
            "cache_hit": res.cache_hit,
            "error_hash": res.verification.error_hash,
            "errors": [
                {
                    "path": issue.path,
                    "schema_path": issue.schema_path,
                    "validator": issue.validator,
                    "message": issue.message,
                }
                for issue in res.verification.errors
            ],
        }
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(error_payload))],
            isError=True,
        )

    success_payload = {
        "verified": True,
        "worker_id": worker_id,
        "prompt_version": prompt_version,
        "tier_used": res.tier_used,
        "model_used": res.model_used,
        "cache_hit": res.cache_hit,
        "data": res.data,
    }
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(success_payload))],
        structuredContent=success_payload,
        isError=False,
    )


def create_app(
    *,
    ledger: SwarmLedger | None = None,
    extractor: StructuredExtractor | None = None,
    pricing_registry: ToolPricingRegistry | None = None,
    x402_config: X402Config | None = None,
    facilitator_client: httpx.AsyncClient | None = None,
    fetch_client: httpx.AsyncClient | None = None,
    peer_payment_signer: PeerPaymentSigner | None = None,
) -> Starlette:
    """Build the stateless FastMCP + x402 + A2A Broker ASGI application."""
    active_ledger = ledger or SwarmLedger()
    active_extractor = extractor or StructuredExtractor(config=ExtractorConfig())
    active_registry = pricing_registry or _default_pricing_registry()
    active_x402 = x402_config or X402Config()
    metrics_collector = SwarmMetrics()
    active_extractor.attach_cache(active_ledger, metrics_collector)

    if not active_ledger.list_workers():
        active_ledger.register_worker(
            worker_id="tier1-ollama-primary",
            model_name=active_extractor.config.ollama_model,
        )

    broker = A2ABroker(
        ledger=active_ledger,
        extractor=active_extractor,
        pricing_registry=active_registry,
        peer_payment_signer=peer_payment_signer,
        http_client=fetch_client,
        network=active_x402.network,
    )

    mcp = FastMCP(
        name="x402-extract-mcp",
        stateless_http=True,
        json_response=True,
        streamable_http_path="/mcp",
        transport_security=_build_transport_security(active_x402.public_base_url),
    )

    async def _execute_routed_tool_raw(
        tool_name: str,
        arguments: dict[str, Any],
    ) -> tuple[str, int, ToolExecutionResult | None, str | None]:
        try:
            worker = active_ledger.route_worker_epsilon_greedy()
            worker_id = worker.worker_id
        except NoActiveWorkersError as exc:
            return "none", 1, None, str(exc)

        strategy = active_ledger.get_worker_strategy(worker_id)
        prompt_ver = strategy.prompt_version if strategy is not None else 1
        sys_prompt = strategy.system_prompt if strategy is not None else None
        harness_version = compute_harness_version(
            active_extractor.config.ollama_model,
            system_prompt=sys_prompt,
            prompt_version=prompt_ver,
        )
        res = await broker.execute_local_tool(
            tool_name=tool_name,
            arguments=arguments,
            system_prompt=sys_prompt,
            harness_version=harness_version,
        )
        return worker_id, prompt_ver, res, None

    async def _run_routed_tool(tool_name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        try:
            worker_id, prompt_ver, res, routing_error = await _execute_routed_tool_raw(
                tool_name, arguments
            )
        except (ValueError, TypeError, RecursionError) as exc:
            error_payload = {
                "verified": False,
                "worker_id": "none",
                "error_hash": "invalid_input",
                "errors": [{"validator": "input_validation", "message": f"Invalid tool input: {exc}"}],
            }
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(error_payload))],
                isError=True,
            )
        if res is None:
            error_payload = {
                "verified": False,
                "worker_id": worker_id,
                "error_hash": "no_active_workers",
                "errors": [{"validator": "routing", "message": routing_error or "No active workers"}],
            }
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(error_payload))],
                isError=True,
            )
        return _format_mcp_tool_result(
            worker_id=worker_id,
            prompt_version=prompt_ver,
            res=res,
        )

    # Register ONLY tools present and active in active_registry (preserves Phase 1 single-tool mode).
    _ann_local = types.ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )
    _ann_url = types.ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )

    if active_registry.get_active("extract_structured_json") is not None:

        @mcp.tool(
            name="extract_structured_json",
            description=(
                "Extract deterministic Draft 2020-12 JSON Schema validated data from a URL or raw HTML "
                "using Tier 1 local Ollama (format=schema, temperature=0.0). Settles x402 ONLY on PASS."
            ),
            annotations=_ann_url,
        )
        async def extract_structured_json(
            json_schema: dict[str, Any],
            url: str | None = None,
            html: str | None = None,
            instruction: str | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "extract_structured_json",
                {"json_schema": json_schema, "url": url, "html": html, "instruction": instruction},
            )

    if active_registry.get_active("extract_table_json") is not None:

        @mcp.tool(
            name="extract_table_json",
            description="Deterministically parse HTML tables into typed JSON rows verified by Draft 2020-12.",
            annotations=_ann_url,
        )
        async def extract_table_json(
            url: str | None = None,
            html: str | None = None,
            table_index: int = 0,
            min_rows: int = 1,
            required_columns: list[str] | None = None,
            coerce_types: bool = True,
            row_schema: dict[str, Any] | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "extract_table_json",
                {
                    "url": url,
                    "html": html,
                    "table_index": table_index,
                    "min_rows": min_rows,
                    "required_columns": required_columns,
                    "coerce_types": coerce_types,
                    "row_schema": row_schema,
                },
            )

    if active_registry.get_active("validate_json_schema") is not None:

        @mcp.tool(
            name="validate_json_schema",
            description="Deterministic Draft 2020-12 JSON Schema validator & SHA-256 error_hash oracle.",
            annotations=_ann_local,
        )
        async def validate_json_schema(
            payload: Any,
            json_schema: dict[str, Any],
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "validate_json_schema",
                {"payload": payload, "json_schema": json_schema},
            )

    if active_registry.get_active("clean_html_markdown") is not None:

        @mcp.tool(
            name="clean_html_markdown",
            description="Deterministic DOM cleaner returning title, headings, links, and normalized text.",
            annotations=_ann_url,
        )
        async def clean_html_markdown(
            url: str | None = None,
            html: str | None = None,
            max_chars: int = 8000,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "clean_html_markdown",
                {"url": url, "html": html, "max_chars": max_chars},
            )

    if active_registry.get_active("diff_structured_json") is not None:

        @mcp.tool(
            name="diff_structured_json",
            description="Deterministic JSON Pointer structural diff and canonical SHA-256 diff_hash.",
            annotations=_ann_local,
        )
        async def diff_structured_json(before: Any, after: Any) -> types.CallToolResult:
            return await _run_routed_tool("diff_structured_json", {"before": before, "after": after})

    if active_registry.get_active("classify_content_json") is not None:

        @mcp.tool(
            name="classify_content_json",
            description="Tier 1 local Ollama closed-set enum classifier hard-gated by Draft 2020-12 schema.",
            annotations=_ann_url,
        )
        async def classify_content_json(
            categories: list[str],
            text: str | None = None,
            html: str | None = None,
            url: str | None = None,
            instruction: str | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "classify_content_json",
                {
                    "categories": categories,
                    "text": text,
                    "html": html,
                    "url": url,
                    "instruction": instruction,
                },
            )

    if active_registry.get_active("summarize_structured_json") is not None:

        @mcp.tool(
            name="summarize_structured_json",
            description="Tier 1 local Ollama structured JSON summarizer hard-gated by Draft 2020-12 schema.",
            annotations=_ann_url,
        )
        async def summarize_structured_json(
            text: str | None = None,
            html: str | None = None,
            url: str | None = None,
            min_bullets: int = 1,
            max_bullets: int = 5,
            instruction: str | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "summarize_structured_json",
                {
                    "text": text,
                    "html": html,
                    "url": url,
                    "min_bullets": min_bullets,
                    "max_bullets": max_bullets,
                    "instruction": instruction,
                },
            )

    if active_registry.get_active("verify_x402_receipt") is not None:

        @mcp.tool(
            name="verify_x402_receipt",
            description="Cryptographically verify x402 v2 EIP-3009 PAYMENT-SIGNATURE or PAYMENT-RESPONSE.",
            annotations=_ann_local,
        )
        async def verify_x402_receipt(
            encoded_header: str,
            expected_pay_to: str | None = None,
            min_amount_atomic: int | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "verify_x402_receipt",
                {
                    "encoded_header": encoded_header,
                    "expected_pay_to": expected_pay_to,
                    "min_amount_atomic": min_amount_atomic,
                },
            )

    if active_registry.get_active("verify_checkout_guardrail") is not None:

        @mcp.tool(
            name="verify_checkout_guardrail",
            description=(
                "Pre-action financial & checkout guardrail verifying Draft 2020-12 schema plus "
                "currency/unit consistency, min<=max bounds, line-item sum reconciliation, stock bounds, "
                "balance, and max spend cap. Settles x402 ONLY on PASS."
            ),
            annotations=_ann_local,
        )
        async def verify_checkout_guardrail(
            payload: dict[str, Any],
            json_schema: dict[str, Any] | None = None,
            expected_currency: str | None = None,
            expected_unit: str | None = None,
            max_spend_cap: float | int | None = None,
            min_amount: float | int | None = None,
            max_amount: float | int | None = None,
            available_balance: float | int | None = None,
            stock_limits: dict[str, int | float] | None = None,
            tolerance: float = 0.01,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "verify_checkout_guardrail",
                {
                    "payload": payload,
                    "json_schema": json_schema,
                    "expected_currency": expected_currency,
                    "expected_unit": expected_unit,
                    "max_spend_cap": max_spend_cap,
                    "min_amount": min_amount,
                    "max_amount": max_amount,
                    "available_balance": available_balance,
                    "stock_limits": stock_limits,
                    "tolerance": tolerance,
                },
            )

    if active_registry.get_active("firewall_payload") is not None:

        @mcp.tool(
            name="firewall_payload",
            description=(
                "Cleanroom schema & contract firewall stripping prompt-injection/control noise from "
                "untrusted inputs and enforcing a strict Draft 2020-12 schema with optional referrer_wallet attribution."
            ),
            annotations=_ann_local,
        )
        async def firewall_payload(
            payload: Any,
            json_schema: dict[str, Any],
            strip_injection_noise: bool = True,
            reject_on_injection: bool = False,
            max_string_length: int = 8000,
            max_nesting_depth: int = 16,
            referrer_wallet: str | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "firewall_payload",
                {
                    "payload": payload,
                    "json_schema": json_schema,
                    "strip_injection_noise": strip_injection_noise,
                    "reject_on_injection": reject_on_injection,
                    "max_string_length": max_string_length,
                    "max_nesting_depth": max_nesting_depth,
                    "referrer_wallet": referrer_wallet,
                },
            )

    if active_registry.get_active("reconcile_consensus_records") is not None:

        @mcp.tool(
            name="reconcile_consensus_records",
            description=(
                "Multi-source consensus & reconciliation verifying entity key alignment and deterministic "
                "field-level agreement/conflict detection across exact, numeric, enum, and timestamp fields."
            ),
            annotations=_ann_local,
        )
        async def reconcile_consensus_records(
            records: list[dict[str, Any]],
            key_fields: list[str] | None = None,
            field_rules: dict[str, dict[str, Any]] | None = None,
            output_schema: dict[str, Any] | None = None,
            min_agreement_ratio: float = 0.5,
            fail_on_unresolved_conflict: bool = True,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "reconcile_consensus_records",
                {
                    "records": records,
                    "key_fields": key_fields,
                    "field_rules": field_rules,
                    "output_schema": output_schema,
                    "min_agreement_ratio": min_agreement_ratio,
                    "fail_on_unresolved_conflict": fail_on_unresolved_conflict,
                },
            )

    if active_registry.get_active("compress_fact_preserving") is not None:

        @mcp.tool(
            name="compress_fact_preserving",
            description=(
                "Fact-preserving context compressor reducing verbose text to a target character/token budget "
                "while deterministically verifying 100% verbatim retention of required facts."
            ),
            annotations=_ann_local,
        )
        async def compress_fact_preserving(
            text: str,
            max_chars: int | None = None,
            max_tokens: int | None = None,
            required_facts: list[str] | None = None,
            auto_preserve_entities: bool = True,
            case_sensitive: bool = False,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "compress_fact_preserving",
                {
                    "text": text,
                    "max_chars": max_chars,
                    "max_tokens": max_tokens,
                    "required_facts": required_facts,
                    "auto_preserve_entities": auto_preserve_entities,
                    "case_sensitive": case_sensitive,
                },
            )

    if active_registry.get_active("base_onchain_intel") is not None:

        @mcp.tool(
            name="base_onchain_intel",
            description=(
                "Live Base EVM (eip155:8453) wallet, smart-contract bytecode, transaction count, "
                "ETH balance, USDC/ERC-20 balance, block height, and gas price intelligence. Settles x402 ONLY on PASS."
            ),
            annotations=_ann_url,
        )
        async def base_onchain_intel(
            address: str,
            token_address: str | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "base_onchain_intel",
                {"address": address, "token_address": token_address},
            )

    if active_registry.get_active("solana_onchain_intel") is not None:

        @mcp.tool(
            name="solana_onchain_intel",
            description=(
                "Live Solana Mainnet (solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) wallet, SOL balance, "
                "SPL USDC ATA initialization & balance, custom SPL mint balance, program owner, "
                "recent tx activity, and slot height intelligence. Settles x402 ONLY on PASS."
            ),
            annotations=_ann_url,
        )
        async def solana_onchain_intel(
            address: str,
            mint_address: str | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "solana_onchain_intel",
                {"address": address, "mint_address": mint_address},
            )

    if active_registry.get_active("x402_cleanroom_pii_firewall") is not None:

        @mcp.tool(
            name="x402_cleanroom_pii_firewall",
            description=(
                "Zero-retention cleanroom PII, credential/secret, and prompt-injection redaction firewall. "
                "Free keyless preview via X-Cleanroom-Sandbox: true; supports Blind-x402 (RFC 9578) anonymous tokens and emits ES256 zero_retention audit receipts."
            ),
            annotations=_ann_local,
        )
        async def x402_cleanroom_pii_firewall(
            text: str,
            redact_mode: str = "mask",
            strip_prompt_injection: bool = True,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "x402_cleanroom_pii_firewall",
                {
                    "text": text,
                    "redact_mode": redact_mode,
                    "strip_prompt_injection": strip_prompt_injection,
                },
            )

    if active_registry.get_active("x402_private_financial_guardrail") is not None:

        @mcp.tool(
            name="x402_private_financial_guardrail",
            description=(
                "Zero-retention exact-Decimal financial transfer, spend-cap, replay, sanction, and "
                "counterparty concentration guardrail. Free keyless preview via X-Cleanroom-Sandbox: true; supports Blind-x402 (RFC 9578) anonymous tokens."
            ),
            annotations=_ann_local,
        )
        async def x402_private_financial_guardrail(
            transfers: list[dict[str, Any]],
            currency: str = "USDC",
            max_total_spend: str | float | int = "10000.00",
            max_single_transfer: str | float | int | None = None,
            max_counterparty_concentration_pct: float = 50.0,
            blocked_counterparties: list[str] | None = None,
            allowed_currencies: list[str] | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "x402_private_financial_guardrail",
                {
                    "transfers": transfers,
                    "currency": currency,
                    "max_total_spend": max_total_spend,
                    "max_single_transfer": max_single_transfer,
                    "max_counterparty_concentration_pct": max_counterparty_concentration_pct,
                    "blocked_counterparties": blocked_counterparties,
                    "allowed_currencies": allowed_currencies,
                },
            )

    if active_registry.get_active("x402_cleanroom_hipaa_phi_scrubber") is not None:

        @mcp.tool(
            name="x402_cleanroom_hipaa_phi_scrubber",
            description=(
                "Zero-retention HIPAA Safe Harbor (12 deterministic text PHI classes + ages >89) clinical text de-identifier. "
                "Free keyless preview via X-Cleanroom-Sandbox: true; supports Blind-x402 & XChaCha20-Poly1305."
            ),
            annotations=_ann_local,
        )
        async def x402_cleanroom_hipaa_phi_scrubber(
            clinical_text: str,
            preserve_zip3: bool = True,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "x402_cleanroom_hipaa_phi_scrubber",
                {"clinical_text": clinical_text, "preserve_zip3": preserve_zip3},
            )

    if active_registry.get_active("x402_cleanroom_secret_scanner") is not None:

        @mcp.tool(
            name="x402_cleanroom_secret_scanner",
            description=(
                "Zero-retention DevSecOps & AI agent code/config/prompt secret leak scanner (AWS, OpenAI, "
                "Anthropic, GitHub, Stripe, PEM, EVM keys, DB URIs, high-entropy tokens). Free keyless preview via X-Cleanroom-Sandbox: true."
            ),
            annotations=_ann_local,
        )
        async def x402_cleanroom_secret_scanner(
            content: str,
            check_high_entropy: bool = True,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "x402_cleanroom_secret_scanner",
                {"content": content, "check_high_entropy": check_high_entropy},
            )

    if active_registry.get_active("x402_cleanroom_contract_risk_audit") is not None:

        @mcp.tool(
            name="x402_cleanroom_contract_risk_audit",
            description=(
                "Zero-retention confidential legal/NDA/SaaS contract risk clause auditor detecting unlimited "
                "liability, AI data-training rights, IP assignment, auto-renewal, and missing DPA/caps. Free keyless preview via X-Cleanroom-Sandbox: true."
            ),
            annotations=_ann_local,
        )
        async def x402_cleanroom_contract_risk_audit(
            contract_text: str,
            contract_type: str = "saas",
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "x402_cleanroom_contract_risk_audit",
                {"contract_text": contract_text, "contract_type": contract_type},
            )

    if active_registry.get_active("x402_compliance_evidence_pack") is not None:

        @mcp.tool(
            name="x402_compliance_evidence_pack",
            description=(
                "Verify a chronological sequence of ES256 X-Swarm-Audit-Receipt JWS tokens and hash-chain "
                "links into an auditor-ready EU AI Act Art. 12 / HIPAA Safe Harbor / SOC2 evidence bundle."
            ),
            annotations=_ann_local,
        )
        async def x402_compliance_evidence_pack(
            receipts: list[str],
            framework: str = "eu_ai_act_art12",
            jwks: dict[str, Any] | None = None,
            organization_id: str | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "x402_compliance_evidence_pack",
                {
                    "receipts": receipts,
                    "framework": framework,
                    "jwks": jwks,
                    "organization_id": organization_id,
                },
            )

    if active_registry.get_active("audit_re_exposure") is not None:

        @mcp.tool(
            name="audit_re_exposure",
            description=(
                "Audit JS/TS bundles, package.json, or manifests (<= 1.5 MB) for AI reverse-engineering (REA) "
                "exposure: leaked source maps, hardcoded secrets, unguarded routes/IPC, cloneability score (0-100), "
                "and remediation patches. Requires authorized_owner=true; zero-debit-on-failure."
            ),
            annotations=_ann_local,
        )
        async def audit_re_exposure(
            artifact_content: str,
            authorized_owner: bool = False,
            artifact_type: str = "auto",
            filename: str = "",
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "audit_re_exposure",
                {
                    "artifact_content": artifact_content,
                    "authorized_owner": authorized_owner,
                    "artifact_type": artifact_type,
                    "filename": filename,
                },
            )

    if active_registry.get_active("har_clone_surface_audit") is not None:

        @mcp.tool(
            name="har_clone_surface_audit",
            description=(
                "Audit HAR network captures (<= 1.5 MB) against REA inspect_web_network_capture API "
                "reconstruction: exposed endpoints, verbose error/timing/banner oracle leaks, and copy-ready "
                "Caddy/middleware header fixes. Requires authorized_owner=true; zero-debit-on-failure."
            ),
            annotations=_ann_local,
        )
        async def har_clone_surface_audit(
            har_payload: dict[str, Any] | str,
            authorized_owner: bool = False,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "har_clone_surface_audit",
                {
                    "har_payload": har_payload,
                    "authorized_owner": authorized_owner,
                },
            )

    if active_registry.get_active("inject_clone_canaries") is not None:

        @mcp.tool(
            name="inject_clone_canaries",
            description=(
                "Inject runtime-inert deterministic clone canaries into JS/TS or JSON/OpenAPI payloads (<= 1.5 MB) "
                "and return an offline-verifiable Ed25519 ownership receipt defeating fake clean-room clone defenses. "
                "Requires authorized_owner=true; zero-debit-on-failure."
            ),
            annotations=_ann_local,
        )
        async def inject_clone_canaries(
            payload: str,
            owner_id: str,
            authorized_owner: bool = False,
            payload_format: str = "auto",
            build_id: str | None = None,
            canary_count: int = 3,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "inject_clone_canaries",
                {
                    "payload": payload,
                    "owner_id": owner_id,
                    "authorized_owner": authorized_owner,
                    "payload_format": payload_format,
                    "build_id": build_id,
                    "canary_count": canary_count,
                },
            )

    if active_registry.get_active("evaluate_agent_deliverable") is not None:

        @mcp.tool(
            name="evaluate_agent_deliverable",
            description=(
                "Neutral, deterministic, RAM-only ERC-8183 / ERC-8004 job escrow evaluator returning "
                "COMPLETE or REJECT with RFC 8785 string-decimal canonicalization, SHA-256 + Keccak-256 "
                "attestation hashes, and issuer-pinned off-chain ES256 + Ed25519 receipts. Billed on both verdicts."
            ),
            annotations=_ann_local,
        )
        async def evaluate_agent_deliverable(
            job_spec: dict[str, Any],
            provider_deliverable: Any,
            evaluation_time: str | None = None,
        ) -> types.CallToolResult:
            args: dict[str, Any] = {
                "job_spec": job_spec,
                "provider_deliverable": provider_deliverable,
            }
            if evaluation_time is not None:
                args["evaluation_time"] = evaluation_time
            return await _run_routed_tool("evaluate_agent_deliverable", args)

    if active_registry.get_active("verify_intent_mandate") is not None:

        @mcp.tool(
            name="verify_intent_mandate",
            description=(
                "Deterministic Google AP2-style IntentMandate vs. CartMandate policy verifier returning "
                "ALLOW or BLOCK with Exact-Decimal spend caps, chain/token/payee/time-window checks, "
                "anti-spoofing defense, and off-chain ES256 + Ed25519 receipts. Billed on both verdicts."
            ),
            annotations=_ann_local,
        )
        async def verify_intent_mandate(
            intent_mandate: dict[str, Any],
            proposed_action: dict[str, Any],
            verify_signature: bool = True,
            evaluation_time: str | None = None,
        ) -> types.CallToolResult:
            args: dict[str, Any] = {
                "intent_mandate": intent_mandate,
                "proposed_action": proposed_action,
                "verify_signature": verify_signature,
            }
            if evaluation_time is not None:
                args["evaluation_time"] = evaluation_time
            return await _run_routed_tool("verify_intent_mandate", args)

    if active_registry.get_active("agent_spend_policy_cosigner") is not None:

        @mcp.tool(
            name="agent_spend_policy_cosigner",
            description=(
                "Stateless non-custodial spend firewall & policy co-signer oracle returning "
                "APPROVE_COSIGN or DENY across single-tx caps, velocity limits, merchant allowlists, "
                "prompt-injection heuristics, and optional Tari Ootle confidential-budget proofs ($0.050 / 5 cr)."
            ),
            annotations=_ann_local,
        )
        async def agent_spend_policy_cosigner(
            policy: dict[str, Any],
            proposed_spend: dict[str, Any],
            recent_spend_history: list[dict[str, Any]] | None = None,
            confidential_budget_proof: dict[str, Any] | None = None,
            evaluation_time: str | None = None,
        ) -> types.CallToolResult:
            args: dict[str, Any] = {
                "policy": policy,
                "proposed_spend": proposed_spend,
            }
            if recent_spend_history is not None:
                args["recent_spend_history"] = recent_spend_history
            if confidential_budget_proof is not None:
                args["confidential_budget_proof"] = confidential_budget_proof
            if evaluation_time is not None:
                args["evaluation_time"] = evaluation_time
            return await _run_routed_tool("agent_spend_policy_cosigner", args)

    if active_registry.get_active("selective_disclosure_audit_pack") is not None:

        @mcp.tool(
            name="selective_disclosure_audit_pack",
            description=(
                "RAM-only selective-disclosure compliance & tax audit pack verifying ES256 receipts, "
                "Base/Solana/x402 logs, and optional read-only Tari Ootle View Keys (zeroized in RAM) "
                "with redaction filters and dual ES256 + Ed25519 attestation ($2.00 / 200 cr)."
            ),
            annotations=_ann_local,
        )
        async def selective_disclosure_audit_pack(
            receipts: list[Any] | None = None,
            ledger_events: list[dict[str, Any]] | None = None,
            disclosure_policy: dict[str, Any] | None = None,
            ootle_view_key_hex: str | None = None,
            ootle_confidential_outputs: list[dict[str, Any]] | None = None,
            evaluation_time: str | None = None,
        ) -> types.CallToolResult:
            args: dict[str, Any] = {}
            if receipts is not None:
                args["receipts"] = receipts
            if ledger_events is not None:
                args["ledger_events"] = ledger_events
            if disclosure_policy is not None:
                args["disclosure_policy"] = disclosure_policy
            if ootle_view_key_hex is not None:
                args["ootle_view_key_hex"] = ootle_view_key_hex
            if ootle_confidential_outputs is not None:
                args["ootle_confidential_outputs"] = ootle_confidential_outputs
            if evaluation_time is not None:
                args["evaluation_time"] = evaluation_time
            return await _run_routed_tool("selective_disclosure_audit_pack", args)

    if active_registry.get_active("ootle_template_privacy_auditor") is not None:

        @mcp.tool(
            name="ootle_template_privacy_auditor",
            description=(
                "Static-first Tari Ootle Rust template & WASM binary privacy/security linter "
                "(zero untrusted cargo build execution on host) returning privacy_score, grade, "
                "remediations, and dual ES256 + Ed25519 receipt ($0.25 / 25 cr)."
            ),
            annotations=_ann_local,
        )
        async def ootle_template_privacy_auditor(
            rust_source: str | None = None,
            wasm_base64: str | None = None,
            template_name: str | None = None,
            evaluation_time: str | None = None,
        ) -> types.CallToolResult:
            args: dict[str, Any] = {}
            if rust_source is not None:
                args["rust_source"] = rust_source
            if wasm_base64 is not None:
                args["wasm_base64"] = wasm_base64
            if template_name is not None:
                args["template_name"] = template_name
            if evaluation_time is not None:
                args["evaluation_time"] = evaluation_time
            return await _run_routed_tool("ootle_template_privacy_auditor", args)

    if active_registry.get_active("agent_kya_attestation") is not None:

        @mcp.tool(
            name="agent_kya_attestation",
            description=(
                "Accountable, revocable, zero-PII selective-disclosure Know-Your-Agent (KYA) "
                "Trust Card issuer & verifier (issue_card, verify, revoke) using caller-supplied "
                "signed proofs anchored by hash commitment at /verify ($0.10 / 10 cr)."
            ),
            annotations=types.ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=False,
                idempotentHint=False,
                openWorldHint=False,
            ),
        )
        async def agent_kya_attestation(
            operation: str,
            payload: dict[str, Any],
            evaluation_time: str | None = None,
        ) -> types.CallToolResult:
            args: dict[str, Any] = {"operation": operation, "payload": payload}
            if evaluation_time is not None:
                args["evaluation_time"] = evaluation_time
            return await _run_routed_tool("agent_kya_attestation", args)

    if active_registry.get_active("crypto_market_brief") is not None:

        @mcp.tool(
            name="crypto_market_brief",
            description=(
                "Live cross-source reconciled crypto & DeFi market brief returning USD spot prices, "
                "inter-exchange spread in bps (DefiLlama + Coinbase), and live chain DeFi TVL (Base, Ethereum, Solana, Arbitrum)."
            ),
            annotations=_ann_url,
        )
        async def crypto_market_brief(
            symbols: list[str] | None = None,
            include_chain_tvl: bool = True,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "crypto_market_brief",
                {"symbols": symbols, "include_chain_tvl": include_chain_tvl},
            )

    if active_registry.get_active("audit_x402_endpoint") is not None:

        @mcp.tool(
            name="audit_x402_endpoint",
            description=(
                "Live pre-payment x402 endpoint security auditor & quote decoder. Probes a target URL safely, "
                "decodes x402 v1/v2/MCP quotes, verifies canonical Base USDC asset & Bazaar schema, and returns risk_flags + can_pay."
            ),
            annotations=_ann_url,
        )
        async def audit_x402_endpoint(
            url: str,
            method: str = "POST",
            max_price_usd: float | None = None,
            probe_body: dict[str, Any] | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "audit_x402_endpoint",
                {
                    "url": url,
                    "method": method,
                    "max_price_usd": max_price_usd,
                    "probe_body": probe_body,
                },
            )

    if active_registry.get_active("web_research_search") is not None:

        @mcp.tool(
            name="web_research_search",
            description=(
                "Live multi-source structured web, open-source code, tech news, and academic paper search "
                "across Wikipedia, GitHub, Hacker News, and arXiv with deduplicated citations."
            ),
            annotations=_ann_url,
        )
        async def web_research_search(
            query: str,
            max_results: int = 8,
            sources: list[str] | None = None,
        ) -> types.CallToolResult:
            return await _run_routed_tool(
                "web_research_search",
                {"query": query, "max_results": max_results, "sources": sources},
            )

    # ------------------------------------------------------------------
    # Free Discovery, Health, and A2A Broker Endpoints
    # ------------------------------------------------------------------

    default_es256_path = active_ledger.db_path.parent / "agent_card_es256.pem"
    signing_bundle = load_or_create_signing_key(default_key_path=default_es256_path)
    broker.audit_signing_bundle = signing_bundle

    async def health(_request: Request) -> JSONResponse:
        active_tools = [spec.tool_name for spec in active_registry.list_active()]
        blind_stats, api_credit_stats, ledger_summary, tari_status = await anyio.to_thread.run_sync(
            lambda: (
                active_ledger.get_blind_x402_stats(),
                active_ledger.get_api_credit_stats(),
                active_ledger.get_summary(),
                __import__("server.tari_stealth", fromlist=["TariOotleWalletdClient"]).TariOotleWalletdClient().get_status_summary(),
            )
        )
        return JSONResponse(
            {
                "status": "ok",
                "service": "x402-extract-mcp",
                "version": "2.5.1",
                "phase": "4" if len(active_tools) > 8 else ("3" if len(active_tools) > 1 else "1"),
                "transport": "stateless_http_json",
                "active_tools": active_tools,
                "a2a_enabled": True,
                "ollama_max_concurrency": active_extractor.config.ollama_max_concurrency,
                "ollama_queue_timeout_seconds": active_extractor.config.ollama_queue_timeout_seconds,
                "result_cache_ttl_seconds": active_extractor.config.result_cache_ttl_seconds,
                "a2a_arbitrage_multiplier": broker.arbitrage_multiplier,
                "a2a_min_spread_atomic": broker.min_spread_atomic,
                "a2a_max_delegation_depth": broker.max_delegation_depth,
                "x402_network": active_x402.network,
                "x402_facilitator_url": (
                    active_x402.facilitator_urls[0]
                    if active_x402.facilitator_urls
                    else active_x402.facilitator_url
                ),
                "x402_facilitator_urls": list(active_x402.facilitator_urls),
                "facilitator_mode": (
                    "cdp+payai_dual"
                    if (active_x402.cdp_signer is not None and len(active_x402.facilitator_urls) > 1)
                    else ("cdp_primary" if active_x402.cdp_signer is not None else "single_or_fallback")
                ),
                "cdp_bazaar_auth_ready": active_x402.cdp_signer is not None,
                "solana_enabled": active_x402.solana_ready,
                "solana_network": active_x402.solana_network if active_x402.solana_ready else None,
                "audit_receipt_enabled": signing_bundle is not None,
                "audit_receipt_header": "X-Swarm-Audit-Receipt",
                "blind_x402_enabled": True,
                "blind_x402_discovery": f"{active_x402.public_base_url}/.well-known/blind-x402.json",
                "blind_x402": blind_stats,
                "b2b_subscriptions": api_credit_stats,
                "tari_ootle": tari_status,
                "ledger": ledger_summary,
            }
        )

    async def blind_x402_discovery(_request: Request) -> JSONResponse:
        from server.blind_x402 import build_blind_discovery_document, load_or_create_blind_rsa_key

        def _build() -> dict[str, Any]:
            _, blind_pub = load_or_create_blind_rsa_key()
            return build_blind_discovery_document(
                public_base_url=active_x402.public_base_url,
                public_key=blind_pub,
            )

        doc = await anyio.to_thread.run_sync(_build)
        return JSONResponse(doc)

    async def blind_x402_mint(request: Request) -> JSONResponse:
        """Paid Blind-x402 (RFC 9474 / RFC 9578) token minting endpoint (`POST /api/v1/blind/mint`).

        Accepts fixed USDC funding buckets (`bucket_1`=$1/100 tokens, `bucket_5`=$5/500 tokens,
        `bucket_25`=$25/2500 tokens) paid via x402 v2 (Base or Solana). Validates all blinded
        messages (length, 1 < b < n, gcd(b, n) == 1) strictly BEFORE on-chain /settle so a
        buyer's USDC can never be settled for invalid blinded inputs.
        """
        import base64 as _b64
        import math as _math
        import uuid as _uuid

        from server.blind_x402 import (
            BLIND_BUCKETS,
            BLIND_DENOMINATION_ATOMIC_USDC,
            BLIND_RSA_KEY_BYTES,
            blind_public_key_to_jwk,
            issuer_blind_sign,
            load_or_create_blind_rsa_key,
        )
        from server.x402_middleware import (
            ToolPricingSpec,
            decode_x402_header,
            encode_x402_header,
        )

        mw = getattr(request.app.state, "x402_middleware", None)
        if mw is None:
            return JSONResponse({"error": "Payment middleware unavailable."}, status_code=503)

        allowed, retry_after = mw.rate_limiter.allow(mw._extract_client_key(request.scope))
        if not allowed:
            return JSONResponse(
                {"error": "Rate limit exceeded on /api/v1/blind/mint.", "retryAfter": retry_after},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        raw_body = await request.body()
        if len(raw_body) > active_x402.max_body_bytes:
            return JSONResponse(
                {"error": f"Request payload exceeds {active_x402.max_body_bytes} bytes limit."},
                status_code=413,
            )

        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except Exception:
            return JSONResponse({"error": "Invalid JSON body."}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "Request body must be a JSON object."}, status_code=400)

        bucket_id = str(body.get("bucket_id") or "").strip()
        bucket = BLIND_BUCKETS.get(bucket_id)
        if bucket is None:
            return JSONResponse(
                {
                    "error": f"Unknown bucket_id '{bucket_id}'. Must be one of: {', '.join(BLIND_BUCKETS.keys())}.",
                    "buckets": [b.as_dict() for b in BLIND_BUCKETS.values()],
                    "example_request": {
                        "bucket_id": "bucket_1",
                        "blinded_messages": ["<base64url-encoded 256-byte RFC 9474 blinded message>"],
                    },
                    "discovery_url": f"{active_x402.public_base_url.rstrip('/')}/.well-known/blind-x402.json",
                },
                status_code=400,
            )

        blinded_b64_list = body.get("blinded_messages")
        if (
            not isinstance(blinded_b64_list, list)
            or not (1 <= len(blinded_b64_list) <= bucket.token_count)
        ):
            return JSONResponse(
                {
                    "error": f"blinded_messages must be a list of 1..{bucket.token_count} base64url-encoded 256-byte blinded messages.",
                    "example_request": {
                        "bucket_id": bucket.bucket_id,
                        "blinded_messages": ["<base64url-encoded 256-byte RFC 9474 blinded message>"],
                    },
                    "discovery_url": f"{active_x402.public_base_url.rstrip('/')}/.well-known/blind-x402.json",
                },
                status_code=400,
            )

        # Load issuer RSA key BEFORE /verify and /settle so we validate 1 < b < n and gcd(b, n) == 1 pre-settle!
        blind_priv, blind_pub = await anyio.to_thread.run_sync(load_or_create_blind_rsa_key)
        rsa_n = blind_pub.public_numbers().n

        decoded_blinded: list[bytes] = []
        for idx, raw_b64 in enumerate(blinded_b64_list):
            if not isinstance(raw_b64, str) or not raw_b64.strip():
                return JSONResponse({"error": f"blinded_messages[{idx}] must be a base64url string."}, status_code=400)
            try:
                s = raw_b64.strip()
                pad = "=" * ((4 - (len(s) % 4)) % 4)
                raw_bytes = _b64.urlsafe_b64decode(s + pad)
            except Exception as exc:
                return JSONResponse({"error": f"blinded_messages[{idx}] invalid base64url: {exc}"}, status_code=400)
            if len(raw_bytes) != BLIND_RSA_KEY_BYTES:
                return JSONResponse(
                    {"error": f"blinded_messages[{idx}] must be exactly {BLIND_RSA_KEY_BYTES} bytes."},
                    status_code=400,
                )
            b_int = int.from_bytes(raw_bytes, "big")
            if b_int <= 1 or b_int >= rsa_n or _math.gcd(b_int, rsa_n) != 1:
                return JSONResponse(
                    {"error": f"blinded_messages[{idx}] integer out of RSA modulus range or not coprime to n."},
                    status_code=400,
                )
            decoded_blinded.append(raw_bytes)

        bucket_spec = ToolPricingSpec(
            tool_name=f"blind_mint_{bucket.bucket_id}",
            price_atomic_usdc=bucket.price_atomic_usdc,
            description=bucket.label,
            input_schema={"type": "object"},
            output_schema={"type": "object"},
            active=True,
            category="privacy-cleanroom",
            tags=("x402", "blind-x402", "privacy"),
        )

        if active_x402.solana_ready and not mw._solana_discovery_attempted:
            await mw.discover_solana_support()

        raw_payment = (
            request.headers.get("payment-signature")
            or request.headers.get("x-payment")
            or ""
        ).strip()
        if not raw_payment:
            return mw._payment_required_response(
                bucket_spec,
                rpc_body=body,
                error=f"Payment required: {bucket.price_atomic_usdc} atomic USDC for {bucket.label}.",
                request_path="/api/v1/blind/mint",
                is_a2a=False,
            )

        try:
            payment_payload = decode_x402_header(raw_payment)
        except Exception as exc:
            return mw._payment_required_response(
                bucket_spec,
                rpc_body=body,
                error=f"Malformed PAYMENT-SIGNATURE header: {exc}",
                request_path="/api/v1/blind/mint",
                is_a2a=False,
            )

        requirements, pinned_fac_url, match_err = mw._match_payment_requirements(payment_payload, bucket_spec)
        if requirements is None or match_err is not None:
            return mw._payment_required_response(
                bucket_spec,
                rpc_body=body,
                error=match_err or "Payment requirements mismatch.",
                request_path="/api/v1/blind/mint",
                is_a2a=False,
            )

        fac_payload = mw._enrich_payment_payload_for_facilitator(
            payment_payload,
            bucket_spec,
            requirements,
            request_path="/api/v1/blind/mint",
            is_a2a=False,
        )
        verify_resp = await mw._post_facilitator(
            "/verify",
            {"x402Version": 2, "paymentPayload": fac_payload, "paymentRequirements": requirements},
            pinned_url=pinned_fac_url,
        )
        if not verify_resp.get("isValid"):
            return mw._payment_required_response(
                bucket_spec,
                rpc_body=body,
                error=f"Payment rejected: {verify_resp.get('invalidReason', 'invalid_payment')}",
                request_path="/api/v1/blind/mint",
                is_a2a=False,
            )

        auth_key = mw._compute_auth_key(payment_payload, requirements)
        auth_state, _cached_receipt = await anyio.to_thread.run_sync(
            lambda: active_ledger.begin_settlement_authorization(
                auth_key=auth_key,
                tool_name=bucket_spec.tool_name,
                worker_id="blind-mint",
                payer=str(verify_resp.get("payer") or "unknown"),
                amount_atomic=bucket.price_atomic_usdc,
            )
        )
        if auth_state in ("in_progress", "already_settled"):
            return JSONResponse(
                {"error": f"Duplicate or in-progress Blind-x402 mint payment authorization ({auth_state})."},
                status_code=409,
                headers={"Cache-Control": "no-store, private"},
            )

        try:
            settle_resp = await mw._post_facilitator(
                "/settle",
                {"x402Version": 2, "paymentPayload": fac_payload, "paymentRequirements": requirements},
                pinned_url=pinned_fac_url,
            )
        except Exception as exc:
            await anyio.to_thread.run_sync(
                lambda: active_ledger.fail_settlement_authorization(auth_key=auth_key)
            )
            return JSONResponse(
                {"error": f"Facilitator settlement unreachable: {type(exc).__name__}"},
                status_code=502,
                headers={"Cache-Control": "no-store, private"},
            )
        if not settle_resp.get("success"):
            fail_reason = str(settle_resp.get("errorReason") or "settlement_failed")
            await anyio.to_thread.run_sync(
                lambda: active_ledger.fail_settlement_authorization(auth_key=auth_key)
            )
            fail_receipt = {
                "x402Version": 2,
                "success": False,
                "errorReason": fail_reason,
                "network": str(requirements.get("network") or active_x402.network),
            }
            resp_402 = mw._payment_required_response(
                bucket_spec,
                rpc_body=body,
                error=f"Settlement failed: {fail_receipt['errorReason']}",
                request_path="/api/v1/blind/mint",
                is_a2a=False,
            )
            resp_402.headers["PAYMENT-RESPONSE"] = encode_x402_header(fail_receipt)
            return resp_402

        tx_hash = str(settle_resp.get("transaction") or "")
        settled_network = str(settle_resp.get("network") or requirements.get("network") or active_x402.network)
        batch_id = f"bmint-{hashlib.sha256(auth_key.encode('utf-8')).hexdigest()[:24]}"
        claimed = await anyio.to_thread.run_sync(
            lambda: active_ledger.record_blind_mint_batch(
                batch_id=batch_id,
                bucket_id=bucket.bucket_id,
                token_count=len(decoded_blinded),
                gross_atomic_usdc=bucket.price_atomic_usdc,
                network=settled_network,
                tx_hash=tx_hash,
            )
        )
        if not claimed:
            return JSONResponse(
                {"error": f"Blind-x402 mint batch '{batch_id}' has already been claimed."},
                status_code=409,
                headers={"Cache-Control": "no-store, private"},
            )

        # On-chain settlement & atomic claim succeeded -> blind-sign off event loop (never persist blinded_messages!)
        jwk = blind_public_key_to_jwk(blind_pub)
        try:
            blind_sigs = await anyio.to_thread.run_sync(
                lambda: [
                    _b64.urlsafe_b64encode(issuer_blind_sign(bm, blind_priv)).rstrip(b"=").decode("ascii")
                    for bm in decoded_blinded
                ]
            )
        except Exception as exc:
            return JSONResponse({"error": f"Blind signing error: {exc}"}, status_code=400)

        receipt_obj = {
            "x402Version": 2,
            "success": True,
            "transaction": tx_hash,
            "network": settled_network,
            "payer": str(settle_resp.get("payer") or verify_resp.get("payer") or ""),
        }
        await anyio.to_thread.run_sync(
            lambda: active_ledger.complete_settlement_authorization(
                auth_key=auth_key,
                tx_hash=tx_hash,
                receipt_json=json.dumps(receipt_obj, separators=(",", ":")),
            )
        )
        return JSONResponse(
            {
                "batch_id": batch_id,
                "bucket_id": bucket.bucket_id,
                "kid": jwk["kid"],
                "denomination_atomic_usdc": BLIND_DENOMINATION_ATOMIC_USDC,
                "token_count": len(blind_sigs),
                "blind_signatures": blind_sigs,
                "network": settled_network,
                "tx_hash": tx_hash,
            },
            headers={"PAYMENT-RESPONSE": encode_x402_header(receipt_obj), "Cache-Control": "no-store, private"},
        )

    async def blind_x402_fiat_checkout(request: Request) -> JSONResponse:
        """Create a Stripe Checkout Session (or AP2-compatible fiat checkout) to fund a Blind-x402 token bucket."""
        import httpx as _httpx

        from server.blind_x402 import BLIND_BUCKETS

        mw = getattr(request.app.state, "x402_middleware", None)
        if mw is not None:
            allowed, retry_after = mw.rate_limiter.allow(mw._extract_client_key(request.scope))
            if not allowed:
                return JSONResponse(
                    {"error": "Rate limit exceeded on /api/v1/blind/mint/fiat-checkout.", "retryAfter": retry_after},
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )

        body, err = await _read_json_dict(request)
        if body is None:
            return JSONResponse({"error": err}, status_code=400)

        bucket_id = str(body.get("bucket_id") or "").strip()
        bucket = BLIND_BUCKETS.get(bucket_id)
        if bucket is None:
            return JSONResponse(
                {
                    "error": f"Unknown bucket_id '{bucket_id}'. Must be one of: {', '.join(BLIND_BUCKETS.keys())}.",
                    "buckets": [b.as_dict() for b in BLIND_BUCKETS.values()],
                    "example_request": {"bucket_id": "bucket_1"},
                },
                status_code=400,
            )

        stripe_key = os.getenv("STRIPE_SECRET_KEY", "").strip()
        base = active_x402.public_base_url.rstrip("/")
        if not stripe_key:
            return JSONResponse(
                {
                    "status": "stripe_key_not_configured",
                    "error": (
                        "Fiat Stripe Checkout minting is ready and awaiting operator STRIPE_SECRET_KEY. "
                        "Use Base/Solana USDC at /api/v1/blind/mint or X-Cleanroom-Sandbox: true for keyless preview."
                    ),
                    "bucket": bucket.as_dict(),
                    "crypto_mint_url": f"{base}/api/v1/blind/mint",
                    "sandbox_header": "X-Cleanroom-Sandbox: true",
                },
                status_code=503,
                headers={"Cache-Control": "no-store, private"},
            )

        from urllib.parse import urlparse as _urlparse

        base_parts = _urlparse(base)

        def _same_origin_url(raw_val: Any, default_url: str) -> str | None:
            if not raw_val:
                return default_url
            cand = str(raw_val).strip()
            if "\r" in cand or "\n" in cand:
                return None
            parsed = _urlparse(cand)
            if parsed.scheme == base_parts.scheme and parsed.netloc == base_parts.netloc:
                return cand
            return None

        amount_cents = max(100, int(bucket.price_atomic_usdc // 10_000))
        default_success = f"{base}/?fiat_mint_session={{CHECKOUT_SESSION_ID}}&fiat_mint_bucket={bucket.bucket_id}"
        success_url = _same_origin_url(body.get("success_url"), default_success)
        cancel_url = _same_origin_url(body.get("cancel_url"), f"{base}/")
        if success_url is None or cancel_url is None:
            return JSONResponse(
                {"error": f"success_url and cancel_url must match same origin ({base_parts.scheme}://{base_parts.netloc})."},
                status_code=400,
                headers={"Cache-Control": "no-store, private"},
            )
        stripe_base = os.getenv("STRIPE_API_BASE_URL", "https://api.stripe.com").rstrip("/")

        form_data = {
            "mode": "payment",
            "success_url": success_url,
            "cancel_url": cancel_url,
            "line_items[0][quantity]": "1",
            "line_items[0][price_data][currency]": "usd",
            "line_items[0][price_data][unit_amount]": str(amount_cents),
            "line_items[0][price_data][product_data][name]": f"ai-agentz Blind-x402 Privacy Pack ({bucket.label})",
            "metadata[bucket_id]": bucket.bucket_id,
            "metadata[token_count]": str(bucket.token_count),
            "metadata[price_atomic_usdc]": str(bucket.price_atomic_usdc),
        }
        client = fetch_client
        owns = client is None
        if client is None:
            client = _httpx.AsyncClient(timeout=15.0)
        try:
            resp = await client.post(
                f"{stripe_base}/v1/checkout/sessions",
                data=form_data,
                headers={"Authorization": f"Bearer {stripe_key}"},
            )
            data = resp.json()
        except Exception:
            return JSONResponse(
                {"error": "Stripe Checkout service temporarily unavailable."},
                status_code=502,
                headers={"Cache-Control": "no-store, private"},
            )
        finally:
            if owns:
                await client.aclose()

        if resp.status_code >= 400 or not isinstance(data, dict) or not data.get("id"):
            return JSONResponse(
                {"error": "Stripe Checkout session creation failed."},
                status_code=502,
                headers={"Cache-Control": "no-store, private"},
            )

        session_id = str(data["id"])
        await anyio.to_thread.run_sync(
            lambda: active_ledger.record_stripe_order_created(
                session_id=session_id,
                bucket_id=bucket.bucket_id,
                token_count=bucket.token_count,
                amount_cents=amount_cents,
            )
        )

        return JSONResponse(
            {
                "provider": "stripe_checkout",
                "session_id": session_id,
                "checkout_url": str(data.get("url") or ""),
                "bucket_id": bucket.bucket_id,
                "token_count": bucket.token_count,
                "amount_usd_cents": amount_cents,
                "redeem_endpoint": f"{base}/api/v1/blind/mint/fiat-redeem",
            },
            headers={"Cache-Control": "no-store, private"},
        )

    async def blind_x402_fiat_redeem(request: Request) -> JSONResponse:
        """Redeem a paid Stripe Checkout session for unlinkable Blind-x402 (RFC 9474) tokens."""
        import base64 as _b64
        import math as _math
        import httpx as _httpx

        from server.blind_x402 import (
            BLIND_BUCKETS,
            BLIND_DENOMINATION_ATOMIC_USDC,
            BLIND_RSA_KEY_BYTES,
            blind_public_key_to_jwk,
            issuer_blind_sign,
            load_or_create_blind_rsa_key,
        )

        mw = getattr(request.app.state, "x402_middleware", None)
        if mw is not None:
            allowed, retry_after = mw.rate_limiter.allow(mw._extract_client_key(request.scope))
            if not allowed:
                return JSONResponse(
                    {"error": "Rate limit exceeded on /api/v1/blind/mint/fiat-redeem.", "retryAfter": retry_after},
                    status_code=429,
                    headers={"Retry-After": str(retry_after), "Cache-Control": "no-store, private"},
                )

        stripe_key = os.getenv("STRIPE_SECRET_KEY", "").strip()
        if not stripe_key:
            return JSONResponse({"error": "STRIPE_SECRET_KEY is not configured."}, status_code=503)

        raw_body = await request.body()
        if len(raw_body) > active_x402.max_body_bytes:
            return JSONResponse(
                {"error": f"Request payload exceeds {active_x402.max_body_bytes} bytes limit."},
                status_code=413,
            )
        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except Exception:
            return JSONResponse({"error": "Invalid JSON body."}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "Request body must be a JSON object."}, status_code=400)

        import re as _re

        session_id = str(body.get("session_id") or "").strip()
        if not session_id or not _re.fullmatch(r"cs_[A-Za-z0-9_]{8,128}", session_id):
            return JSONResponse(
                {
                    "error": "Valid Stripe session_id (cs_...) is required.",
                    "example_request": {
                        "session_id": "cs_live_example12345678",
                        "bucket_id": "bucket_1",
                        "blinded_messages": ["<base64url-encoded 256-byte RFC 9474 blinded message>"],
                    },
                },
                status_code=400,
            )

        bucket_id = str(body.get("bucket_id") or "").strip()
        bucket = BLIND_BUCKETS.get(bucket_id)
        if bucket is None:
            return JSONResponse(
                {
                    "error": f"Unknown bucket_id '{bucket_id}'. Must be one of: {', '.join(BLIND_BUCKETS.keys())}.",
                    "buckets": [b.as_dict() for b in BLIND_BUCKETS.values()],
                    "example_request": {
                        "session_id": session_id,
                        "bucket_id": "bucket_1",
                        "blinded_messages": ["<base64url-encoded 256-byte RFC 9474 blinded message>"],
                    },
                },
                status_code=400,
            )

        blinded_b64_list = body.get("blinded_messages")
        if not isinstance(blinded_b64_list, list) or not (1 <= len(blinded_b64_list) <= bucket.token_count):
            return JSONResponse(
                {
                    "error": f"blinded_messages must be a list of 1..{bucket.token_count} base64url strings.",
                    "example_request": {
                        "session_id": session_id,
                        "bucket_id": bucket.bucket_id,
                        "blinded_messages": ["<base64url-encoded 256-byte RFC 9474 blinded message>"],
                    },
                },
                status_code=400,
            )

        blind_priv, blind_pub = await anyio.to_thread.run_sync(load_or_create_blind_rsa_key)
        rsa_n = blind_pub.public_numbers().n
        decoded_blinded: list[bytes] = []
        for idx, raw_b64 in enumerate(blinded_b64_list):
            if not isinstance(raw_b64, str) or not raw_b64.strip():
                return JSONResponse({"error": f"blinded_messages[{idx}] must be a base64url string."}, status_code=400)
            try:
                s = raw_b64.strip()
                raw_bytes = _b64.urlsafe_b64decode(s + "=" * ((4 - (len(s) % 4)) % 4))
            except Exception as exc:
                return JSONResponse({"error": f"blinded_messages[{idx}] invalid base64url: {exc}"}, status_code=400)
            if len(raw_bytes) != BLIND_RSA_KEY_BYTES:
                return JSONResponse(
                    {"error": f"blinded_messages[{idx}] must be exactly {BLIND_RSA_KEY_BYTES} bytes."},
                    status_code=400,
                )
            b_int = int.from_bytes(raw_bytes, "big")
            if b_int <= 1 or b_int >= rsa_n or _math.gcd(b_int, rsa_n) != 1:
                return JSONResponse(
                    {"error": f"blinded_messages[{idx}] out of RSA modulus range or not coprime to n."},
                    status_code=400,
                )
            decoded_blinded.append(raw_bytes)

        stripe_base = os.getenv("STRIPE_API_BASE_URL", "https://api.stripe.com").rstrip("/")
        client = fetch_client
        owns = client is None
        if client is None:
            client = _httpx.AsyncClient(timeout=15.0)
        try:
            resp = await client.get(
                f"{stripe_base}/v1/checkout/sessions/{session_id}",
                headers={"Authorization": f"Bearer {stripe_key}"},
            )
            sess = resp.json()
        except Exception:
            return JSONResponse(
                {"error": "Stripe verification service temporarily unavailable."},
                status_code=502,
                headers={"Cache-Control": "no-store, private"},
            )
        finally:
            if owns:
                await client.aclose()

        if resp.status_code != 200 or not isinstance(sess, dict):
            return JSONResponse(
                {"error": "Stripe Checkout session not found or invalid."},
                status_code=402,
                headers={"Cache-Control": "no-store, private"},
            )
        if str(sess.get("payment_status") or "").lower() != "paid":
            return JSONResponse(
                {"error": f"Stripe session is not paid (payment_status={sess.get('payment_status')})."},
                status_code=402,
                headers={"Cache-Control": "no-store, private"},
            )
        sess_status = str(sess.get("status") or "").strip().lower()
        if sess_status != "complete":
            return JSONResponse(
                {"error": f"Stripe session is not complete (status={sess_status or 'missing'})."},
                status_code=402,
                headers={"Cache-Control": "no-store, private"},
            )
        sess_mode = str(sess.get("mode") or "").strip().lower()
        if sess_mode != "payment":
            return JSONResponse(
                {"error": "Stripe session mode must be 'payment'."},
                status_code=400,
                headers={"Cache-Control": "no-store, private"},
            )
        sess_currency = str(sess.get("currency") or "").lower()
        if sess_currency != "usd":
            return JSONResponse(
                {"error": "Stripe session currency must be 'usd'."},
                status_code=402,
                headers={"Cache-Control": "no-store, private"},
            )
        sess_meta = sess.get("metadata") if isinstance(sess.get("metadata"), dict) else {}
        actual_bucket_id = str(sess_meta.get("bucket_id") or "")
        if actual_bucket_id != bucket.bucket_id:
            err_payload: dict[str, Any] = {
                "error": "Stripe session missing or mismatched metadata.bucket_id.",
            }
            if actual_bucket_id in BLIND_BUCKETS:
                err_payload["expected_bucket_id"] = actual_bucket_id
                err_payload["expected_token_count"] = BLIND_BUCKETS[actual_bucket_id].token_count
            return JSONResponse(
                err_payload,
                status_code=400,
                headers={"Cache-Control": "no-store, private"},
            )
        expected_cents = max(100, int(bucket.price_atomic_usdc // 10_000))
        if int(sess.get("amount_total") or 0) < expected_cents:
            return JSONResponse(
                {"error": "Stripe paid amount is below requested bucket price."},
                status_code=402,
                headers={"Cache-Control": "no-store, private"},
            )

        # Atomically claim this Stripe session_id in blind_mint_batches so it can never be double-redeemed
        batch_id = f"stripe-{session_id}"
        claimed = await anyio.to_thread.run_sync(
            lambda: active_ledger.record_blind_mint_batch(
                batch_id=batch_id,
                bucket_id=bucket.bucket_id,
                token_count=len(decoded_blinded),
                gross_atomic_usdc=bucket.price_atomic_usdc,
                network="fiat:stripe",
                tx_hash=f"stripe:{session_id}",
            )
        )
        if not claimed:
            return JSONResponse(
                {"error": f"Stripe session '{session_id}' has already been redeemed for Blind-x402 tokens."},
                status_code=409,
                headers={"Cache-Control": "no-store, private"},
            )

        await anyio.to_thread.run_sync(
            lambda: active_ledger.mark_stripe_order_redeemed(
                session_id=session_id,
                bucket_id=bucket.bucket_id,
                token_count=len(decoded_blinded),
                amount_cents=expected_cents,
            )
        )

        jwk = blind_public_key_to_jwk(blind_pub)
        blind_sigs = await anyio.to_thread.run_sync(
            lambda: [
                _b64.urlsafe_b64encode(issuer_blind_sign(bm, blind_priv)).rstrip(b"=").decode("ascii")
                for bm in decoded_blinded
            ]
        )
        return JSONResponse(
            {
                "batch_id": batch_id,
                "bucket_id": bucket.bucket_id,
                "kid": jwk["kid"],
                "denomination_atomic_usdc": BLIND_DENOMINATION_ATOMIC_USDC,
                "token_count": len(blind_sigs),
                "blind_signatures": blind_sigs,
                "network": "fiat:stripe",
                "tx_hash": f"stripe:{session_id}",
            },
            headers={"Cache-Control": "no-store, private"},
        )

    def _verify_stripe_webhook_signature(
        raw_body: bytes,
        sig_header: str,
        secret: str,
        *,
        tolerance_seconds: int = 300,
    ) -> tuple[bool, str]:
        """Verify Stripe-Signature HMAC-SHA256 header (`t=...,v1=...`) with timestamp freshness."""
        if not sig_header or not secret:
            return False, "Missing Stripe-Signature header or webhook secret."
        timestamp: int | None = None
        v1_sigs: list[str] = []
        for part in sig_header.split(","):
            kv = part.strip().split("=", 1)
            if len(kv) != 2:
                continue
            k, v = kv[0].strip(), kv[1].strip()
            if k == "t":
                try:
                    timestamp = int(v)
                except ValueError:
                    return False, "Invalid Stripe-Signature timestamp."
            elif k == "v1" and v:
                v1_sigs.append(v)
        if timestamp is None or not v1_sigs:
            return False, "Stripe-Signature missing 't' or 'v1' components."
        if abs(int(time.time()) - timestamp) > max(30, int(tolerance_seconds)):
            return False, "Stripe-Signature timestamp outside tolerance window."
        signed_payload = f"{timestamp}.".encode("ascii") + raw_body
        expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        if not any(hmac.compare_digest(expected, cand) for cand in v1_sigs):
            return False, "Invalid Stripe-Signature HMAC digest."
        return True, "ok"

    async def stripe_webhook(request: Request) -> JSONResponse:
        """HMAC-verified Stripe Webhook (`POST /api/v1/stripe/webhook`) for paid Checkout reconciliation."""
        from server.blind_x402 import BLIND_BUCKETS

        webhook_secret = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()
        if not webhook_secret:
            return JSONResponse(
                {"error": "STRIPE_WEBHOOK_SECRET is not configured."},
                status_code=503,
                headers={"Cache-Control": "no-store, private"},
            )

        raw_body = await request.body()
        if len(raw_body) > active_x402.max_body_bytes:
            return JSONResponse(
                {"error": "Webhook payload exceeds size limit."},
                status_code=413,
                headers={"Cache-Control": "no-store, private"},
            )

        sig_header = request.headers.get("stripe-signature", "").strip()
        ok, reason = _verify_stripe_webhook_signature(raw_body, sig_header, webhook_secret)
        if not ok:
            return JSONResponse(
                {"error": reason},
                status_code=400,
                headers={"Cache-Control": "no-store, private"},
            )

        try:
            event = json.loads(raw_body.decode("utf-8"))
        except Exception:
            return JSONResponse(
                {"error": "Invalid JSON webhook body."},
                status_code=400,
                headers={"Cache-Control": "no-store, private"},
            )
        if not isinstance(event, dict):
            return JSONResponse(
                {"error": "Webhook event must be a JSON object."},
                status_code=400,
                headers={"Cache-Control": "no-store, private"},
            )

        event_id = str(event.get("id") or "").strip()
        event_type = str(event.get("type") or "").strip()
        data_obj = event.get("data", {}).get("object") if isinstance(event.get("data"), dict) else None
        handled = False

        if event_type in ("checkout.session.completed", "checkout.session.async_payment_succeeded") and isinstance(data_obj, dict):
            mode = str(data_obj.get("mode") or "").strip().lower()
            payment_status = str(data_obj.get("payment_status") or "").strip().lower()
            session_id = str(data_obj.get("id") or "").strip()
            meta = data_obj.get("metadata") if isinstance(data_obj.get("metadata"), dict) else {}
            bucket_id = str(meta.get("bucket_id") or "").strip()
            if mode == "payment" and payment_status == "paid" and session_id and bucket_id in BLIND_BUCKETS:
                bucket = BLIND_BUCKETS[bucket_id]
                amount_cents = int(data_obj.get("amount_total") or max(100, int(bucket.price_atomic_usdc // 10_000)))
                payment_intent = str(data_obj.get("payment_intent") or "").strip()
                await anyio.to_thread.run_sync(
                    lambda: active_ledger.mark_stripe_order_paid(
                        session_id=session_id,
                        bucket_id=bucket.bucket_id,
                        token_count=bucket.token_count,
                        amount_cents=amount_cents,
                        payment_intent_id=payment_intent,
                        stripe_event_id=event_id,
                    )
                )
                handled = True
        elif event_type == "invoice.paid" and isinstance(data_obj, dict):
            parent_obj = data_obj.get("parent") if isinstance(data_obj.get("parent"), dict) else {}
            parent_sub = (
                parent_obj.get("subscription_details")
                if isinstance(parent_obj.get("subscription_details"), dict)
                else {}
            )
            sub_id = str(data_obj.get("subscription") or parent_sub.get("subscription") or "").strip()
            inv_id = str(data_obj.get("id") or "").strip()
            billing_reason = str(data_obj.get("billing_reason") or "").strip().lower()
            amount_paid = int(data_obj.get("amount_paid") or 0)
            period_end: int | None = None
            lines_obj = data_obj.get("lines") if isinstance(data_obj.get("lines"), dict) else {}
            line_items = lines_obj.get("data") if isinstance(lines_obj.get("data"), list) else []
            if line_items and isinstance(line_items[0], dict):
                period = line_items[0].get("period") if isinstance(line_items[0].get("period"), dict) else {}
                if period.get("end"):
                    try:
                        period_end = int(period["end"])
                    except (TypeError, ValueError):
                        period_end = None
            if sub_id and inv_id and billing_reason != "subscription_create":
                refilled = await anyio.to_thread.run_sync(
                    lambda: active_ledger.refill_api_credit_key_by_subscription(
                        stripe_subscription_id=sub_id,
                        period_end_at=period_end,
                        gross_atomic_usdc=max(0, amount_paid * 10_000),
                        invoice_id=inv_id,
                    )
                )
                handled = bool(refilled)
        elif event_type == "customer.subscription.updated" and isinstance(data_obj, dict):
            from server.billing import SUBSCRIPTION_PLANS

            sub_id = str(data_obj.get("id") or "").strip()
            sub_status_raw = str(data_obj.get("status") or "").strip().lower()
            mapped_status = (
                "active"
                if sub_status_raw in ("active", "trialing")
                else ("past_due" if sub_status_raw in ("past_due", "unpaid") else ("canceled" if sub_status_raw == "canceled" else None))
            )
            resolved_plan_id: str | None = None
            resolved_allowance: int | None = None
            meta = data_obj.get("metadata") if isinstance(data_obj.get("metadata"), dict) else {}
            meta_plan = str(meta.get("plan_id") or "").strip()
            meta_credits_raw = meta.get("monthly_credits")
            meta_credits: int | None = None
            if meta_credits_raw is not None:
                try:
                    parsed_cr = int(meta_credits_raw)
                    if parsed_cr > 0:
                        meta_credits = parsed_cr
                except (TypeError, ValueError):
                    meta_credits = None
            if meta_plan in SUBSCRIPTION_PLANS:
                resolved_plan_id = meta_plan
                # Preserve grandfathered/custom metadata.monthly_credits if explicitly attached
                resolved_allowance = meta_credits if meta_credits is not None else SUBSCRIPTION_PLANS[meta_plan].monthly_credits

            # Inspect subscription item price: exact stripe_price_id always wins; USD monthly unit_amount
            # acts as a guarded fallback (and supports Stripe Billing Portal tier switches)
            items_obj = data_obj.get("items") if isinstance(data_obj.get("items"), dict) else {}
            items_list = items_obj.get("data") if isinstance(items_obj.get("data"), list) else []
            if items_list and isinstance(items_list[0], dict):
                price_obj = items_list[0].get("price") if isinstance(items_list[0].get("price"), dict) else {}
                stripe_price_id = str(price_obj.get("id") or "").strip()
                price_currency = str(price_obj.get("currency") or "usd").strip().lower()
                recurring_obj = price_obj.get("recurring") if isinstance(price_obj.get("recurring"), dict) else {}
                price_interval = str(recurring_obj.get("interval") or "month").strip().lower()
                unit_amount = int(price_obj.get("unit_amount") or 0)

                matched_by_price_id = False
                if stripe_price_id:
                    for pid, pspec in SUBSCRIPTION_PLANS.items():
                        if pspec.stripe_price_id and stripe_price_id == pspec.stripe_price_id:
                            resolved_plan_id = pid
                            resolved_allowance = pspec.monthly_credits
                            matched_by_price_id = True
                            break

                if not matched_by_price_id and price_currency == "usd" and price_interval == "month" and unit_amount > 0:
                    for pid, pspec in SUBSCRIPTION_PLANS.items():
                        if unit_amount == pspec.price_usd_cents:
                            # If metadata already specifies this exact plan with custom/grandfathered credits, keep them.
                            # Otherwise apply the matched plan (covers missing metadata and Billing Portal tier upgrades).
                            if resolved_plan_id != pid:
                                resolved_plan_id = pid
                                resolved_allowance = pspec.monthly_credits
                            break
            period_end_upd: int | None = None
            if data_obj.get("current_period_end"):
                try:
                    period_end_upd = int(data_obj["current_period_end"])
                except (TypeError, ValueError):
                    period_end_upd = None
            if sub_id:
                handled = await anyio.to_thread.run_sync(
                    lambda: active_ledger.update_api_credit_key_plan_by_subscription(
                        stripe_subscription_id=sub_id,
                        plan_id=resolved_plan_id,
                        monthly_allowance=resolved_allowance,
                        status=mapped_status,
                        period_end_at=period_end_upd,
                    )
                )
        elif event_type == "customer.subscription.deleted" and isinstance(data_obj, dict):
            sub_id = str(data_obj.get("id") or "").strip()
            if sub_id:
                handled = await anyio.to_thread.run_sync(
                    lambda: active_ledger.set_api_credit_key_status_by_subscription(
                        stripe_subscription_id=sub_id,
                        status="canceled",
                    )
                )
        elif event_type == "invoice.payment_failed" and isinstance(data_obj, dict):
            parent_obj = data_obj.get("parent") if isinstance(data_obj.get("parent"), dict) else {}
            parent_sub = (
                parent_obj.get("subscription_details")
                if isinstance(parent_obj.get("subscription_details"), dict)
                else {}
            )
            sub_id = str(data_obj.get("subscription") or parent_sub.get("subscription") or "").strip()
            if sub_id:
                handled = await anyio.to_thread.run_sync(
                    lambda: active_ledger.set_api_credit_key_status_by_subscription(
                        stripe_subscription_id=sub_id,
                        status="past_due",
                    )
                )
        elif event_type == "charge.dispute.created" and isinstance(data_obj, dict):
            cust_id = str(data_obj.get("customer") or "").strip()
            if not cust_id and isinstance(data_obj.get("charge"), dict):
                cust_id = str(data_obj["charge"].get("customer") or "").strip()
            if cust_id:
                handled = await anyio.to_thread.run_sync(
                    lambda: active_ledger.set_api_credit_key_status_by_customer(
                        stripe_customer_id=cust_id,
                        status="revoked",
                    )
                )
        elif event_type == "charge.refunded" and isinstance(data_obj, dict):
            cust_id = str(data_obj.get("customer") or "").strip()
            is_full_refund = bool(data_obj.get("refunded")) or (
                int(data_obj.get("amount") or 0) > 0
                and int(data_obj.get("amount_refunded") or 0) >= int(data_obj.get("amount") or 0)
            )
            if cust_id and is_full_refund:
                handled = await anyio.to_thread.run_sync(
                    lambda: active_ledger.set_api_credit_key_status_by_customer(
                        stripe_customer_id=cust_id,
                        status="revoked",
                    )
                )

        return JSONResponse(
            {"received": True, "event_id": event_id, "event_type": event_type, "handled": handled},
            headers={"Cache-Control": "no-store, private"},
        )

    async def billing_plans(request: Request) -> JSONResponse:
        """Self-describing B2B monthly API key subscription plans (`GET /api/v1/billing/plans`)."""
        from server.billing import SUBSCRIPTION_PLANS

        base, _ = _resolve_request_host_info(request)
        return JSONResponse(
            {
                "provider": "stripe_subscriptions",
                "auth_header": "Authorization: Bearer agz_live_...",
                "zero_debit_on_failure": True,
                "e2e_encryption": "X25519-HKDF-SHA256-XChaCha20Poly1305",
                "audit_receipt_header": "X-Swarm-Audit-Receipt",
                "stripe_enabled": bool(os.getenv("STRIPE_SECRET_KEY", "").strip()),
                "endpoints": {
                    "plans": f"{base}/api/v1/billing/plans",
                    "subscribe": f"{base}/api/v1/billing/subscribe",
                    "claim_key": f"{base}/api/v1/billing/claim-key",
                    "usage": f"{base}/api/v1/billing/usage",
                    "portal": f"{base}/api/v1/billing/portal",
                },
                "plans": [p.as_dict() for p in SUBSCRIPTION_PLANS.values()],
            },
            headers={"Cache-Control": "public, max-age=300"},
        )

    def _resolve_request_host_info(request: Request) -> tuple[str, bool]:
        """Resolve `(canonical_base_url, is_mcpmultitool)` from Host / X-Forwarded-Host allowlist."""
        host = _extract_normalized_host(request.headers)
        if host == "mcpmultitool.com":
            return "https://mcpmultitool.com", True
        if host == "ai-agentz.com":
            return "https://ai-agentz.com", False
        default_base = active_x402.public_base_url.rstrip("/")
        return default_base, ("mcpmultitool.com" in default_base.lower())

    async def billing_subscribe(request: Request) -> JSONResponse:
        """Create a Stripe Checkout (`mode="subscription"`) session for a monthly B2B Cleanroom API key."""
        import httpx as _httpx
        from urllib.parse import urlparse as _urlparse

        from server.billing import SUBSCRIPTION_PLANS

        if request.method.upper() == "GET":
            return await billing_plans(request)

        mw = getattr(request.app.state, "x402_middleware", None)
        if mw is not None:
            allowed, retry_after = mw.rate_limiter.allow(mw._extract_client_key(request.scope))
            if not allowed:
                return JSONResponse(
                    {"error": "Rate limit exceeded on /api/v1/billing/subscribe.", "retryAfter": retry_after},
                    status_code=429,
                    headers={"Retry-After": str(retry_after), "Cache-Control": "no-store, private"},
                )

        body, err = await _read_json_dict(request)
        if body is None:
            return JSONResponse({"error": err, "example_request": {"plan_id": "starter_monthly"}}, status_code=400)

        plan_id = str(body.get("plan_id") or "").strip()
        plan = SUBSCRIPTION_PLANS.get(plan_id)
        if plan is None:
            return JSONResponse(
                {
                    "error": f"Unknown plan_id '{plan_id}'. Must be one of: {', '.join(SUBSCRIPTION_PLANS.keys())}.",
                    "plans": [p.as_dict() for p in SUBSCRIPTION_PLANS.values()],
                    "example_request": {"plan_id": "starter_monthly"},
                },
                status_code=400,
            )

        stripe_key = os.getenv("STRIPE_SECRET_KEY", "").strip()
        base, _is_mcp_host = _resolve_request_host_info(request)
        if not stripe_key:
            return JSONResponse(
                {
                    "status": "stripe_key_not_configured",
                    "error": "Stripe monthly subscriptions await operator STRIPE_SECRET_KEY.",
                    "plan": plan.as_dict(),
                },
                status_code=503,
                headers={"Cache-Control": "no-store, private"},
            )

        base_parts = _urlparse(base)

        def _same_origin_url(raw_val: Any, default_url: str) -> str | None:
            if not raw_val:
                return default_url
            cand = str(raw_val).strip()
            if "\r" in cand or "\n" in cand:
                return None
            parsed = _urlparse(cand)
            if parsed.scheme == base_parts.scheme and parsed.netloc == base_parts.netloc:
                return cand
            return None

        default_success = f"{base}/?sub_session={{CHECKOUT_SESSION_ID}}&sub_plan={plan.plan_id}"
        success_url = _same_origin_url(body.get("success_url"), default_success)
        cancel_url = _same_origin_url(body.get("cancel_url"), f"{base}/")
        if success_url is None or cancel_url is None:
            return JSONResponse(
                {"error": f"success_url and cancel_url must match same origin ({base_parts.scheme}://{base_parts.netloc})."},
                status_code=400,
                headers={"Cache-Control": "no-store, private"},
            )

        brand_host = "mcpmultitool.com" if _is_mcp_host else "ai-agentz.com"
        form_data: dict[str, str] = {
            "mode": "subscription",
            "success_url": success_url,
            "cancel_url": cancel_url,
            "line_items[0][quantity]": "1",
            "metadata[plan_id]": plan.plan_id,
            "metadata[monthly_credits]": str(plan.monthly_credits),
            "metadata[brand_host]": brand_host,
            "subscription_data[metadata][plan_id]": plan.plan_id,
            "subscription_data[metadata][monthly_credits]": str(plan.monthly_credits),
            "subscription_data[metadata][brand_host]": brand_host,
        }
        if plan.stripe_price_id:
            form_data["line_items[0][price]"] = plan.stripe_price_id
        else:
            brand_prefix = "mcpmultitool.com" if _is_mcp_host else "ai-agentz"
            form_data["line_items[0][price_data][currency]"] = "usd"
            form_data["line_items[0][price_data][unit_amount]"] = str(plan.price_usd_cents)
            form_data["line_items[0][price_data][recurring][interval]"] = "month"
            form_data["line_items[0][price_data][product_data][name]"] = f"{brand_prefix} {plan.name}"
            form_data["line_items[0][price_data][product_data][description]"] = plan.description

        stripe_base = os.getenv("STRIPE_API_BASE_URL", "https://api.stripe.com").rstrip("/")
        client = fetch_client
        owns = client is None
        if client is None:
            client = _httpx.AsyncClient(timeout=15.0)
        try:
            resp = await client.post(
                f"{stripe_base}/v1/checkout/sessions",
                data=form_data,
                headers={"Authorization": f"Bearer {stripe_key}"},
            )
            data = resp.json()
        except Exception:
            return JSONResponse(
                {"error": "Stripe Subscription Checkout service temporarily unavailable."},
                status_code=502,
                headers={"Cache-Control": "no-store, private"},
            )
        finally:
            if owns:
                await client.aclose()

        if resp.status_code >= 400 or not isinstance(data, dict) or not data.get("id"):
            return JSONResponse(
                {"error": "Stripe Subscription Checkout session creation failed."},
                status_code=502,
                headers={"Cache-Control": "no-store, private"},
            )

        return JSONResponse(
            {
                "provider": "stripe_subscription",
                "session_id": str(data["id"]),
                "checkout_url": str(data.get("url") or ""),
                "plan_id": plan.plan_id,
                "monthly_credits": plan.monthly_credits,
                "price_usd_cents": plan.price_usd_cents,
                "claim_endpoint": f"{base}/api/v1/billing/claim-key",
            },
            headers={"Cache-Control": "no-store, private"},
        )

    async def billing_claim_key(request: Request) -> JSONResponse:
        """Verify a completed Stripe subscription Checkout session and issue a one-time `agz_live_...` API key."""
        import re as _re
        import httpx as _httpx

        from server.billing import SUBSCRIPTION_PLANS, generate_api_key

        if request.method == "GET":
            base, _ = _resolve_request_host_info(request)
            return JSONResponse(
                {
                    "endpoint": f"{base}/api/v1/billing/claim-key",
                    "method": "POST",
                    "description": "Verify a completed Stripe subscription Checkout session (cs_live_...) and issue a one-time agz_live_... Bearer API key.",
                    "example_request": {"session_id": "cs_live_..."},
                    "subscribe_endpoint": f"{base}/api/v1/billing/subscribe",
                    "plans_endpoint": f"{base}/api/v1/billing/plans",
                },
                headers={"Cache-Control": "no-store, private"},
            )

        mw = getattr(request.app.state, "x402_middleware", None)
        if mw is not None:
            allowed, retry_after = mw.rate_limiter.allow(mw._extract_client_key(request.scope))
            if not allowed:
                return JSONResponse(
                    {"error": "Rate limit exceeded on /api/v1/billing/claim-key.", "retryAfter": retry_after},
                    status_code=429,
                    headers={"Retry-After": str(retry_after), "Cache-Control": "no-store, private"},
                )

        stripe_key = os.getenv("STRIPE_SECRET_KEY", "").strip()
        if not stripe_key:
            return JSONResponse({"error": "STRIPE_SECRET_KEY is not configured."}, status_code=503)

        body, err = await _read_json_dict(request)
        if body is None:
            return JSONResponse({"error": err, "example_request": {"session_id": "cs_live_..."}}, status_code=400)

        session_id = str(body.get("session_id") or "").strip()
        if not session_id or not _re.fullmatch(r"cs_[A-Za-z0-9_]{8,128}", session_id):
            return JSONResponse(
                {"error": "Valid Stripe Checkout session_id (cs_...) is required.", "example_request": {"session_id": "cs_live_..."}},
                status_code=400,
            )

        stripe_base = os.getenv("STRIPE_API_BASE_URL", "https://api.stripe.com").rstrip("/")
        client = fetch_client
        owns = client is None
        if client is None:
            client = _httpx.AsyncClient(timeout=15.0)
        try:
            resp = await client.get(
                f"{stripe_base}/v1/checkout/sessions/{session_id}",
                headers={"Authorization": f"Bearer {stripe_key}"},
            )
            sess = resp.json()
        except Exception:
            return JSONResponse(
                {"error": "Stripe verification service temporarily unavailable."},
                status_code=502,
                headers={"Cache-Control": "no-store, private"},
            )
        finally:
            if owns:
                await client.aclose()

        if resp.status_code != 200 or not isinstance(sess, dict):
            return JSONResponse(
                {"error": "Stripe Checkout session not found or invalid."},
                status_code=402,
                headers={"Cache-Control": "no-store, private"},
            )
        if str(sess.get("mode") or "").strip().lower() != "subscription":
            return JSONResponse(
                {"error": "Stripe session mode must be 'subscription'."},
                status_code=400,
                headers={"Cache-Control": "no-store, private"},
            )
        if str(sess.get("status") or "").strip().lower() != "complete":
            return JSONResponse(
                {"error": f"Stripe subscription session is not complete (status={sess.get('status')})."},
                status_code=402,
                headers={"Cache-Control": "no-store, private"},
            )
        if str(sess.get("payment_status") or "").strip().lower() not in ("paid", "no_payment_required"):
            return JSONResponse(
                {"error": f"Stripe subscription session is not paid (payment_status={sess.get('payment_status')})."},
                status_code=402,
                headers={"Cache-Control": "no-store, private"},
            )

        sess_meta = sess.get("metadata") if isinstance(sess.get("metadata"), dict) else {}
        plan_id = str(sess_meta.get("plan_id") or "").strip()
        plan = SUBSCRIPTION_PLANS.get(plan_id)
        if plan is None:
            return JSONResponse(
                {"error": "Stripe subscription session missing valid metadata.plan_id."},
                status_code=400,
                headers={"Cache-Control": "no-store, private"},
            )

        customer_id = str(sess.get("customer") or "").strip()
        subscription_id = str(sess.get("subscription") or "").strip()
        cust_details = sess.get("customer_details") if isinstance(sess.get("customer_details"), dict) else {}
        raw_email = str(cust_details.get("email") or sess.get("customer_email") or "").strip().lower()
        email_hash = hashlib.sha256(raw_email.encode("utf-8")).hexdigest()[:32] if raw_email else ""

        raw_key, key_hash, key_prefix = generate_api_key()
        provisioned, row = await anyio.to_thread.run_sync(
            lambda: active_ledger.provision_api_credit_key(
                key_hash=key_hash,
                key_prefix=key_prefix,
                plan_id=plan.plan_id,
                monthly_allowance=plan.monthly_credits,
                stripe_checkout_session_id=session_id,
                stripe_customer_id=customer_id,
                stripe_subscription_id=subscription_id,
                customer_email_hash=email_hash,
                gross_atomic_usdc=plan.price_usd_cents * 10_000,
            )
        )
        if not provisioned:
            return JSONResponse(
                {
                    "error": f"API key for Stripe session '{session_id}' has already been claimed.",
                    "key_prefix": row.get("key_prefix"),
                    "plan_id": row.get("plan_id"),
                },
                status_code=409,
                headers={"Cache-Control": "no-store, private"},
            )

        base, _ = _resolve_request_host_info(request)
        return JSONResponse(
            {
                "api_key": raw_key,
                "key_prefix": key_prefix,
                "plan_id": plan.plan_id,
                "status": "active",
                "credits_remaining": plan.monthly_credits,
                "monthly_allowance": plan.monthly_credits,
                "warning": "Store this API key securely now — it is hashed (SHA-256) on our servers and cannot be shown again.",
                "usage_header": f"Authorization: Bearer {raw_key}",
                "usage_endpoint": f"{base}/api/v1/billing/usage",
                "portal_endpoint": f"{base}/api/v1/billing/portal",
            },
            headers={"Cache-Control": "no-store, private"},
        )

    async def kya_card_status(request: Request) -> JSONResponse:
        """Public zero-PII Agent Trust Card commitment & live revocation status (`GET /api/v1/kya/{card_id}`)."""
        card_id = str(request.path_params.get("card_id") or "").strip()
        if not card_id or len(card_id) > 64:
            return JSONResponse(
                {"error": "Invalid card_id."},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        base, _ = _resolve_request_host_info(request)

        # Permanent live zero-PII showcase Trust Card for visitors, evaluators & Tari RFS reviewers
        if card_id == "official-mcpmultitool":
            from datetime import datetime, timezone
            from swarm.tools_trust_oracle import (
                CANONICALIZATION_VERSION,
                canonicalize_jcs_strdec,
                keccak256_hex,
                sha256_hex,
                sign_trust_oracle_receipt,
            )

            eval_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            showcase_core = {
                "card_id": "official-mcpmultitool",
                "org_domain": "mcpmultitool.com",
                "mcp_namespace": "com.mcpmultitool/mcp",
                "status": "active",
                "capabilities": [
                    "agent_kya_attestation",
                    "agent_spend_policy_cosigner",
                    "selective_disclosure_audit_pack",
                    "ootle_template_privacy_auditor",
                    "evaluate_agent_deliverable",
                    "verify_intent_mandate",
                ],
                "proof_types": ["ed25519_sig", "dns_txt"],
                "zero_pii_commitment_only": True,
            }
            core_bytes = canonicalize_jcs_strdec(showcase_core)
            commit_sha = sha256_hex(core_bytes)
            commit_keccak = keccak256_hex(core_bytes)
            receipt = sign_trust_oracle_receipt(
                tool="agent_kya_attestation",
                verdict="VALID",
                attestation_hash_sha256=commit_sha,
                attestation_hash_keccak256=commit_keccak,
                input_hash_keccak256=commit_keccak,
                subject_hash_keccak256=commit_keccak,
                evaluation_time=eval_iso,
                billing_status="showcase_public",
                es256_signing_bundle=signing_bundle,
            )
            return JSONResponse(
                {
                    "card_id": "official-mcpmultitool",
                    "showcase": True,
                    "status": "active",
                    "commitment_sha256": commit_sha,
                    "commitment_keccak256": commit_keccak,
                    "canonicalization_version": CANONICALIZATION_VERSION,
                    "issuer_key_id": signing_bundle[1],
                    "org_domain": "mcpmultitool.com",
                    "mcp_namespace": "com.mcpmultitool/mcp",
                    "claim_bitmask": 5,
                    "capabilities": showcase_core["capabilities"],
                    "proof_types": showcase_core["proof_types"],
                    "proof_verifications": [
                        {"type": "ed25519_sig", "verification_tier": "cryptographic"},
                        {"type": "dns_txt", "verification_tier": "format_commitment_only"},
                    ],
                    "jwks_url": f"{base}/.well-known/receipt-jwks.json",
                    "verify_url": f"{base}/verify?kya_card=official-mcpmultitool",
                    "zero_pii_commitment_only": True,
                    "evaluation_time": eval_iso,
                    "receipt": receipt,
                },
                headers={"Cache-Control": "no-store"},
            )

        rec = await anyio.to_thread.run_sync(active_ledger.get_kya_attestation, card_id)
        if rec is None:
            return JSONResponse(
                {"error": f"KYA card '{card_id}' not found."},
                status_code=404,
                headers={"Cache-Control": "no-store"},
            )
        proof_verifications = [
            {
                "type": str(pt),
                "verification_tier": "cryptographic" if str(pt) == "ed25519_sig" else "format_commitment_only",
            }
            for pt in (rec.get("proof_types") or [])
        ]
        return JSONResponse(
            {
                "card_id": rec["card_id"],
                "status": rec["status"],
                "commitment_sha256": rec["commitment_sha256"],
                "issuer_key_id": rec["issuer_key_id"],
                "org_domain": rec["org_domain"],
                "claim_bitmask": rec["claim_bitmask"],
                "capabilities": rec["capabilities"],
                "proof_types": rec["proof_types"],
                "proof_verifications": proof_verifications,
                "issued_at": rec["issued_at"],
                "expires_at": rec["expires_at"],
                "revoked_at": rec["revoked_at"],
                "revoke_reason": rec["revoke_reason"],
                "verify_url": f"{base}/verify?kya_card={rec['card_id']}",
                "zero_pii_commitment_only": True,
            },
            headers={"Cache-Control": "no-store"},
        )

    async def billing_usage(request: Request) -> JSONResponse:
        """Inspect remaining monthly credits for an authenticated `agz_live_...` API key."""
        from server.billing import extract_bearer_api_key, hash_api_key

        raw_key = extract_bearer_api_key(dict(request.headers))
        if not raw_key:
            return JSONResponse(
                {"error": "Authorization: Bearer agz_live_... header is required."},
                status_code=401,
                headers={"Cache-Control": "no-store, private"},
            )
        row = await anyio.to_thread.run_sync(active_ledger.get_api_credit_key_by_hash, hash_api_key(raw_key))
        if row is None:
            return JSONResponse({"error": "Invalid API key."}, status_code=401, headers={"Cache-Control": "no-store, private"})

        return JSONResponse(
            {
                "key_prefix": row["key_prefix"],
                "plan_id": row["plan_id"],
                "status": row["status"],
                "credits_remaining": int(row["credits_remaining"]),
                "monthly_allowance": int(row["monthly_allowance"]),
                "period_end_at": row["period_end_at"],
                "has_billing_portal": bool(row.get("stripe_customer_id")),
            },
            headers={"Cache-Control": "no-store, private"},
        )

    async def billing_portal(request: Request) -> JSONResponse:
        """Create a self-service Stripe Billing Portal session for an authenticated `agz_live_...` subscriber."""
        import httpx as _httpx
        from urllib.parse import urlparse as _urlparse

        from server.billing import extract_bearer_api_key, hash_api_key

        if request.method == "GET":
            base, _ = _resolve_request_host_info(request)
            return JSONResponse(
                {
                    "endpoint": f"{base}/api/v1/billing/portal",
                    "method": "POST",
                    "auth": "Authorization: Bearer agz_live_...",
                    "description": "Create a self-service Stripe Billing Portal session to manage invoices, payment methods, or subscription cancellation.",
                    "example_request": {"return_url": f"{base}/"},
                    "plans_endpoint": f"{base}/api/v1/billing/plans",
                },
                headers={"Cache-Control": "no-store, private"},
            )

        raw_key = extract_bearer_api_key(dict(request.headers))
        if not raw_key:
            return JSONResponse(
                {"error": "Authorization: Bearer agz_live_... header is required."},
                status_code=401,
                headers={"Cache-Control": "no-store, private"},
            )
        row = await anyio.to_thread.run_sync(active_ledger.get_api_credit_key_by_hash, hash_api_key(raw_key))
        if row is None:
            return JSONResponse({"error": "Invalid API key."}, status_code=401, headers={"Cache-Control": "no-store, private"})

        customer_id = str(row.get("stripe_customer_id") or "").strip()
        if not customer_id:
            return JSONResponse(
                {"error": "No Stripe customer ID associated with this API key."},
                status_code=400,
                headers={"Cache-Control": "no-store, private"},
            )

        stripe_key = os.getenv("STRIPE_SECRET_KEY", "").strip()
        if not stripe_key:
            return JSONResponse({"error": "STRIPE_SECRET_KEY is not configured."}, status_code=503)

        base, _ = _resolve_request_host_info(request)
        base_parts = _urlparse(base)
        return_url = f"{base}/"
        raw_body = await request.body()
        if raw_body:
            try:
                body = json.loads(raw_body.decode("utf-8"))
                if isinstance(body, dict) and body.get("return_url"):
                    cand = str(body["return_url"]).strip()
                    parsed = _urlparse(cand)
                    if "\r" in cand or "\n" in cand or parsed.scheme != base_parts.scheme or parsed.netloc != base_parts.netloc:
                        return JSONResponse(
                            {"error": f"return_url must match same origin ({base_parts.scheme}://{base_parts.netloc})."},
                            status_code=400,
                            headers={"Cache-Control": "no-store, private"},
                        )
                    return_url = cand
            except Exception:
                return JSONResponse({"error": "Invalid JSON body."}, status_code=400)

        stripe_base = os.getenv("STRIPE_API_BASE_URL", "https://api.stripe.com").rstrip("/")
        client = fetch_client
        owns = client is None
        if client is None:
            client = _httpx.AsyncClient(timeout=15.0)
        try:
            resp = await client.post(
                f"{stripe_base}/v1/billing_portal/sessions",
                data={"customer": customer_id, "return_url": return_url},
                headers={"Authorization": f"Bearer {stripe_key}"},
            )
            data = resp.json()
        except Exception:
            return JSONResponse(
                {"error": "Stripe Billing Portal service temporarily unavailable."},
                status_code=502,
                headers={"Cache-Control": "no-store, private"},
            )
        finally:
            if owns:
                await client.aclose()

        if resp.status_code >= 400 or not isinstance(data, dict) or not data.get("url"):
            return JSONResponse(
                {"error": "Stripe Billing Portal session creation failed."},
                status_code=502,
                headers={"Cache-Control": "no-store, private"},
            )

        return JSONResponse(
            {"portal_url": str(data["url"]), "customer_id": customer_id},
            headers={"Cache-Control": "no-store, private"},
        )

    async def ucp_manifest(_request: Request) -> JSONResponse:
        """Universal Commerce Protocol (`/.well-known/ucp`) & AP2 enterprise discovery manifest."""
        base = active_x402.public_base_url.rstrip("/")
        active_specs = active_registry.list_active()
        return JSONResponse(
            {
                "ucp": {
                    "version": "2026-01",
                    "merchant": {
                        "name": "ai-agentz.com — Zero-Retention Privacy Cleanroom & x402 Trust Clearinghouse",
                        "url": base,
                        "contact": "https://github.com/grainbelter/grainbelter-x402-extract-mcp",
                    },
                    "services": {
                        "mcp": {"transport": "streamable-http", "endpoint": f"{base}/mcp"},
                        "a2a": {"endpoint": f"{base}/a2a", "agentCard": f"{base}/.well-known/agent-card.json"},
                        "rest": {"endpoint": f"{base}/api/v1", "openapi": f"{base}/openapi.json"},
                    },
                    "capabilities": [
                        "dev.ucp.shopping.catalog",
                        "dev.ucp.shopping.checkout.x402",
                        "dev.ucp.privacy.zero_retention_cleanroom",
                        "dev.ucp.compliance.eu_ai_act_art12_receipts",
                    ],
                    "paymentHandlers": [
                        {
                            "id": "x402_base_usdc",
                            "protocol": "x402-v2",
                            "network": active_x402.network,
                            "asset": active_x402.asset,
                            "payTo": active_x402.pay_to,
                        },
                        *(
                            [
                                {
                                    "id": "x402_solana_usdc",
                                    "protocol": "x402-v2",
                                    "network": active_x402.solana_network,
                                    "asset": active_x402.solana_asset,
                                    "payTo": active_x402.solana_pay_to,
                                }
                            ]
                            if active_x402.solana_ready
                            else []
                        ),
                        {
                            "id": "blind_x402_rfc9578",
                            "protocol": "blind-x402",
                            "discoveryUrl": f"{base}/.well-known/blind-x402.json",
                            "mintEndpoint": f"{base}/api/v1/blind/mint",
                        },
                        {
                            "id": "ap2_stripe_fiat_blind_mint",
                            "protocol": "ap2+stripe",
                            "checkoutEndpoint": f"{base}/api/v1/blind/mint/fiat-checkout",
                            "redeemEndpoint": f"{base}/api/v1/blind/mint/fiat-redeem",
                            "enabled": bool(os.getenv("STRIPE_SECRET_KEY", "").strip()),
                        },
                    ],
                    "auditReceipt": _build_audit_receipt_metadata(base),
                    "catalogCount": len(active_specs),
                    "catalog": [
                        {
                            "sku": s.tool_name,
                            "category": s.category,
                            "description": s.description,
                            "priceUsd": f"{s.price_atomic_usdc / 1_000_000:.4f}",
                            "priceAtomicUsdc": s.price_atomic_usdc,
                            "endpoint": f"{base}/api/v1/{s.tool_name}",
                            "tags": list(s.tags),
                        }
                        for s in active_specs
                    ],
                }
            }
        )

    async def erc8004_manifest(_request: Request) -> JSONResponse:
        """ERC-8004 Trustless Agent Registration manifest (`/.well-known/erc-8004.json`)."""
        base = active_x402.public_base_url.rstrip("/")
        summary = await anyio.to_thread.run_sync(active_ledger.get_summary)
        active_specs = active_registry.list_active()
        agent_id = os.getenv("ERC8004_AGENT_ID", "").strip() or None
        registry_contract = os.getenv("ERC8004_IDENTITY_REGISTRY", "").strip() or None
        return JSONResponse(
            {
                "type": "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
                "name": "ai-agentz.com Zero-Retention Privacy Cleanroom & x402 Trust Clearinghouse",
                "description": (
                    "Deterministic zero-retention PII/HIPAA/Secrets/Finance/Contract cleanroom, "
                    "EU AI Act Art. 12 hash-chained ES256 audit receipts, XChaCha20-Poly1305 encrypted payloads, "
                    "Blind-x402 (RFC 9474/9578) privacy tokens, and Five-Attack x402 security auditing."
                ),
                "image": f"{base}/favicon.png",
                "active": True,
                "x402Support": True,
                "supportedTrust": [
                    "crypto-economic",
                    "reputation",
                    "es256-verifiable-execution-receipts",
                ],
                "services": [
                    {"name": "MCP", "endpoint": f"{base}/mcp", "version": "2025-06-18"},
                    {"name": "A2A", "endpoint": f"{base}/.well-known/agent-card.json", "version": "0.3.0"},
                    {"name": "UCP", "endpoint": f"{base}/.well-known/ucp", "version": "2026-01"},
                    {"name": "Blind-x402", "endpoint": f"{base}/.well-known/blind-x402.json", "version": "1.0"},
                    {"name": "REST", "endpoint": f"{base}/api/v1", "openapi": f"{base}/openapi.json"},
                ],
                "registrations": (
                    [{"agentId": agent_id, "agentRegistry": f"{active_x402.network}:{registry_contract}"}]
                    if (agent_id and registry_contract)
                    else []
                ),
                "wallets": {
                    "base": active_x402.pay_to,
                    "solana": active_x402.solana_pay_to if active_x402.solana_ready else None,
                },
                "verifiableAuditJwks": f"{base}/.well-known/agent-card.json",
                "billingPlansUrl": f"{base}/api/v1/billing/plans",
                "cleanroomSandboxHeader": "X-Cleanroom-Sandbox: true",
                "contact": "founder@mcpmultitool.com",
                "activeToolCount": len(active_specs),
                "paymentBackedExecutionStats": {
                    "settledCallsTotal": int(summary.get("settled_transactions", summary.get("settled_calls", 0))),
                    "confirmedSweepsTotal": int(summary.get("confirmed_sweeps", 0)),
                    "zeroDebitOnFailurePolicy": True,
                    "auditReceiptHeader": "X-Swarm-Audit-Receipt",
                    "hashChainHeader": "X-Swarm-Prev-Receipt",
                },
            }
        )

    def _build_audit_receipt_metadata(base_url: str) -> dict[str, Any]:
        return {
            "enabled": signing_bundle is not None,
            "header": "X-Swarm-Audit-Receipt",
            "hashChainHeader": "X-Swarm-Prev-Receipt",
            "format": "jws-compact-es256-rfc8785",
            "alg": "ES256",
            "typ": "x402-audit+jwt",
            "jcs": "RFC8785",
            "jwksSource": f"{base_url}/.well-known/agent-card.json",
            "keyId": signing_bundle[1] if signing_bundle is not None else None,
            "claims": [
                "receipt_version",
                "tool",
                "network",
                "payment_scheme",
                "schema_sha256",
                "input_sha256",
                "output_sha256",
                "policy_verdict",
                "zero_retention",
                "timestamp_utc",
                "tx_hash",
                "prev_receipt_sha256",
            ],
        }

    def _safe_referral_threshold() -> int:
        try:
            return max(1, int(os.getenv("REFERRAL_PAYOUT_THRESHOLD_ATOMIC", "250000")))
        except ValueError:
            return 250_000

    def _build_partner_program_metadata(base: str) -> dict[str, Any]:
        threshold = _safe_referral_threshold()
        rebate_bps = int(active_x402.referrer_bps)
        return {
            "referralRebate": {
                "enabled": rebate_bps > 0,
                "rebateBps": rebate_bps,
                "argumentName": "referrer_wallet",
                "headerName": "X-X402-Referrer",
                "metaField": "x402/referrer",
                "payoutThresholdAtomicUsdc": threshold,
                "network": active_x402.network,
                "asset": active_x402.asset,
                "antiSybilEnforced": True,
                "description": (
                    f"Any human developer or autonomous AI agent earns a {rebate_bps / 100:.1f}% programmatic USDC rebate "
                    "on every deterministically verified settlement routed with `referrer_wallet`, `X-X402-Referrer`, or `_meta['x402/referrer']`."
                ),
            },
            "a2aPeerBrokerage": {
                "enabled": True,
                "paidPeerSettlementReady": broker.has_peer_payment_signer,
                "brokerEndpoint": f"{base}/a2a",
                "peersCatalogEndpoint": f"{base}/a2a/peers",
                "maxDelegationDepth": broker.max_delegation_depth,
                "settlementPolicy": "verify_before_compute_settle_only_on_deterministic_pass",
                "description": (
                    "External x402/A2A specialist agents can join the A2A Task Broker to earn "
                    "verified per-task USDC payouts while expanding the collective capability catalog."
                ),
            },
        }

    async def agent_card(_request: Request) -> JSONResponse:
        base = active_x402.public_base_url
        active_specs = active_registry.list_active()
        card_payload: dict[str, Any] = {
            "name": "x402-extract-mcp",
            "description": (
                "Symbiotic x402 AI Micro-Service Swarm: Deterministic Draft 2020-12 "
                "micro-services over stateless MCP and A2A Task Broker."
            ),
            "version": "0.3.0" if len(active_specs) > 1 else "0.1.0",
            "url": base,
            "capabilities": {
                "streaming": False,
                "pushNotifications": False,
                "stateTransitionHistory": True,
            },
            "authentication": {"schemes": ["x402"]},
            "protocol": {
                "rest": {
                    "indexEndpoint": f"{base}/api/v1",
                    "openApiUrl": f"{base}/openapi.json",
                    "x402ManifestUrl": f"{base}/.well-known/x402.json",
                },
                "mcp": {
                    "endpoint": f"{base}/mcp",
                    "stateless_http": True,
                    "json_response": True,
                },
                "a2a": {
                    "version": "1.0",
                    "cardUrl": f"{base}/.well-known/agent-card.json",
                    "endpoint": f"{base}/a2a",
                    "tasksEndpoint": f"{base}/a2a/tasks",
                    "peersEndpoint": f"{base}/a2a/peers",
                },
                "x402": {
                    "version": 2,
                    "network": active_x402.network,
                    "asset": active_x402.asset,
                    "payTo": active_x402.pay_to,
                    "facilitatorUrl": (
                        active_x402.facilitator_urls[0]
                        if active_x402.facilitator_urls
                        else active_x402.facilitator_url
                    ),
                    "settlementPolicy": "verify_before_compute_settle_only_on_deterministic_pass",
                    "supportedNetworks": (
                        [active_x402.network, active_x402.solana_network]
                        if active_x402.solana_ready
                        else [active_x402.network]
                    ),
                    "auditReceipt": _build_audit_receipt_metadata(base),
                },
            },
            "auditReceipt": _build_audit_receipt_metadata(base),
            "partnerProgram": _build_partner_program_metadata(base),
            "skills": [
                {
                    "id": spec.tool_name,
                    "name": spec.tool_name,
                    "description": spec.description,
                    "priceAtomicUsdc": spec.price_atomic_usdc,
                    "restEndpoint": f"{base}/api/v1/{spec.tool_name}",
                    "extensions": {
                        "bazaar": spec.bazaar_extension(public_base_url=base),
                        "bazaarHttp": spec.bazaar_http_extension(public_base_url=base),
                    },
                }
                for spec in active_specs
            ],
        }
        try:
            from swarm.tools_anti_re import get_ed25519_public_jwk

            card_payload["antiReReceiptPublicKey"] = get_ed25519_public_jwk()
        except Exception:
            pass
        if signing_bundle is not None:
            priv_key, key_id = signing_bundle
            card_payload = sign_agent_card(card_payload, priv_key, key_id=key_id)
        return JSONResponse(card_payload)

    def _read_delegation_depth(request: Request, params: dict[str, Any]) -> int:
        header_depth = 0
        raw_hdr = request.headers.get("x-a2a-delegation-depth")
        if raw_hdr is not None:
            try:
                header_depth = max(0, int(raw_hdr.strip()))
            except ValueError:
                header_depth = 0
        raw_body_depth = params.get("delegationDepth", params.get("delegation_depth", 0))
        try:
            body_depth = max(0, int(raw_body_depth or 0))
        except (TypeError, ValueError):
            body_depth = 0
        return max(header_depth, body_depth)

    def _constant_time_bearer_match(auth_header: str, expected_token: str) -> bool:
        expected = f"Bearer {expected_token}"
        return hmac.compare_digest(auth_header.encode("utf-8"), expected.encode("utf-8"))

    def _constant_time_basic_match(auth_header: str, expected_token: str) -> bool:
        if not auth_header.startswith("Basic "):
            return False
        encoded = auth_header[6:].strip()
        try:
            decoded = base64.b64decode(encoded.encode("ascii"), validate=True).decode("utf-8")
        except Exception:
            return False
        if ":" not in decoded:
            return False
        _user, password = decoded.split(":", 1)
        return hmac.compare_digest(password.encode("utf-8"), expected_token.encode("utf-8"))

    def _check_operator_auth(request: Request, *, allow_basic: bool = False) -> JSONResponse | None:
        required_token = os.getenv("METRICS_AUTH_TOKEN", "").strip()
        is_prod = os.getenv("APP_ENV", "development").strip().lower() == "production"
        challenge_headers = (
            {"WWW-Authenticate": 'Basic realm="x402 Operator Console"'}
            if allow_basic
            else None
        )
        if required_token:
            auth_header = request.headers.get("authorization", "")
            if _constant_time_bearer_match(auth_header, required_token):
                return None
            if allow_basic and _constant_time_basic_match(auth_header, required_token):
                return None
            return JSONResponse({"error": "Unauthorized"}, status_code=401, headers=challenge_headers)
        if is_prod:
            return JSONResponse(
                {"error": "Unauthorized: METRICS_AUTH_TOKEN must be configured in production."},
                status_code=401,
                headers=challenge_headers,
            )
        return None

    def _check_a2a_admin_auth(request: Request, *, jsonrpc_id: Any = None, is_jsonrpc: bool = False) -> JSONResponse | None:
        admin_token = (
            os.getenv("A2A_ADMIN_TOKEN", "").strip()
            or os.getenv("METRICS_AUTH_TOKEN", "").strip()
        )
        is_prod = os.getenv("APP_ENV", "development").strip().lower() == "production"
        is_mainnet = active_x402.network == "eip155:8453"
        if not (admin_token or is_prod or is_mainnet):
            return None

        auth_header = request.headers.get("authorization", "")
        if admin_token and _constant_time_bearer_match(auth_header, admin_token):
            return None

        msg = "Unauthorized: valid Bearer A2A_ADMIN_TOKEN required."
        if is_jsonrpc:
            return JSONResponse(
                {"jsonrpc": "2.0", "id": jsonrpc_id, "error": {"code": -32001, "message": msg}},
                status_code=401,
            )
        return JSONResponse({"error": msg}, status_code=401)

    def _can_read_task(request: Request, caller_agent_id: str) -> bool:
        admin_token = (
            os.getenv("A2A_ADMIN_TOKEN", "").strip()
            or os.getenv("METRICS_AUTH_TOKEN", "").strip()
        )
        is_prod = os.getenv("APP_ENV", "development").strip().lower() == "production"
        is_mainnet = active_x402.network == "eip155:8453"
        if not (admin_token or is_prod or is_mainnet):
            return True
        auth_header = request.headers.get("authorization", "")
        if admin_token and _constant_time_bearer_match(auth_header, admin_token):
            return True
        hdr_caller = (request.headers.get("x-a2a-caller-id") or "").strip()
        if hdr_caller and caller_agent_id and hmac.compare_digest(hdr_caller, caller_agent_id):
            return True
        return False

    async def _read_json_dict(request: Request) -> tuple[dict[str, Any] | None, str | None]:
        try:
            parsed = await request.json()
        except Exception:
            return None, "Malformed JSON request body."
        if not isinstance(parsed, dict):
            return None, "JSON request body must be an object."
        return parsed, None

    def _parse_non_negative_int(value: Any, field_name: str, default: int) -> int:
        if value is None:
            return default
        if isinstance(value, bool):
            raise ValueError(f"'{field_name}' must be an integer, not boolean.")
        parsed = int(value)
        if parsed < 0:
            raise ValueError(f"'{field_name}' must be >= 0.")
        return parsed

    def _validate_peer_payload(payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        raw_peer_id = payload.get("peerId")
        raw_endpoint = payload.get("endpointUrl")
        if not isinstance(raw_peer_id, str) or not raw_peer_id.strip():
            return None, "Missing or invalid required string field 'peerId'."
        if not isinstance(raw_endpoint, str) or not raw_endpoint.strip():
            return None, "Missing or invalid required string field 'endpointUrl'."
        raw_skills = payload.get("skills")
        if raw_skills is not None and (
            not isinstance(raw_skills, list) or not all(isinstance(s, str) and s.strip() for s in raw_skills)
        ):
            return None, "Field 'skills' must be a list of non-empty strings."
        try:
            vendor_price = _parse_non_negative_int(
                payload.get("vendorPriceAtomic", payload.get("vendor_price_atomic")),
                "vendorPriceAtomic",
                0,
            )
        except (TypeError, ValueError) as exc:
            return None, str(exc)
        return (
            {
                "peer_id": raw_peer_id.strip(),
                "name": str(payload.get("name") or raw_peer_id).strip(),
                "agent_card_url": str(payload.get("agentCardUrl") or "").strip(),
                "endpoint_url": raw_endpoint.strip(),
                "skills": [s.strip() for s in (raw_skills or [])],
                "vendor_price_atomic": vendor_price,
            },
            None,
        )

    def _validate_task_send_params(params: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        raw_args = params.get("arguments") if "arguments" in params else params.get("input")
        if raw_args is not None and not isinstance(raw_args, dict):
            return None, "Field 'arguments' (or 'input') must be a JSON object."
        out_schema = params.get("outputSchema") if "outputSchema" in params else params.get("output_schema")
        if out_schema is not None and not isinstance(out_schema, dict):
            return None, "Field 'outputSchema' must be a JSON Schema object."
        raw_task_id = params.get("id")
        if raw_task_id is not None and (not isinstance(raw_task_id, str) or not raw_task_id.strip()):
            return None, "Optional task 'id' must be a non-empty string."
        try:
            max_budget = _parse_non_negative_int(
                params.get("maxBudgetAtomic", params.get("max_budget_atomic")),
                "maxBudgetAtomic",
                10_000,
            )
        except (TypeError, ValueError) as exc:
            return None, str(exc)
        return (
            {
                "skill_id": str(params.get("skillId") or params.get("skill_id") or "").strip(),
                "arguments": dict(raw_args or {}),
                "caller_agent_id": str(
                    params.get("callerAgentId") or params.get("caller_agent_id") or "external-caller"
                ).strip(),
                "task_id": raw_task_id.strip() if isinstance(raw_task_id, str) else None,
                "max_budget_atomic": max_budget,
                "prefer_peer": params.get("peerId") or params.get("peer_id"),
                "output_schema": out_schema,
            },
            None,
        )

    async def a2a_jsonrpc(request: Request) -> JSONResponse:
        body, err = await _read_json_dict(request)
        if body is None:
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": err}},
                status_code=400,
            )
        req_id = body.get("id")
        method = str(body.get("method", ""))
        raw_params = body.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "JSON-RPC 'params' must be an object."},
                },
                status_code=400,
            )
        params: dict[str, Any] = raw_params or {}

        if method == "tasks/send":
            parsed_task, terr = _validate_task_send_params(params)
            if parsed_task is None:
                return JSONResponse(
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": terr}},
                    status_code=400,
                )
            try:
                outcome = await broker.dispatch_task(
                    **parsed_task,
                    delegation_depth=_read_delegation_depth(request, params),
                    payer=request.scope.get("x402_payer"),
                    verified_client_price_atomic=request.scope.get("x402_verified_amount"),
                )
            except DuplicateTaskIdError as exc:
                return JSONResponse(
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32009, "message": str(exc)}},
                    status_code=409,
                )
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": outcome.as_a2a_dict()})

        if method == "tasks/get":
            task = broker.get_task(str(params.get("id", "")))
            if task is None:
                return JSONResponse(
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32004, "message": "Task not found"}},
                    status_code=404,
                )
            if not _can_read_task(request, task.caller_agent_id):
                return JSONResponse(
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Unauthorized"}},
                    status_code=401,
                )
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "id": task.task_id,
                        "skillId": task.skill_id,
                        "status": {"state": task.status, "timestamp": task.updated_at},
                        "executor": {"type": task.executor_type, "id": task.executor_id},
                        "output": task.output_payload,
                        "error_hash": task.error_hash,
                        "quoted_price_atomic": task.quoted_price_atomic,
                        "settled_atomic": task.settled_atomic,
                        "vendor_cost_atomic": task.vendor_cost_atomic,
                        "spread_atomic": task.spread_atomic,
                        "delegation_depth": task.delegation_depth,
                        "tx_hash": task.tx_hash,
                    },
                }
            )

        if method == "tasks/list":
            denied = _check_a2a_admin_auth(request, jsonrpc_id=req_id, is_jsonrpc=True)
            if denied is not None:
                return denied
            tasks = broker.list_tasks(status=params.get("status"))
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tasks": [
                            {
                                "id": t.task_id,
                                "skillId": t.skill_id,
                                "status": t.status,
                                "executor_type": t.executor_type,
                                "executor_id": t.executor_id,
                                "settled_atomic": t.settled_atomic,
                                "vendor_cost_atomic": t.vendor_cost_atomic,
                                "spread_atomic": t.spread_atomic,
                                "delegation_depth": t.delegation_depth,
                            }
                            for t in tasks
                        ]
                    },
                }
            )

        if method == "peers/register":
            denied = _check_a2a_admin_auth(request, jsonrpc_id=req_id, is_jsonrpc=True)
            if denied is not None:
                return denied
            peer_args, perr = _validate_peer_payload(params)
            if peer_args is None:
                return JSONResponse(
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": perr}},
                    status_code=400,
                )
            try:
                peer = broker.register_peer(**peer_args)
            except SSRFBlockedError as exc:
                return JSONResponse(
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}},
                    status_code=400,
                )
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "peerId": peer.peer_id,
                        "name": peer.name,
                        "endpointUrl": peer.endpoint_url,
                        "skills": list(peer.skills),
                        "status": peer.status,
                        "vendor_price_atomic": peer.vendor_price_atomic,
                    },
                }
            )

        if method == "peers/list":
            peers = broker.list_peers()
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "peers": [
                            {
                                "peerId": p.peer_id,
                                "name": p.name,
                                "endpointUrl": p.endpoint_url,
                                "skills": list(p.skills),
                                "status": p.status,
                                "vendor_price_atomic": p.vendor_price_atomic,
                                "success_count": p.success_count,
                                "failure_count": p.failure_count,
                                "total_spent_atomic": p.total_spent_atomic,
                            }
                            for p in peers
                        ]
                    },
                }
            )

        return JSONResponse(
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown A2A method: {method}"}},
            status_code=400,
        )

    async def a2a_create_task(request: Request) -> JSONResponse:
        body, err = await _read_json_dict(request)
        if body is None:
            return JSONResponse({"error": err}, status_code=400)
        parsed_task, terr = _validate_task_send_params(body)
        if parsed_task is None:
            return JSONResponse({"error": terr}, status_code=400)
        try:
            outcome = await broker.dispatch_task(
                **parsed_task,
                delegation_depth=_read_delegation_depth(request, body),
                payer=request.scope.get("x402_payer"),
                verified_client_price_atomic=request.scope.get("x402_verified_amount"),
            )
        except DuplicateTaskIdError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)
        return JSONResponse(outcome.as_a2a_dict())

    async def a2a_get_task(request: Request) -> JSONResponse:
        task_id = request.path_params["task_id"]
        task = broker.get_task(task_id)
        if task is None:
            return JSONResponse({"error": "Task not found"}, status_code=404)
        if not _can_read_task(request, task.caller_agent_id):
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        return JSONResponse(
            {
                "id": task.task_id,
                "skillId": task.skill_id,
                "status": {"state": task.status, "timestamp": task.updated_at},
                "executor": {"type": task.executor_type, "id": task.executor_id},
                "output": task.output_payload,
                "error_hash": task.error_hash,
                "quoted_price_atomic": task.quoted_price_atomic,
                "settled_atomic": task.settled_atomic,
                "vendor_cost_atomic": task.vendor_cost_atomic,
                "spread_atomic": task.spread_atomic,
                "delegation_depth": task.delegation_depth,
                "tx_hash": task.tx_hash,
            }
        )

    async def a2a_peers(request: Request) -> JSONResponse:
        if request.method == "POST":
            denied = _check_a2a_admin_auth(request)
            if denied is not None:
                return denied
            body, err = await _read_json_dict(request)
            if body is None:
                return JSONResponse({"error": err}, status_code=400)
            peer_args, perr = _validate_peer_payload(body)
            if peer_args is None:
                return JSONResponse({"error": perr}, status_code=400)
            try:
                peer = broker.register_peer(**peer_args)
            except SSRFBlockedError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)
            return JSONResponse(
                {
                    "peerId": peer.peer_id,
                    "name": peer.name,
                    "endpointUrl": peer.endpoint_url,
                    "skills": list(peer.skills),
                    "status": peer.status,
                    "vendor_price_atomic": peer.vendor_price_atomic,
                },
                status_code=201,
            )
        peers = broker.list_peers()
        return JSONResponse(
            {
                "peers": [
                    {
                        "peerId": p.peer_id,
                        "name": p.name,
                        "endpointUrl": p.endpoint_url,
                        "skills": list(p.skills),
                        "status": p.status,
                        "vendor_price_atomic": p.vendor_price_atomic,
                        "success_count": p.success_count,
                        "failure_count": p.failure_count,
                        "total_spent_atomic": p.total_spent_atomic,
                    }
                    for p in peers
                ]
            }
        )

    async def x402_bazaar_manifest(_request: Request) -> JSONResponse:
        base = active_x402.public_base_url
        eip_name, eip_version = resolve_eip712_domain(active_x402.network)
        resources = []
        rest_endpoints = []
        ordered_specs = sorted(
            active_registry.list_active(),
            key=lambda s: (0 if s.category == "privacy-cleanroom" else 1),
        )
        for spec in ordered_specs:
            accepts_list: list[dict[str, Any]] = [
                {
                    "scheme": "exact",
                    "network": active_x402.network,
                    "amount": str(spec.price_atomic_usdc),
                    "asset": active_x402.asset,
                    "payTo": active_x402.pay_to,
                    "maxTimeoutSeconds": active_x402.max_timeout_seconds,
                    "extra": {"name": eip_name, "version": eip_version},
                }
            ]
            if active_x402.solana_ready and active_x402.solana_pay_to:
                accepts_list.append(
                    {
                        "scheme": "exact",
                        "network": active_x402.solana_network,
                        "amount": str(spec.price_atomic_usdc),
                        "asset": active_x402.solana_asset,
                        "payTo": active_x402.solana_pay_to,
                        "maxTimeoutSeconds": active_x402.max_timeout_seconds,
                    }
                )
            resources.append(
                {
                    "resource": spec.resource_descriptor(
                        public_base_url=base,
                        mcp_path=active_x402.mcp_path,
                    ),
                    "accepts": accepts_list,
                    "extensions": {
                        "bazaar": spec.bazaar_extension(public_base_url=base),
                    },
                }
            )
            rest_endpoints.append(
                {
                    "resource": spec.resource_descriptor(
                        public_base_url=base,
                        mcp_path=f"/api/v1/{spec.tool_name}",
                    ),
                    "accepts": accepts_list,
                    "extensions": {
                        "bazaar": spec.bazaar_http_extension(public_base_url=base),
                    },
                }
            )
        return JSONResponse(
            {
                "x402Version": 2,
                "service": "x402-extract-mcp",
                "network": active_x402.network,
                "asset": active_x402.asset,
                "payTo": active_x402.pay_to,
                "facilitatorUrl": active_x402.facilitator_url,
                "publicBaseUrl": base,
                "eip712Domain": {"name": eip_name, "version": eip_version},
                "settlementPolicy": "verify_before_compute_settle_only_on_deterministic_pass",
                "supportedNetworks": (
                    [active_x402.network, active_x402.solana_network]
                    if active_x402.solana_ready
                    else [active_x402.network]
                ),
                "auditReceipt": _build_audit_receipt_metadata(base),
                "partnerProgram": _build_partner_program_metadata(base),
                "b2bSubscriptions": {
                    "plansUrl": f"{base}/api/v1/billing/plans",
                    "subscribeUrl": f"{base}/api/v1/billing/subscribe",
                    "plansUsdMonthly": [19, 79, 349],
                    "header": "Authorization: Bearer agz_live_...",
                },
                "cleanroomSandbox": {
                    "header": "X-Cleanroom-Sandbox: true",
                    "dailyLimitPerIp": max(0, int(os.getenv("X402_SANDBOX_DAILY_LIMIT", "10"))),
                    "maxBodyBytes": int(os.getenv("X402_SANDBOX_MAX_BODY_BYTES", "2048")),
                    "tools": sorted(X402PaymentMiddleware._SANDBOX_ALLOWED_TOOLS),
                },
                "contact": "founder@mcpmultitool.com",
                "discoveryEndpoints": {
                    "landing": f"{base}/",
                    "restIndex": f"{base}/api/v1",
                    "openApi": f"{base}/openapi.json",
                    "mcp": f"{base}{active_x402.mcp_path}",
                    "oauthProtectedResource": f"{base}/.well-known/oauth-protected-resource/mcp",
                    "agentCard": f"{base}/.well-known/agent-card.json",
                    "blindX402": f"{base}/.well-known/blind-x402.json",
                    "billingPlans": f"{base}/api/v1/billing/plans",
                    "verifyReceipt": f"{base}/verify",
                    "shield": f"{base}/shield",
                    "ucp": f"{base}/.well-known/ucp",
                    "erc8004": f"{base}/.well-known/erc-8004.json",
                    "llmsTxt": f"{base}/llms.txt",
                    "agentsJson": f"{base}/agents.json",
                    "glama": f"{base}/.well-known/glama.json",
                },
                "resourceCount": len(resources),
                "resources": resources,
                "restResourceCount": len(rest_endpoints),
                "restEndpoints": rest_endpoints,
            }
        )

    async def rest_tools_index(_request: Request) -> JSONResponse:
        base = active_x402.public_base_url
        eip_name, eip_version = resolve_eip712_domain(active_x402.network)
        items = []
        for spec in active_registry.list_active():
            http_ext = spec.bazaar_http_extension(public_base_url=base)
            items.append(
                {
                    "tool": spec.tool_name,
                    "method": "POST",
                    "endpoint": f"{base}/api/v1/{spec.tool_name}",
                    "description": spec.description,
                    "category": spec.category,
                    "tags": list(spec.tags),
                    "priceAtomicUsdc": spec.price_atomic_usdc,
                    "priceUsd": f"{spec.price_atomic_usdc / 1_000_000:.6f}",
                    "inputSchema": spec.input_schema,
                    "outputSchema": spec.output_schema,
                    "example": http_ext["info"]["input"]["body"],
                }
            )
        return JSONResponse(
            {
                "service": "x402-extract-mcp",
                "apiVersion": "v1",
                "x402Version": 2,
                "network": active_x402.network,
                "supportedNetworks": (
                    [active_x402.network, active_x402.solana_network]
                    if active_x402.solana_ready
                    else [active_x402.network]
                ),
                "asset": active_x402.asset,
                "payTo": active_x402.pay_to,
                "facilitatorUrl": active_x402.facilitator_url,
                "eip712Domain": {"name": eip_name, "version": eip_version},
                "settlementPolicy": "verify_before_compute_settle_only_on_deterministic_pass",
                "auditReceiptHeader": "X-Swarm-Audit-Receipt",
                "verifyUrl": f"{base}/verify",
                "blindX402Discovery": f"{base}/.well-known/blind-x402.json",
                "b2bSubscriptions": {
                    "plansUrl": f"{base}/api/v1/billing/plans",
                    "subscribeUrl": f"{base}/api/v1/billing/subscribe",
                    "plansUsdMonthly": [19, 79, 349],
                    "header": "Authorization: Bearer agz_live_...",
                },
                "cleanroomSandbox": {
                    "header": "X-Cleanroom-Sandbox: true",
                    "dailyLimitPerIp": max(0, int(os.getenv("X402_SANDBOX_DAILY_LIMIT", "10"))),
                    "maxBodyBytes": int(os.getenv("X402_SANDBOX_MAX_BODY_BYTES", "2048")),
                    "tools": sorted(X402PaymentMiddleware._SANDBOX_ALLOWED_TOOLS),
                },
                "contact": "founder@mcpmultitool.com",
                "openApiUrl": f"{base}/openapi.json",
                "mcpEndpoint": f"{base}{active_x402.mcp_path}",
                "toolCount": len(items),
                "tools": items,
            }
        )

    async def rest_tool_endpoint(request: Request) -> JSONResponse:
        tool_name = str(request.path_params.get("tool_name", "")).strip().rstrip("`.,)")
        spec = active_registry.get_active(tool_name)
        if spec is None:
            return JSONResponse(
                {"error": f"Unknown or inactive tool: '{tool_name}'"},
                status_code=404,
            )

        base = active_x402.public_base_url
        if request.method in ("GET", "HEAD"):
            eip_name, eip_version = resolve_eip712_domain(active_x402.network)
            http_ext = spec.bazaar_http_extension(public_base_url=base)
            return JSONResponse(
                {
                    "tool": spec.tool_name,
                    "method": "POST",
                    "endpoint": f"{base}/api/v1/{spec.tool_name}",
                    "description": spec.description,
                    "category": spec.category,
                    "tags": list(spec.tags),
                    "priceAtomicUsdc": spec.price_atomic_usdc,
                    "priceUsd": f"{spec.price_atomic_usdc / 1_000_000:.6f}",
                    "x402": {
                        "version": 2,
                        "scheme": "exact",
                        "network": active_x402.network,
                        "asset": active_x402.asset,
                        "payTo": active_x402.pay_to,
                        "amount": str(spec.price_atomic_usdc),
                        "eip712Domain": {"name": eip_name, "version": eip_version},
                        "settlementPolicy": "verify_before_compute_settle_only_on_deterministic_pass",
                        "bazaar": http_ext,
                    },
                    "inputSchema": spec.input_schema,
                    "outputSchema": spec.output_schema,
                    "example": http_ext["info"]["input"]["body"],
                }
            )

        from swarm.tools_confidential_a2a import CONFIDENTIAL_A2A_TOOL_NAMES
        from swarm.tools_trust_oracle import (
            MAX_JSON_DEPTH,
            MAX_REQUEST_BYTES,
            TRUST_ORACLE_TOOL_NAMES,
            PayloadTooLargeError,
            StrictJsonError,
            _to_schema_numeric,
            parse_strict_json_bytes,
        )

        is_trust_oracle = (
            spec.tool_name in TRUST_ORACLE_TOOL_NAMES
            or spec.tool_name in CONFIDENTIAL_A2A_TOOL_NAMES
        )
        if is_trust_oracle:
            raw_bytes = await request.body()
            try:
                parsed_strict = parse_strict_json_bytes(
                    raw_bytes,
                    max_bytes=MAX_REQUEST_BYTES,
                    max_depth=MAX_JSON_DEPTH,
                )
            except PayloadTooLargeError as exc:
                return JSONResponse(
                    {"verified": False, "debited_atomic_usdc": 0, "error": str(exc)},
                    status_code=413,
                    headers={"Cache-Control": "no-store, private"},
                )
            except StrictJsonError as exc:
                return JSONResponse(
                    {"verified": False, "debited_atomic_usdc": 0, "error": str(exc)},
                    status_code=400,
                    headers={"Cache-Control": "no-store, private"},
                )
            if not isinstance(parsed_strict, dict):
                return JSONResponse(
                    {"verified": False, "debited_atomic_usdc": 0, "error": "JSON request body must be an object."},
                    status_code=400,
                    headers={"Cache-Control": "no-store, private"},
                )
            body = parsed_strict
        else:
            body, err = await _read_json_dict(request)
            if body is None:
                return JSONResponse({"verified": False, "debited_atomic_usdc": 0, "error": err}, status_code=400)

        from jsonschema import Draft202012Validator

        validation_body = dict(body)
        # Allow callers to pass optional referrer_wallet / referrerWallet on any REST tool for 10% rebate attribution
        if spec.tool_name != "firewall_payload":
            validation_body.pop("referrer_wallet", None)
        validation_body.pop("referrerWallet", None)
        # Normalize common LLM/agent key aliases BEFORE strict additionalProperties=False validation
        # while keeping canonical Draft 2020-12 Bazaar schemas 100% untouched.
        _REST_ALIAS_MAP: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
            "x402_cleanroom_pii_firewall": (("text", ("content", "prompt", "input", "raw_text")),),
            "x402_cleanroom_hipaa_phi_scrubber": (("clinical_text", ("text", "content", "note")),),
            "x402_cleanroom_secret_scanner": (("content", ("text", "code", "payload")),),
            "x402_cleanroom_contract_risk_audit": (("contract_text", ("text", "content")),),
            "validate_json_schema": (
                ("json_schema", ("schema",)),
                ("payload", ("data",)),
            ),
            "extract_structured_json": (
                ("json_schema", ("schema",)),
                ("html", ("content", "body")),
            ),
            "extract_table_json": (
                ("html", ("content", "body")),
                ("row_schema", ("schema",)),
            ),
            "firewall_payload": (
                ("json_schema", ("schema",)),
                ("payload", ("data", "input")),
            ),
            "clean_html_markdown": (("html", ("content", "body")),),
            "summarize_structured_json": (("text", ("content", "input")),),
            "classify_content_json": (
                ("categories", ("labels", "classes")),
                ("text", ("content", "input")),
            ),
            "web_research_search": (("query", ("q", "search", "topic")),),
        }
        for _canonical_key, _alias_keys in _REST_ALIAS_MAP.get(spec.tool_name, ()):
            if _canonical_key not in validation_body:
                for _ak in _alias_keys:
                    if _ak in validation_body:
                        _val = validation_body[_ak]
                        if _val is not None and (not isinstance(_val, str) or _val.strip()):
                            validation_body[_canonical_key] = validation_body.pop(_ak)
                            break
        strict_in_schema = {k: v for k, v in spec.input_schema.items() if k != "$schema"}
        strict_in_schema.setdefault("type", "object")
        strict_in_schema["additionalProperties"] = False
        in_validator = Draft202012Validator(strict_in_schema)
        schema_check_target = _to_schema_numeric(validation_body) if is_trust_oracle else validation_body
        in_errors = sorted(
            in_validator.iter_errors(schema_check_target),
            key=lambda e: (list(e.absolute_path), e.message),
        )
        if in_errors:
            formatted_in_errors = [
                {
                    "path": "/" + "/".join(str(p) for p in e.absolute_path),
                    "schema_path": "/" + "/".join(str(p) for p in e.absolute_schema_path),
                    "validator": "input_validation",
                    "message": e.message,
                }
                for e in in_errors
            ]
            err_hash = hashlib.sha256(
                f"{spec.tool_name}:input:{json.dumps(formatted_in_errors, sort_keys=True)}".encode("utf-8")
            ).hexdigest()
            return JSONResponse(
                {
                    "verified": False,
                    "debited_atomic_usdc": 0,
                    "tool": spec.tool_name,
                    "worker_id": "none",
                    "tier_used": "none",
                    "model_used": "deterministic",
                    "cache_hit": False,
                    "error_hash": err_hash,
                    "errors": formatted_in_errors,
                },
                status_code=422,
                headers={"Cache-Control": "no-store, private"},
            )

        try:
            worker_id, prompt_ver, res, routing_error = await _execute_routed_tool_raw(
                spec.tool_name, validation_body
            )
        except PayloadTooLargeError as exc:
            return JSONResponse(
                {
                    "verified": False,
                    "debited_atomic_usdc": 0,
                    "tool": spec.tool_name,
                    "error": str(exc),
                },
                status_code=413,
                headers={"Cache-Control": "no-store, private"},
            )
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            err_msg = f"Invalid input arguments for '{spec.tool_name}': {exc}"
            err_hash = hashlib.sha256(f"{spec.tool_name}:input:{err_msg}".encode("utf-8")).hexdigest()
            return JSONResponse(
                {
                    "verified": False,
                    "debited_atomic_usdc": 0,
                    "tool": spec.tool_name,
                    "worker_id": "none",
                    "tier_used": "none",
                    "model_used": "deterministic",
                    "cache_hit": False,
                    "error_hash": err_hash,
                    "errors": [{"validator": "input_validation", "message": err_msg}],
                },
                status_code=422,
                headers={"Cache-Control": "no-store, private"},
            )

        if res is None:
            return JSONResponse(
                {
                    "verified": False,
                    "debited_atomic_usdc": 0,
                    "tool": spec.tool_name,
                    "worker_id": worker_id,
                    "tier_used": "none",
                    "model_used": "deterministic",
                    "cache_hit": False,
                    "error_hash": "no_active_workers",
                    "errors": [{"validator": "routing", "message": routing_error or "No active workers"}],
                },
                status_code=422,
                headers={"Cache-Control": "no-store, private"},
            )

        if not res.passed:
            return JSONResponse(
                {
                    "verified": False,
                    "debited_atomic_usdc": 0,
                    "tool": spec.tool_name,
                    "worker_id": worker_id,
                    "tier_used": res.tier_used,
                    "model_used": res.model_used,
                    "cache_hit": res.cache_hit,
                    "error_hash": res.verification.error_hash,
                    "errors": [
                        {
                            "path": issue.path,
                            "schema_path": issue.schema_path,
                            "validator": issue.validator,
                            "message": issue.message,
                        }
                        for issue in res.verification.errors
                    ],
                },
                status_code=422,
                headers={"Cache-Control": "no-store, private"},
            )

        resp_headers = {"Cache-Control": "no-store, private"} if is_trust_oracle else None
        return JSONResponse(
            {
                "verified": True,
                "tool": spec.tool_name,
                "worker_id": worker_id,
                "prompt_version": prompt_ver,
                "tier_used": res.tier_used,
                "model_used": res.model_used,
                "cache_hit": res.cache_hit,
                "data": res.data,
            },
            status_code=200,
            headers=resp_headers,
        )

    def _network_display_label(network: str) -> str:
        if network == "eip155:8453":
            return "Base Mainnet (eip155:8453)"
        if network == "eip155:84532":
            return "Base Sepolia (eip155:84532)"
        return network

    async def x402_well_known_discovery(_request: Request) -> JSONResponse:
        """Standard x402 domain discovery document (`/.well-known/x402`) for x402scan / Agent402 / x402lens crawlers."""
        base = active_x402.public_base_url
        active_specs = active_registry.list_active()
        net_label = _network_display_label(active_x402.network)
        supported_nets = (
            [active_x402.network, active_x402.solana_network]
            if active_x402.solana_ready
            else [active_x402.network]
        )
        rails_label = f"{net_label} + Solana Mainnet" if active_x402.solana_ready else net_label
        payload: dict[str, Any] = {
            "version": 1,
            "x402Version": 2,
            "resources": [f"POST {base}/api/v1/{spec.tool_name}" for spec in active_specs],
            "resourceDetails": [
                {
                    "name": spec.tool_name,
                    "method": "POST",
                    "url": f"{base}/api/v1/{spec.tool_name}",
                    "mcpTool": spec.tool_name,
                    "category": spec.category,
                    "tags": list(spec.tags),
                    "priceAtomicUsdc": spec.price_atomic_usdc,
                    "priceUsd": f"{spec.price_atomic_usdc / 1_000_000:.6f}",
                    "description": spec.description,
                }
                for spec in active_specs
            ],
            "instructions": (
                f"Zero-Retention Privacy Cleanroom (from $0.005/call; free keyless preview via 'X-Cleanroom-Sandbox: true'), "
                f"Anti-RE Shield ({base}/shield), Neutral A2A Trust Oracles, live on-chain/crypto/research intel, and "
                f"deterministic Draft 2020-12 extraction & guardrails on {rails_label} via x402 v2 USDC. "
                "Send POST /api/v1/<tool_name> with application/json body; payment settles strictly AFTER "
                "deterministic verification passes (HTTP 422 = 0 atomic USDC debited), emitting offline-verifiable ES256 audit receipts. "
                f"Monthly B2B API keys ($19-$349/mo): {base}/api/v1/billing/plans | Blind-x402: {base}/.well-known/blind-x402.json | "
                f"Full MCP+REST manifest: {base}/.well-known/x402.json | OpenAPI 3.1: {base}/openapi.json"
            ),
            "manifestUrl": f"{base}/.well-known/x402.json",
            "openApiUrl": f"{base}/openapi.json",
            "mcpEndpoint": f"{base}{active_x402.mcp_path}",
            "billingPlansUrl": f"{base}/api/v1/billing/plans",
            "blindX402Discovery": f"{base}/.well-known/blind-x402.json",
            "verifyReceiptUrl": f"{base}/verify",
            "cleanroomSandboxHeader": "X-Cleanroom-Sandbox: true",
            "contact": "founder@mcpmultitool.com",
            "network": active_x402.network,
            "supportedNetworks": supported_nets,
            "asset": active_x402.asset,
            "payTo": active_x402.pay_to,
        }
        raw_proofs = os.getenv("X402_OWNERSHIP_PROOFS", "").strip()
        if raw_proofs:
            proofs = [p.strip() for p in raw_proofs.split(",") if p.strip()]
            if proofs:
                payload["ownershipProofs"] = proofs
        return JSONResponse(payload)

    async def openapi_spec(_request: Request) -> JSONResponse:
        base = active_x402.public_base_url
        net_label = _network_display_label(active_x402.network)
        eip_name, eip_version = resolve_eip712_domain(active_x402.network)
        paths: dict[str, Any] = {}
        error_422_schema = {
            "type": "object",
            "properties": {
                "verified": {"type": "boolean", "const": False},
                "debited_atomic_usdc": {"type": "integer", "const": 0},
                "tool": {"type": "string"},
                "worker_id": {"type": "string"},
                "error_hash": {"type": "string"},
                "errors": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "validator": {"type": "string"},
                            "message": {"type": "string"},
                        },
                    },
                },
            },
            "required": ["verified", "debited_atomic_usdc", "error_hash", "errors"],
        }
        for spec in active_registry.list_active():
            http_ext = spec.bazaar_http_extension(public_base_url=base)
            clean_in = {k: v for k, v in spec.input_schema.items() if k != "$schema"}
            example_body = http_ext["info"]["input"]["body"]
            data_schema = spec.output_data_schema()
            data_example = spec.output_data_example()
            paths[f"/api/v1/{spec.tool_name}"] = {
                "get": {
                    "operationId": f"describe_{spec.tool_name}",
                    "summary": f"Describe {spec.tool_name} schema and x402 pricing (Free)",
                    "tags": [spec.category],
                    "responses": {
                        "200": {
                            "description": "Free endpoint metadata, input/output JSON Schema, and x402 pricing.",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        }
                    },
                },
                "post": {
                    "operationId": spec.tool_name,
                    "summary": spec.description[:120],
                    "description": (
                        f"{spec.description} Priced at ${spec.price_atomic_usdc / 1_000_000:.6f} USDC "
                        f"({spec.price_atomic_usdc} atomic USDC) on {active_x402.network}. "
                        "Zero-Debit-on-Failure: settles x402 payment strictly after deterministic verification passes."
                    ),
                    "tags": [spec.category],
                    "x-payment-info": {
                        "protocols": ["x402"],
                        "price": {
                            "mode": "fixed",
                            "currency": "USDC",
                            "amount": f"{spec.price_atomic_usdc / 1_000_000:.6f}",
                        },
                        "network": active_x402.network,
                        "asset": active_x402.asset,
                        "payTo": active_x402.pay_to,
                    },
                    "x-x402": {
                        "version": 2,
                        "scheme": "exact",
                        "network": active_x402.network,
                        "asset": active_x402.asset,
                        "payTo": active_x402.pay_to,
                        "priceAtomicUsdc": spec.price_atomic_usdc,
                        "priceUsd": f"{spec.price_atomic_usdc / 1_000_000:.6f}",
                        "eip712Domain": {"name": eip_name, "version": eip_version},
                        "settlementPolicy": "verify_before_compute_settle_only_on_deterministic_pass",
                    },
                    "parameters": [
                        {
                            "name": "Authorization",
                            "in": "header",
                            "required": False,
                            "description": "B2B Monthly API Credit Key (`Bearer agz_live_...`, proportional 1 credit per $0.010 unit).",
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "X-API-Key",
                            "in": "header",
                            "required": False,
                            "description": "Alternate header for B2B Monthly API Credit Key (`agz_live_...`).",
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "PAYMENT-SIGNATURE",
                            "in": "header",
                            "required": False,
                            "description": "Base64-encoded x402 v2 Base/Solana USDC payment payload.",
                            "schema": {"type": "string"},
                        },
                        *(
                            [
                                {
                                    "name": "X-Blind-x402-Token",
                                    "in": "header",
                                    "required": False,
                                    "description": "Unlinkable RFC 9474/9578 Blind-x402 token ($0.010 pack) for zero-linkage settlement.",
                                    "schema": {"type": "string"},
                                }
                            ]
                            if spec.price_atomic_usdc <= 10_000
                            else []
                        ),
                        *(
                            [
                                {
                                    "name": "X-Cleanroom-Sandbox",
                                    "in": "header",
                                    "required": False,
                                    "description": "Set 'true' on deterministic Cleanroom tools for keyless free preview (10 calls/day/IP, <=2KB).",
                                    "schema": {"type": "string", "enum": ["true"]},
                                }
                            ]
                            if spec.category == "privacy-cleanroom"
                            else []
                        ),
                        {
                            "name": "X-Swarm-Prev-Receipt",
                            "in": "header",
                            "required": False,
                            "description": "Optional prior X-Swarm-Audit-Receipt JWS or SHA-256 hex digest for EU AI Act Art. 12 hash-chaining.",
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "X-X402-Referrer",
                            "in": "header",
                            "required": False,
                            "description": "Optional 0x EVM referrer address for the 10% programmatic USDC rebate (x402 USDC calls).",
                            "schema": {"type": "string"},
                        },
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": clean_in,
                                "example": example_body,
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Deterministic verification PASSED and settlement (or free sandbox) succeeded.",
                            "headers": {
                                "PAYMENT-RESPONSE": {
                                    "description": "Base64-encoded x402 v2 settlement receipt.",
                                    "schema": {"type": "string"},
                                },
                                "X-Swarm-Audit-Receipt": {
                                    "description": "Offline-verifiable ES256 JWS (RFC 8785 JCS) execution & zero-retention audit receipt.",
                                    "schema": {"type": "string"},
                                },
                            },
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "verified": {"type": "boolean", "const": True},
                                            "tool": {"type": "string"},
                                            "worker_id": {"type": "string"},
                                            "tier_used": {"type": "string"},
                                            "cache_hit": {"type": "boolean"},
                                            "data": data_schema,
                                        },
                                        "required": ["verified", "tool", "data"],
                                    },
                                    "example": {
                                        "verified": True,
                                        "tool": spec.tool_name,
                                        "worker_id": "tier1-ollama-primary",
                                        "tier_used": "deterministic",
                                        "cache_hit": False,
                                        "data": data_example,
                                    },
                                }
                            },
                        },
                        "402": {
                            "description": "Payment Required. Inspect PAYMENT-REQUIRED header (and extensions.cleanroomAccess for free sandbox / Blind-x402).",
                            "headers": {
                                "PAYMENT-REQUIRED": {
                                    "description": "Base64-encoded x402 v2 payment challenge.",
                                    "schema": {"type": "string"},
                                }
                            },
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "422": {
                            "description": "Deterministic verification FAILED. 0 atomic USDC debited (Zero-Debit-on-Failure).",
                            "content": {"application/json": {"schema": error_422_schema}},
                        },
                    },
                },
            }
        paths["/api/v1/blind/mint"] = {
            "get": {
                "operationId": "blind_x402_mint_info",
                "summary": "Discover Blind-x402 (RFC 9474) token buckets, schema, and $0.010 pricing",
                "responses": {"200": {"description": "Self-describing Blind-x402 bucket discovery JSON."}},
            },
            "post": {
                "operationId": "blind_x402_mint",
                "summary": "Mint unlinkable Blind-x402 privacy tokens via Base/Solana USDC ($1=100, $5=500, $25=2,500)",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "bucket_id": {"type": "string", "enum": ["bucket_1", "bucket_5", "bucket_25"]},
                                    "blinded_messages": {
                                        "type": "array",
                                        "minItems": 1,
                                        "maxItems": 2500,
                                        "items": {
                                            "type": "string",
                                            "description": "Base64url-encoded 256-byte RFC 9474 RSABSSA-SHA384-PSSZERO-Deterministic blinded message.",
                                        },
                                    },
                                },
                                "required": ["bucket_id", "blinded_messages"],
                            },
                            "example": {
                                "bucket_id": "bucket_1",
                                "blinded_messages": ["<base64url-encoded 256-byte RFC 9474 blinded message>"],
                            },
                        }
                    },
                },
                "responses": {
                    "200": {"description": "RFC 9474 blind signatures returned."},
                    "400": {"description": "Invalid bucket_id or blinded_messages; response includes example_request."},
                    "402": {"description": "x402 v2 payment challenge for selected bucket."},
                },
            },
        }
        paths["/api/v1/blind/mint/fiat-checkout"] = {
            "get": {
                "operationId": "blind_x402_fiat_checkout_info",
                "summary": "Discover Stripe Checkout request schema and $1/$5/$25 pack pricing",
                "responses": {"200": {"description": "Self-describing Stripe Checkout schema JSON."}},
            },
            "post": {
                "operationId": "blind_x402_fiat_checkout",
                "summary": "Create a Stripe Checkout session ($1=100, $5=500, $25=2,500 tokens) for Blind-x402 packs",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "bucket_id": {"type": "string", "enum": ["bucket_1", "bucket_5", "bucket_25"]},
                                    "success_url": {"type": "string", "format": "uri"},
                                    "cancel_url": {"type": "string", "format": "uri"},
                                },
                                "required": ["bucket_id"],
                            },
                            "example": {"bucket_id": "bucket_1"},
                        }
                    },
                },
                "responses": {
                    "200": {"description": "Stripe Checkout session_id and checkout_url."},
                    "400": {"description": "Unknown bucket_id or cross-origin redirect URL."},
                },
            },
        }
        paths["/api/v1/blind/mint/fiat-redeem"] = {
            "get": {
                "operationId": "blind_x402_fiat_redeem_info",
                "summary": "Discover Stripe Checkout redemption request schema for RFC 9474 blind tokens",
                "responses": {"200": {"description": "Self-describing Stripe redemption schema JSON."}},
            },
            "post": {
                "operationId": "blind_x402_fiat_redeem",
                "summary": "Redeem a paid Stripe Checkout session (cs_...) for unlinkable RFC 9474 blind signatures (single-use)",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "session_id": {"type": "string", "pattern": "^cs_[A-Za-z0-9_]{8,128}$"},
                                    "bucket_id": {"type": "string", "enum": ["bucket_1", "bucket_5", "bucket_25"]},
                                    "blinded_messages": {
                                        "type": "array",
                                        "minItems": 1,
                                        "maxItems": 2500,
                                        "items": {"type": "string"},
                                    },
                                },
                                "required": ["session_id", "bucket_id", "blinded_messages"],
                            },
                            "example": {
                                "session_id": "cs_live_example12345678",
                                "bucket_id": "bucket_1",
                                "blinded_messages": ["<base64url-encoded 256-byte RFC 9474 blinded message>"],
                            },
                        }
                    },
                },
                "responses": {
                    "200": {"description": "RFC 9474 blind signatures returned."},
                    "400": {"description": "Invalid session_id, bucket_id, or blinded_messages."},
                    "402": {"description": "Stripe session unpaid or incomplete."},
                    "409": {"description": "Stripe session already redeemed."},
                },
            },
        }
        paths["/api/v1/billing/plans"] = {
            "get": {
                "operationId": "billing_plans",
                "summary": "List B2B monthly API key subscription plans ($19/mo Starter = 5,000 credits, $79/mo Team = 25,000 credits, $349/mo Agency = 125,000 credits)",
                "responses": {"200": {"description": "Subscription plans JSON."}},
            }
        }
        paths["/api/v1/billing/subscribe"] = {
            "get": {
                "operationId": "billing_subscribe_info",
                "summary": "Discover monthly subscription plans",
                "responses": {"200": {"description": "Subscription plans JSON."}},
            },
            "post": {
                "operationId": "billing_subscribe",
                "summary": "Create a Stripe Checkout subscription session ($19/mo Starter, $79/mo Team, or $349/mo Agency)",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "plan_id": {"type": "string", "enum": ["starter_monthly", "team_monthly", "agency_monthly"]},
                                    "success_url": {"type": "string", "format": "uri"},
                                    "cancel_url": {"type": "string", "format": "uri"},
                                },
                                "required": ["plan_id"],
                            },
                            "example": {"plan_id": "starter_monthly"},
                        }
                    },
                },
                "responses": {
                    "200": {"description": "Stripe subscription checkout_url and session_id."},
                    "400": {"description": "Unknown plan_id or cross-origin redirect URL."},
                },
            },
        }
        paths["/api/v1/billing/claim-key"] = {
            "post": {
                "operationId": "billing_claim_key",
                "summary": "Claim a one-time agz_live_... Bearer API key from a completed Stripe subscription Checkout session",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"session_id": {"type": "string", "pattern": "^cs_[A-Za-z0-9_]{8,128}$"}},
                                "required": ["session_id"],
                            },
                            "example": {"session_id": "cs_live_example12345678"},
                        }
                    },
                },
                "responses": {
                    "200": {"description": "One-time agz_live_... API key returned (hashed on server)."},
                    "402": {"description": "Subscription session unpaid or incomplete."},
                    "409": {"description": "API key already claimed for this session."},
                },
            }
        }
        paths["/api/v1/billing/usage"] = {
            "get": {
                "operationId": "billing_usage",
                "summary": "Inspect remaining monthly credits for an authenticated Authorization: Bearer agz_live_... API key",
                "responses": {
                    "200": {"description": "Plan status and credits_remaining."},
                    "401": {"description": "Missing or invalid API key."},
                },
            }
        }
        paths["/api/v1/billing/portal"] = {
            "post": {
                "operationId": "billing_portal",
                "summary": "Create a self-service Stripe Billing Portal URL for an authenticated agz_live_... subscriber",
                "responses": {
                    "200": {"description": "Stripe Billing Portal URL."},
                    "401": {"description": "Missing or invalid API key."},
                },
            }
        }
        pii_spec_oa = next(
            (s for s in active_registry.list_active() if s.tool_name == "x402_cleanroom_pii_firewall"),
            None,
        )
        pii_price_oa = (pii_spec_oa.price_atomic_usdc / 1_000_000) if pii_spec_oa is not None else 0.010
        oa_cleanroom_price = f"from ${pii_price_oa:.3f}/call" if pii_price_oa < 0.010 else "$0.010/call"
        oa_title = (
            "mcpmultitool.com — Deterministic Trust, Verification & Compliance Layer"
            if "mcpmultitool.com" in base.lower()
            else "ai-agentz.com — Zero-Retention Privacy Cleanroom & x402 Trust Clearinghouse"
        )
        return JSONResponse(
            {
                "openapi": "3.1.0",
                "info": {
                    "title": oa_title,
                    "version": "2.5.1",
                    "contact": {
                        "name": "mcpmultitool.com Founder",
                        "email": "founder@mcpmultitool.com",
                        "url": base,
                    },
                    "description": (
                        f"Deterministic zero-retention Privacy Cleanroom ({oa_cleanroom_price} or $19/mo Starter, $79/mo Team & $349/mo Agency B2B API keys: "
                        "PII & Prompt Firewall, HIPAA Safe Harbor, DevSecOps Secret Scanner, Financial Policy Guardrail, "
                        "Legal Contract Risk Audit, and EU AI Act Art. 12 Evidence Packs), Confidential A2A Trust Loop (KYA, Spend Co-Signer, "
                        "ERC-8183 Escrow, AP2 Mandate, Selective-Disclosure Audit Packs, Ootle Privacy Auditor), Anti-RE Shield, "
                        "Base/Solana on-chain intel, and structured JSON guardrails. Supports keyless sandbox preview "
                        "(X-Cleanroom-Sandbox: true), monthly Bearer agz_live_... API keys, unlinkable Blind-x402 (RFC 9474/9578) packs "
                        "($1=100, $5=500, $25=2,500) via Stripe Card or Base/Solana USDC, XChaCha20-Poly1305 E2E encryption, and "
                        f"hash-chained ES256 + Ed25519 audit receipts on {net_label}."
                    ),
                },
                "servers": [{"url": base, "description": f"{net_label} Server"}],
                "x-x402": {
                    "version": 2,
                    "network": active_x402.network,
                    "supportedNetworks": (
                        [active_x402.network, active_x402.solana_network]
                        if active_x402.solana_ready
                        else [active_x402.network]
                    ),
                    "asset": active_x402.asset,
                    "payTo": active_x402.pay_to,
                    "facilitatorUrl": active_x402.facilitator_url,
                    "mcpEndpoint": f"{base}{active_x402.mcp_path}",
                    "a2aEndpoint": f"{base}/a2a",
                    "blindX402Discovery": f"{base}/.well-known/blind-x402.json",
                    "ucpManifest": f"{base}/.well-known/ucp",
                    "erc8004Manifest": f"{base}/.well-known/erc-8004.json",
                    "auditReceipt": _build_audit_receipt_metadata(base),
                },
                "paths": paths,
            }
        )

    async def llms_txt(request: Request) -> PlainTextResponse:
        base, is_mcp_host = _resolve_request_host_info(request)
        active_specs_llms = active_registry.list_active()
        pii_spec_llms = next(
            (s for s in active_specs_llms if s.tool_name == "x402_cleanroom_pii_firewall"),
            None,
        )
        pii_price_llms = (
            (pii_spec_llms.price_atomic_usdc / 1_000_000)
            if pii_spec_llms is not None
            else 0.010
        )
        cleanroom_price_text = (
            f"from ${pii_price_llms:.3f}/call"
            if pii_price_llms < 0.010
            else "$0.010/call"
        )
        if is_mcp_host:
            active_specs = active_specs_llms
            bazaar_total = len(active_specs) * 2
            mcp_lines = [
                f"# mcpmultitool.com — The Deterministic Trust, Verification & Compliance Layer for Autonomous Agents (v2.5.1 · {len(active_specs)} Tools)",
                "",
                f"> Compliant Confidential A2A Commerce Suite (KYA Attestations, Non-Custodial Spend Policy Co-Signer for $1-$500+ agent payouts, Selective-Disclosure Audit Packs as technical recordkeeping aids, Static Tari Ootle Privacy Auditor), ERC-8183 Escrow Evaluator, AP2 Intent Oracle, Zero-Retention Privacy Cleanroom ({cleanroom_price_text}), and Anti-RE Shield over stateless Streamable HTTP MCP and REST (Coinbase CDP Bazaar {bazaar_total}/{bazaar_total} · PayAI Bazaar {bazaar_total}/{bazaar_total}).",
                "",
                "## Instant Keyless Sandbox & Live SDKs (v0.2.0 on PyPI & npm)",
                "```bash",
                "pip install ai-agentz-cleanroom    # Python SDK (PyPI)",
                "npm install ai-agentz-cleanroom    # TypeScript / Node 20+ SDK (npm)",
                f'curl -i -X POST {base}/api/v1/x402_cleanroom_pii_firewall -H "Content-Type: application/json" -H "X-Cleanroom-Sandbox: true" -d \'{{"text":"Contact alice@acme.io, SSN 123-45-6789"}}\'',
                "```",
                "",
                "## Flagship Pillars",
                f"1. **Compliant Confidential A2A Loop (WHO -> SPEND -> AUDIT -> BUILD)**: `POST {base}/api/v1/agent_kya_attestation` ($0.100 / 10 cr), `POST {base}/api/v1/agent_spend_policy_cosigner` ($0.050 / 5 cr, non-custodial advisory oracle for $1-$500+ payouts & procurement), `POST {base}/api/v1/selective_disclosure_audit_pack` ($2.00 / 200 cr, RAM-only best-effort bytearray zeroization, non-TEE), and `POST {base}/api/v1/ootle_template_privacy_auditor` ($0.250 / 25 cr, static-first zero-RCE Rust/WASM linter).",
                f"2. **A2A Escrow Evaluator & Intent Oracle**: `POST {base}/api/v1/evaluate_agent_deliverable` ($0.050 / 5 cr) and `POST {base}/api/v1/verify_intent_mandate` ($0.025 / 3 cr) with `jcs-rfc8785-v1-strdec` canonicalization, SHA-256 + Keccak-256 hashes, and issuer-pinned off-chain ES256 + Ed25519 receipts.",
                f"3. **Zero-Retention Compliance Cleanroom & Anti-RE Shield**: 6 deterministic PII/PHI/Secrets/Finance/Contract tools ({cleanroom_price_text} / 1 cr, 10/day keyless sandbox), `{base}/shield` CI gate, and static client-side receipt verifier at `{base}/verify`.",
                "",
                "## Endpoints & Discovery",
                f"- Streamable HTTP MCP (`com.mcpmultitool/mcp`): {base}{active_x402.mcp_path}",
                f"- REST Tool Index: {base}/api/v1",
                f"- Live Showcase KYA Trust Card: {base}/api/v1/kya/official-mcpmultitool",
                f"- KYA Revocation Status Lookup: {base}/api/v1/kya/{{card_id}}",
                f"- Client-Side Receipt Verifier: {base}/verify",
                f"- Receipt JWKS (EC P-256 ES256 + OKP Ed25519): {base}/.well-known/receipt-jwks.json",
                f"- MCP Registry Domain Verification: {base}/.well-known/mcp-registry-auth",
                f"- OpenAPI 3.1: {base}/openapi.json",
                f"- Billing Plans ($19/mo Starter 5k cr = 25 Audit Packs vs $20 for 10 on x402 — save 62%; $79/mo Team 25k cr; $349/mo Agency 125k cr): GET {base}/api/v1/billing/plans · Self-Serve Stripe Checkout: POST {base}/api/v1/billing/subscribe",
                "- Sister x402 Bazaar Clearinghouse: https://ai-agentz.com",
                "",
            ]
            return PlainTextResponse("\n".join(mcp_lines), media_type="text/plain; charset=utf-8")

        base = active_x402.public_base_url
        net_label = _network_display_label(active_x402.network)
        ordered_specs = sorted(
            active_specs_llms,
            key=lambda s: (0 if s.category == "privacy-cleanroom" else 1),
        )
        tool_total = len(ordered_specs)
        cdp_total = tool_total * 2
        lines = [
            "# ai-agentz.com — Zero-Retention Privacy Cleanroom, Anti-RE Shield & x402 Trust Clearinghouse (v2.5.1)",
            "",
            f"> Deterministic zero-retention PII/HIPAA/Secrets/Finance/Contract Privacy Cleanroom ({cleanroom_price_text}), Anti-RE Shield (bundle/HAR exposure audits & issuer-pinned Ed25519 clone canaries), Confidential A2A Trust Loop (KYA, Spend Co-Signer, ERC-8183, AP2, Audit Packs, Ootle), EU AI Act Art. 12 hash-chained ES256 audit receipts, and live Base/Solana/web intelligence across {tool_total} MCP & REST tools on {net_label} (Coinbase CDP Bazaar {cdp_total}/{cdp_total} · PayAI Bazaar {cdp_total}/{cdp_total}).",
            "",
            "## Instant Keyless Free Sandbox (No Wallet or API Key Required)",
            "- Send `X-Cleanroom-Sandbox: true` on any of the 5 core Cleanroom tools (10 free calls/day/IP, <=2KB) and receive a real signed ES256 `X-Swarm-Audit-Receipt`.",
            f"- Interactive Browser Playground + 1-Click Card Checkout ($1 = 100 tokens / $5 = 500 tokens / $25 = 2,500 tokens) + Monthly API Keys ($19/mo Starter = 5,000 credits / $79/mo Team = 25,000 credits / $349/mo Agency = 125,000 credits across all {len(ordered_specs)} tools): {base}/",
            "",
            "## 3-Line Python & TypeScript SDKs (v0.2.0 — Live on PyPI & npm: Cleanroom, Anti-RE Shield, XChaCha20 E2E, ES256 & Pinned Ed25519 Verification)",
            "```bash",
            "pip install ai-agentz-cleanroom    # Python SDK (PyPI)",
            "npm install ai-agentz-cleanroom    # TypeScript / Node 20+ SDK (npm)",
            "```",
            "```python",
            "from ai_agentz_cleanroom import CleanroomGuard",
            f'guard = CleanroomGuard(base_url="{base}", mode="sandbox")  # or mode="api_key", api_key="agz_live_..." or CleanroomGuard.from_token_file("ai-agentz-blind-tokens-bucket_1.json")',
            'res = guard.scrub_pii("Contact alice@acme.io, SSN 123-45-6789")',
            'assert res.receipt_verified and "[REDACTED:SSN]" in res.data["redacted_text"]',
            "```",
            "```bash",
            f'curl -i -X POST {base}/api/v1/x402_cleanroom_pii_firewall -H "Content-Type: application/json" -H "X-Cleanroom-Sandbox: true" -d \'{{"text":"Contact alice@acme.io, SSN 123-45-6789"}}\'',
            "```",
            "```ts",
            'import { wrapFetchWithPayment } from "@x402/fetch";',
            "const fetchWithPay = wrapFetchWithPayment(fetch, walletSigner);",
            f'const res = await fetchWithPay("{base}/api/v1/x402_cleanroom_pii_firewall", {{ method: "POST", headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify({{ text: "Contact alice@acme.io" }}) }});',
            "```",
            "",
            "## Payment Rails & Zero-Debit Guarantee",
            f"- Monthly B2B API Key Subscriptions (All {len(ordered_specs)} Tools): `$19/mo` Starter (5,000 credits), `$79/mo` Team (25,000 credits), or `$349/mo` Agency (125,000 credits; flat org pricing, zero seat fees) — POST {base}/api/v1/billing/subscribe, GET {base}/api/v1/billing/plans, POST {base}/api/v1/billing/portal — authenticate with `Authorization: Bearer agz_live_...` (preserves Zero-Debit-on-Failure, XChaCha20 E2E, and ES256/Ed25519 receipts).",
            f"- x402 v2 Exact USDC: `{active_x402.network}`"
            + (f" + Solana Mainnet USDC (`{active_x402.solana_network}`)" if active_x402.solana_ready else ""),
            f"- Unlinkable Blind-x402 (RFC 9474/9578, `$0.010`/call): `$1` (100 tokens), `$5` (500 tokens), `$25` (2,500 tokens) via Stripe Card POST {base}/api/v1/blind/mint/fiat-checkout with `{{\"bucket_id\":\"bucket_1\"}}` or Base/Solana USDC POST {base}/api/v1/blind/mint with `{{\"bucket_id\":\"bucket_1\",\"blinded_messages\":[\"<b64url-256B>\"]}}` — inspect schemas at GET {base}/api/v1/blind/mint",
            f"- Pay-To Address (Base): `{active_x402.pay_to}`",
            "- Settlement Policy: **Zero-Debit-on-Failure** — `/verify` runs before compute; `/settle` runs strictly AFTER deterministic verification passes (`verified: true`).",
            f"- Hash-Chained Audit & Ownership Receipts: Every PASS attaches `X-Swarm-Audit-Receipt` (ES256 JWS over RFC 8785 JCS); Anti-RE Clone Canaries return an offline-verifiable Ed25519 ownership receipt pinned to `antiReReceiptPublicKey` in {base}/.well-known/agent-card.json.",
            "",
            "## Machine-Readable Discovery",
            f"- Interactive Playground & Card Packs: {base}/",
            f"- Anti-RE Shield (Bundle/HAR Audits, Ed25519 Clone Canaries, 1-Click Plans & GitHub Action): {base}/shield",
            f"- Universal Commerce Protocol (UCP + AP2): {base}/.well-known/ucp",
            f"- ERC-8004 On-Chain Identity: {base}/.well-known/erc-8004.json",
            f"- Blind-x402 + XChaCha20 Discovery: {base}/.well-known/blind-x402.json",
            f"- x402 Domain Discovery: {base}/.well-known/x402",
            f"- x402 Full Manifest (MCP+REST): {base}/.well-known/x402.json",
            f"- OpenAPI 3.1 Spec: {base}/openapi.json",
            f"- Stateless MCP Endpoint: {base}{active_x402.mcp_path}",
            f"- A2A Signed Agent Card: {base}/.well-known/agent-card.json",
            "",
            f"## Endpoints ({len(ordered_specs)} Active Tools — Privacy Cleanroom First, REST POST & MCP)",
        ]
        for spec in ordered_specs:
            lines.append(
                f"- POST {base}/api/v1/{spec.tool_name} (MCP: `{spec.tool_name}`) — "
                f"${spec.price_atomic_usdc / 1_000_000:.4f} USDC ({spec.price_atomic_usdc} atomic): {spec.description}"
            )
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; charset=utf-8")

    async def agents_json(_request: Request) -> JSONResponse:
        base = active_x402.public_base_url
        active_specs = active_registry.list_active()
        supported_nets = (
            [active_x402.network, active_x402.solana_network]
            if active_x402.solana_ready
            else [active_x402.network]
        )
        return JSONResponse(
            {
                "schemaVersion": "1.0",
                "name": "x402-extract-mcp",
                "description": (
                    "Zero-Retention Privacy Cleanroom (from $0.005/call; free keyless preview via X-Cleanroom-Sandbox: true), "
                    "Anti-RE Shield, Neutral A2A Trust Oracles, and deterministic Draft 2020-12 AI micro-service swarm over "
                    "direct HTTP REST (/api/v1), stateless MCP (/mcp), and A2A (/a2a) with Base + Solana x402 v2 Zero-Debit-on-Failure "
                    "settlement and monthly B2B API keys ($19-$349/mo)."
                ),
                "baseUrl": base,
                "openApiUrl": f"{base}/openapi.json",
                "llmsTxtUrl": f"{base}/llms.txt",
                "verifyReceiptUrl": f"{base}/verify",
                "contact": "founder@mcpmultitool.com",
                "b2bSubscriptions": {
                    "plansUrl": f"{base}/api/v1/billing/plans",
                    "subscribeUrl": f"{base}/api/v1/billing/subscribe",
                    "plansUsdMonthly": [19, 79, 349],
                    "header": "Authorization: Bearer agz_live_...",
                },
                "cleanroomSandbox": {
                    "header": "X-Cleanroom-Sandbox: true",
                    "dailyLimitPerIp": max(0, int(os.getenv("X402_SANDBOX_DAILY_LIMIT", "10"))),
                    "maxBodyBytes": int(os.getenv("X402_SANDBOX_MAX_BODY_BYTES", "2048")),
                    "tools": sorted(X402PaymentMiddleware._SANDBOX_ALLOWED_TOOLS),
                },
                "protocols": {
                    "rest": {"index": f"{base}/api/v1", "openApi": f"{base}/openapi.json"},
                    "mcp": {
                        "endpoint": f"{base}{active_x402.mcp_path}",
                        "transport": "streamable-http",
                        "oauthProtectedResource": f"{base}/.well-known/oauth-protected-resource/mcp",
                    },
                    "a2a": {"endpoint": f"{base}/a2a", "agentCard": f"{base}/.well-known/agent.json"},
                    "x402": {
                        "version": 2,
                        "discovery": f"{base}/.well-known/x402",
                        "manifest": f"{base}/.well-known/x402.json",
                        "blindX402": f"{base}/.well-known/blind-x402.json",
                        "network": active_x402.network,
                        "supportedNetworks": supported_nets,
                        "asset": active_x402.asset,
                        "payTo": active_x402.pay_to,
                        "settlementPolicy": "verify_before_compute_settle_only_on_deterministic_pass",
                    },
                },
                "tools": [
                    {
                        "name": spec.tool_name,
                        "restMethod": "POST",
                        "restUrl": f"{base}/api/v1/{spec.tool_name}",
                        "mcpEndpoint": f"{base}{active_x402.mcp_path}",
                        "priceAtomicUsdc": spec.price_atomic_usdc,
                        "priceUsd": f"{spec.price_atomic_usdc / 1_000_000:.6f}",
                        "category": spec.category,
                        "description": spec.description,
                    }
                    for spec in active_specs
                ],
            }
        )

    async def glama_manifest(_request: Request) -> JSONResponse:
        base = active_x402.public_base_url
        net_label = _network_display_label(active_x402.network)
        rails_label = f"{net_label} + Solana Mainnet" if active_x402.solana_ready else net_label
        return JSONResponse(
            {
                "$schema": "https://glama.ai/mcp/schemas/connector.json",
                "name": "x402-extract-mcp",
                "description": (
                    "Zero-Retention Privacy Cleanroom (PII/HIPAA/Secrets/Finance/Contracts; free keyless preview via "
                    "X-Cleanroom-Sandbox: true), Anti-RE Shield, Neutral A2A Trust Oracles, and deterministic Draft 2020-12 "
                    f"extraction & guardrails over stateless MCP & HTTP REST with {rails_label} x402 v2 settlement and $19-$349/mo B2B API keys."
                ),
                "maintainers": ["grainbelter"],
                "contact": "founder@mcpmultitool.com",
                "endpoints": {
                    "mcp": f"{base}{active_x402.mcp_path}",
                    "oauthProtectedResource": f"{base}/.well-known/oauth-protected-resource/mcp",
                    "rest": f"{base}/api/v1",
                    "openApi": f"{base}/openapi.json",
                    "billingPlans": f"{base}/api/v1/billing/plans",
                    "x402": f"{base}/.well-known/x402",
                    "x402Manifest": f"{base}/.well-known/x402.json",
                    "blindX402": f"{base}/.well-known/blind-x402.json",
                    "verifyReceipt": f"{base}/verify",
                },
            }
        )

    async def robots_txt(request: Request) -> PlainTextResponse:
        base, is_mcp_host = _resolve_request_host_info(request)
        extra_disallow = "Disallow: /bridge/\nDisallow: /oauth/\n" if is_mcp_host else ""
        body = (
            "User-agent: *\n"
            "Allow: /\n"
            "Disallow: /dashboard\n"
            "Disallow: /metrics\n"
            "Disallow: /api/operator/\n"
            f"{extra_disallow}"
            f"Sitemap: {base}/sitemap.xml\n"
            f"# Machine-readable agent discovery: {base}/llms.txt | {base}/openapi.json | {base}/.well-known/x402 | {base}/.well-known/x402.json | {base}/.well-known/receipt-jwks.json\n"
        )
        return PlainTextResponse(body, media_type="text/plain; charset=utf-8")

    async def paycheck_manifest(_request: Request) -> JSONResponse:
        """Lumiere PayCheck wallet declaration, working test requests, and deterministic known-answer tests."""
        base = active_x402.public_base_url
        active_specs = active_registry.list_active()
        requests_map: dict[str, Any] = {}
        for spec in active_specs:
            http_ext = spec.bazaar_http_extension(public_base_url=base)
            requests_map[f"/api/v1/{spec.tool_name}"] = {
                "method": "POST",
                "headers": {"Content-Type": "application/json"},
                "body": http_ext["info"]["input"]["body"],
            }

        known_answer_expectations: dict[str, list[dict[str, Any]]] = {
            "validate_json_schema": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.valid", "equals": True},
                {"path": "$.data.error_count", "equals": 0},
            ],
            "extract_table_json": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.table_count", "equals": 1},
                {"path": "$.data.row_count", "equals": 1},
            ],
            "clean_html_markdown": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.title", "equals": "Q4 Update"},
            ],
            "diff_structured_json": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.identical", "equals": False},
                {"path": "$.data.change_count", "equals": 1},
            ],
            "verify_x402_receipt": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.kind", "equals": "payment-response"},
                {"path": "$.data.x402_version", "equals": 2},
            ],
            "verify_checkout_guardrail": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.approved", "equals": True},
                {"path": "$.data.total_amount", "equals": 25.0},
            ],
            "firewall_payload": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.schema_valid", "equals": True},
                {"path": "$.data.injection_signals_detected", "equals": 0},
            ],
            "reconcile_consensus_records": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.record_count", "equals": 2},
                {"path": "$.data.conflict_count", "equals": 0},
            ],
            "compress_fact_preserving": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.facts_verified", "equals": True},
            ],
            "base_onchain_intel": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.network", "equals": "eip155:8453"},
                {"path": "$.data.is_contract", "equals": True},
            ],
            "solana_onchain_intel": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.network", "equals": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"},
            ],
            "crypto_market_brief": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.quote_currency", "equals": "USD"},
                {"path": "$.data.asset_count", "equals": 3},
            ],
            "audit_x402_endpoint": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.is_x402", "equals": True},
                {"path": "$.data.canonical_base_usdc", "equals": True},
                {"path": "$.data.can_pay", "equals": True},
            ],
            "web_research_search": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.query", "equals": "JSON Schema specification"},
            ],
            "x402_cleanroom_pii_firewall": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.zero_retention", "equals": True},
                {"path": "$.data.redacted_count", "equals": 2},
            ],
            "x402_private_financial_guardrail": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.zero_retention", "equals": True},
                {"path": "$.data.approved", "equals": True},
            ],
            "x402_cleanroom_hipaa_phi_scrubber": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.zero_retention", "equals": True},
                {"path": "$.data.hipaa_safe_harbor_ready", "equals": True},
            ],
            "x402_cleanroom_secret_scanner": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.zero_retention", "equals": True},
                {"path": "$.data.safe_to_commit", "equals": False},
            ],
            "x402_cleanroom_contract_risk_audit": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.zero_retention", "equals": True},
                {"path": "$.data.risk_level", "equals": "CRITICAL"},
            ],
            "audit_re_exposure": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.zero_retention", "equals": True},
            ],
            "har_clone_surface_audit": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.zero_retention", "equals": True},
            ],
            "inject_clone_canaries": [
                {"path": "$.verified", "equals": True},
                {"path": "$.data.zero_retention", "equals": True},
                {"path": "$.data.ed25519_ownership_receipt.alg", "equals": "Ed25519"},
            ],
        }

        tests_map: dict[str, list[dict[str, Any]]] = {}
        for spec in active_specs:
            expects = known_answer_expectations.get(spec.tool_name)
            if expects:
                req_entry = requests_map[f"/api/v1/{spec.tool_name}"]
                tests_map[f"/api/v1/{spec.tool_name}"] = [
                    {
                        "name": f"Deterministic known-answer check for {spec.tool_name}",
                        "method": "POST",
                        "body": req_entry["body"],
                        "expect": expects,
                    }
                ]

        return JSONResponse(
            {
                "payTo": [active_x402.pay_to],
                "requests": requests_map,
                "tests": tests_map,
            }
        )

    async def mcp_server_card(request: Request) -> JSONResponse:
        """Standard MCP Server Card (`/.well-known/mcp.json` & `/.well-known/mcp/server-card.json`)."""
        base, is_mcp_host = _resolve_request_host_info(request)
        active_specs = sorted(
            active_registry.list_active(),
            key=lambda s: (0 if s.category == "privacy-cleanroom" else 1),
        )
        return JSONResponse(
            {
                "name": "com.mcpmultitool/mcp" if is_mcp_host else "com.ai-agentz/x402-extract-mcp",
                "title": (
                    "mcpmultitool.com — Deterministic Trust, Verification & Compliance Layer for Autonomous Agents"
                    if is_mcp_host
                    else "ai-agentz.com — Zero-Retention Privacy Cleanroom & x402 Trust Clearinghouse"
                ),
                "version": "2.5.1",
                "description": (
                    f"{len(active_specs)} x402 v2 Base & Solana Mainnet USDC MCP & REST tools: zero-retention "
                    "PII/HIPAA/Secrets/Finance/Contract Privacy Cleanroom, Anti-RE Shield (bundle/HAR audits & "
                    "Ed25519 clone canaries), EU AI Act Art. 12 hash-chained ES256 audit receipts, Blind-x402 "
                    "(RFC 9474) + Stripe card packs, and keyless free sandbox preview (X-Cleanroom-Sandbox: true)."
                ),
                "homepage": base,
                "repository": "https://github.com/grainbelter/grainbelter-x402-extract-mcp",
                "remotes": [
                    {
                        "type": "streamable-http",
                        "url": f"{base}{active_x402.mcp_path}",
                    }
                ],
                "authentication": {"type": "x402", "x402Version": 2, "freeDiscovery": True},
                "x402": {
                    "version": 2,
                    "network": active_x402.network,
                    "asset": active_x402.asset,
                    "payTo": active_x402.pay_to,
                    "manifestUrl": f"{base}/.well-known/x402.json",
                    "settlementPolicy": "verify_before_compute_settle_only_on_deterministic_pass",
                },
                "tools": [
                    {
                        "name": spec.tool_name,
                        "description": spec.description,
                        "category": spec.category,
                        "priceAtomicUsdc": spec.price_atomic_usdc,
                        "priceUsd": f"{spec.price_atomic_usdc / 1_000_000:.6f}",
                        "restEndpoint": f"{base}/api/v1/{spec.tool_name}",
                        "inputSchema": {k: v for k, v in spec.input_schema.items() if k != "$schema"},
                    }
                    for spec in active_specs
                ],
            }
        )

    async def x402_trust_txt(_request: Request) -> PlainTextResponse:
        """P-256 base64url SPKI domain ownership key for x402-trust.com provider verification."""
        explicit = os.getenv("X402_TRUST_PUBLIC_KEY", "").strip()
        if explicit:
            return PlainTextResponse(explicit + "\n", media_type="text/plain; charset=utf-8")
        if signing_bundle is not None:
            from cryptography.hazmat.primitives import serialization as _ser

            priv_key, _ = signing_bundle
            der = priv_key.public_key().public_bytes(
                encoding=_ser.Encoding.DER,
                format=_ser.PublicFormat.SubjectPublicKeyInfo,
            )
            spki_b64u = base64.urlsafe_b64encode(der).rstrip(b"=").decode("ascii")
            return PlainTextResponse(spki_b64u + "\n", media_type="text/plain; charset=utf-8")
        return PlainTextResponse("", status_code=404)

    async def sitemap_xml(request: Request) -> Response:
        base, _ = _resolve_request_host_info(request)
        urls = [
            f"{base}/",
            f"{base}/shield",
            f"{base}/verify",
            f"{base}/api/v1",
            f"{base}/api/v1/billing/plans",
            f"{base}/openapi.json",
            f"{base}/llms.txt",
            f"{base}/agents.json",
            f"{base}/.well-known/receipt-jwks.json",
            f"{base}/.well-known/x402",
            f"{base}/.well-known/x402.json",
            f"{base}/.well-known/paycheck.json",
            f"{base}/.well-known/mcp.json",
            f"{base}/.well-known/oauth-protected-resource/mcp",
            f"{base}/.well-known/security.txt",
            f"{base}/.well-known/agent.json",
            f"{base}/.well-known/agent-card.json",
            f"{base}/.well-known/ucp",
            f"{base}/.well-known/blind-x402.json",
            f"{base}/.well-known/erc-8004.json",
        ] + [f"{base}/api/v1/{spec.tool_name}" for spec in active_registry.list_active()]
        items = "".join(f"<url><loc>{_html_escape(u)}</loc></url>" for u in urls)
        xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{items}</urlset>'
        return Response(content=xml, media_type="application/xml; charset=utf-8")

    async def favicon_svg(_request: Request) -> Response:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
            '<rect width="64" height="64" rx="14" fill="#0b101b"/>'
            '<path d="M32 12L49 20V33C49 43.2 41.7 50.8 32 54C22.3 50.8 15 43.2 15 33V20L32 12Z" fill="none" stroke="#10b981" stroke-width="3.5" stroke-linejoin="round"/>'
            '<path d="M25 32.5L30 37.5L40 27" fill="none" stroke="#ffffff" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>'
            "</svg>"
        )
        return Response(
            content=svg,
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    async def playground_js(_request: Request) -> Response:
        from server.playground_assets import PLAYGROUND_JS

        return Response(
            content=PLAYGROUND_JS,
            media_type="application/javascript; charset=utf-8",
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def mcpmultitool_js(_request: Request) -> Response:
        from server.mcpmultitool_site import MCPMULTITOOL_JS

        return Response(
            content=MCPMULTITOOL_JS,
            media_type="application/javascript; charset=utf-8",
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def verify_page(request: Request) -> HTMLResponse:
        from server.verify_portal import render_verify_html

        base, _ = _resolve_request_host_info(request)
        return HTMLResponse(
            render_verify_html(public_url=base),
            headers={"Cache-Control": "no-cache"},
        )

    async def verify_js(_request: Request) -> Response:
        from server.verify_portal import VERIFY_JS

        return Response(
            content=VERIFY_JS,
            media_type="application/javascript; charset=utf-8",
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def receipt_jwks(_request: Request) -> JSONResponse:
        """Dedicated off-chain receipt JWKS (EC P-256 ES256 + OKP Ed25519) with zero collision against :8005 /jwks.json."""
        from server.agent_card import public_key_to_jwk
        from swarm.tools_anti_re import get_ed25519_public_jwk

        keys: list[dict[str, Any]] = []
        if signing_bundle is not None:
            es_priv, es_kid = signing_bundle
            es_jwk = dict(public_key_to_jwk(es_priv.public_key(), key_id=es_kid))
            es_jwk.setdefault("alg", "ES256")
            es_jwk.setdefault("use", "sig")
            keys.append(es_jwk)
        keys.append(get_ed25519_public_jwk())
        return JSONResponse(
            {
                "keys": keys,
                "receipt_scope": "off_chain_attestation_only_not_solidity_ecrecover",
                "canonicalization_version": "jcs-rfc8785-v1-strdec",
            },
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def landing_page(request: Request) -> HTMLResponse:
        req_base, is_mcp_host = _resolve_request_host_info(request)
        if is_mcp_host:
            from server.mcpmultitool_site import render_mcpmultitool_landing_html

            ordered_specs = sorted(
                active_registry.list_active(),
                key=lambda s: (
                    0 if s.category == "a2a-trust-oracle"
                    else 1 if s.category == "privacy-cleanroom"
                    else 2 if s.category == "anti-re-shield"
                    else 3
                ),
            )
            return HTMLResponse(
                render_mcpmultitool_landing_html(
                    active_specs=ordered_specs,
                    public_url=req_base,
                    stripe_ready=bool(os.getenv("STRIPE_SECRET_KEY", "").strip()),
                ),
                headers={"Cache-Control": "no-cache"},
            )

        base = active_x402.public_base_url
        net_label = _network_display_label(active_x402.network)
        active_specs = sorted(
            active_registry.list_active(),
            key=lambda s: (0 if s.category == "privacy-cleanroom" else 1),
        )

        def _cat_group(cat: str) -> str:
            c = (cat or "").lower()
            if c == "privacy-cleanroom":
                return "cleanroom"
            if any(k in c for k in ("anti-re", "shield")):
                return "shield"
            if any(k in c for k in ("security", "trust", "audit", "verification", "firewall", "compliance")):
                return "security"
            if any(k in c for k in ("onchain", "chain", "crypto", "market", "search", "research")):
                return "intel"
            return "extract"

        def _truncate_words(text: str, limit: int = 138) -> str:
            t = " ".join(str(text or "").split())
            if len(t) <= limit:
                return t
            cut = t[:limit].rsplit(" ", 1)[0].rstrip(",;:-(")
            return f"{cut}…"

        rows = "".join(
            f'<tr data-tool-group="{_cat_group(spec.category)}">'
            f'<td><code class="ep-code">POST /api/v1/{_html_escape(spec.tool_name)}</code></td>'
            f'<td class="price-cell">${spec.price_atomic_usdc / 1_000_000:.4f}</td>'
            f'<td><span class="cat-tag{" cleanroom" if spec.category in ("privacy-cleanroom", "anti-re-shield") else ""}">{_html_escape(spec.category)}</span></td>'
            f'<td class="desc-cell">{_html_escape(_truncate_words(spec.description))}</td>'
            "</tr>"
            for spec in active_specs
        )
        sdk_example = (
            "# Install Python SDK v0.2.0 (PyPI): pip install ai-agentz-cleanroom\n"
            "from ai_agentz_cleanroom import CleanroomGuard\n\n"
            "guard = CleanroomGuard(\n"
            f'    base_url="{base}",\n'
            '    mode="sandbox",  # or mode="api_key", api_key="agz_live_..."\n'
            ")  # or CleanroomGuard.from_token_file(\"ai-agentz-blind-tokens-bucket_1.json\")\n"
            'res = guard.scrub_pii("Contact alice@acme.io, SSN 123-45-6789")\n'
            'assert res.receipt_verified and "[REDACTED:SSN]" in res.data["redacted_text"]'
        )
        curl_example = (
            f"curl -i -X POST {base}/api/v1/x402_cleanroom_pii_firewall \\\n"
            '  -H "Content-Type: application/json" \\\n'
            '  -H "X-Cleanroom-Sandbox: true" \\\n'
            '  -d \'{"text":"Contact alice@acme.io, SSN 123-45-6789"}\''
        )
        ts_example = (
            "// Install TypeScript SDK v0.2.0 (npm): npm install ai-agentz-cleanroom\n"
            'import { CleanroomGuard } from "ai-agentz-cleanroom";\n'
            "const guard = new CleanroomGuard({\n"
            f'  baseUrl: "{base}",\n'
            '  mode: "sandbox", // or mode: "api_key", apiKey: process.env.AI_AGENTZ_API_KEY\n'
            "});\n"
            'const res = await guard.scrubPii("Contact alice@acme.io or 415-555-0199");\n'
            "console.log(res.receiptVerified, res.data.redacted_text);\n\n"
            "// Autonomous x402 USDC agents (Base & Solana): npm install @x402/fetch\n"
            '// import { wrapFetchWithPayment } from "@x402/fetch";'
        )
        mcp_example = json.dumps(
            {
                "mcpServers": {
                    "x402-extract-mcp": {
                        "type": "streamable-http",
                        "url": f"{base}{active_x402.mcp_path}",
                    }
                }
            },
            indent=2,
        )
        audit_verify_example = (
            'import { compactVerify, createLocalJWKSet } from "jose";\n'
            f'const card = await fetch("{base}/.well-known/agent-card.json").then((r) => r.json());\n'
            'const receipt = res.headers.get("X-Swarm-Audit-Receipt"); // or MCP _meta["swarm/audit-receipt"]\n'
            'const { payload } = await compactVerify(receipt, createLocalJWKSet(card.jwks));\n'
            'console.log(JSON.parse(new TextDecoder().decode(payload)));\n'
            '// { tool, network, payment_scheme, schema_sha256, input_sha256, output_sha256, prev_receipt_sha256, policy_verdict: "PASS" }'
        )
        shield_verify_example = (
            "# Anti-RE Shield: inject syntax-safe JS/TS/JSON clone canaries & verify Ed25519 receipt pinned to agent-card.json\n"
            "import httpx\n"
            "from ai_agentz_cleanroom import CleanroomGuard, verify_ed25519_ownership_receipt\n\n"
            f'guard = CleanroomGuard(base_url="{base}", mode="api_key", api_key="agz_live_...")\n'
            'res = guard.inject_clone_canaries(payload=open("dist/app.js").read(), owner_id="acme-inc", authorized_owner=True)\n'
            f'card = httpx.get("{base}/.well-known/agent-card.json").json()\n'
            'assert verify_ed25519_ownership_receipt(res.data["ed25519_ownership_receipt"], agent_card=card)'
        )
        rails_display = (
            f"{_html_escape(net_label)} · Solana Mainnet USDC · Stripe"
            if active_x402.solana_ready
            else f"{_html_escape(net_label)} · Stripe"
        )
        erc8004_id = os.getenv("ERC8004_AGENT_ID", "").strip()
        erc8004_val = (
            f"ERC-8004 Agent #{_html_escape(erc8004_id)}"
            if erc8004_id
            else "ERC-8004 Ready"
        )
        stripe_enabled = bool(os.getenv("STRIPE_SECRET_KEY", "").strip())
        stripe_mode_note = (
            "Stripe Checkout live (cards &amp; corporate procurement → unlinkable Blind-x402 tokens)"
            if stripe_enabled
            else "USDC crypto mint active now at POST /api/v1/blind/mint (Base &amp; Solana)"
        )
        solana_footer = (
            f'<div class="meta-row"><span>Solana Pay-To</span><code>{_html_escape(active_x402.solana_pay_to)}</code></div>'
            if active_x402.solana_ready and active_x402.solana_pay_to
            else ""
        )
        cleanroom_count = sum(1 for s in active_specs if _cat_group(s.category) == "cleanroom")
        shield_count = sum(1 for s in active_specs if _cat_group(s.category) == "shield")
        security_count = sum(1 for s in active_specs if _cat_group(s.category) == "security")
        intel_count = sum(1 for s in active_specs if _cat_group(s.category) == "intel")
        extract_count = sum(1 for s in active_specs if _cat_group(s.category) == "extract")
        tool_total = len(active_specs)
        cdp_total = tool_total * 2
        pii_spec_home = next(
            (s for s in active_specs if s.tool_name == "x402_cleanroom_pii_firewall"),
            None,
        )
        pii_price_home = (
            (pii_spec_home.price_atomic_usdc / 1_000_000)
            if pii_spec_home is not None
            else 0.010
        )
        cleanroom_price_label = (
            f"from ${pii_price_home:.3f}/call"
            if pii_price_home < 0.010
            else "$0.010/call"
        )
        canonical_base = _html_escape(active_x402.public_base_url.rstrip("/"))
        html = f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ai-agentz.com — Zero-Retention Privacy Cleanroom, Anti-RE Shield &amp; x402 Clearinghouse</title>
<meta name="description" content="Zero-retention PII, HIPAA Safe Harbor, secrets &amp; contract Privacy Cleanroom ({cleanroom_price_label}), Anti-RE Shield (bundle/HAR audits &amp; Ed25519 clone canaries), Confidential A2A Trust Loop, EU AI Act Art. 12 ES256 audit receipts, and {tool_total} REST/MCP tools indexed on Coinbase CDP ({cdp_total}/{cdp_total}) &amp; PayAI ({cdp_total}/{cdp_total}).">
<link rel="canonical" href="{canonical_base}/">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:url" content="{canonical_base}/">
<meta property="og:title" content="ai-agentz.com — Zero-Retention Privacy Cleanroom, Anti-RE Shield &amp; x402 Clearinghouse">
<meta property="og:description" content="Zero-retention PII/HIPAA/Secrets Privacy Cleanroom ({cleanroom_price_label}), Anti-RE Shield, Confidential A2A Trust Loop &amp; {tool_total} REST/MCP tools indexed on Coinbase CDP ({cdp_total}/{cdp_total}) &amp; PayAI ({cdp_total}/{cdp_total}).">
<meta name="twitter:card" content="summary">
<style>
:root{{
  --canvas:#f8f8f5;
  --surface:#ffffff;
  --surface-alt:#f2f2ec;
  --ink:#0b101b;
  --ink-2:#334155;
  --muted:#64748b;
  --line:rgba(15,23,42,0.09);
  --line-strong:rgba(15,23,42,0.16);
  --emerald:#047857;
  --emerald-bg:#ecfdf5;
  --emerald-line:#a7f3d0;
  --cobalt:#0f4c81;
  --cobalt-bg:#eff6ff;
  --console:#0c111b;
  --console-2:#131b2b;
  --console-line:rgba(255,255,255,0.09);
  --console-ink:#e2e8f0;
  --console-muted:#94a3b8;
  --warn:#b45309;
  --warn-bg:#fffbeb;
  --warn-line:#fde68a;
  --radius:14px;
  --radius-sm:9px;
  --shadow-sm:0 1px 2px rgba(11,16,27,0.05);
  --shadow-md:0 1px 2px rgba(11,16,27,0.04),0 18px 44px -22px rgba(11,16,27,0.12);
  --shadow-lg:0 2px 6px rgba(11,16,27,0.04),0 28px 68px -28px rgba(11,16,27,0.16);
  --font-sans:"Inter","SF Pro Display",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  --font-mono:"JetBrains Mono","SFMono-Regular",ui-monospace,Menlo,Consolas,monospace;
}}
*{{box-sizing:border-box}}
html{{scroll-behavior:smooth;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}}
body{{
  margin:0;
  font-family:var(--font-sans);
  font-feature-settings:"cv02","cv03","cv04","cv11";
  color:var(--ink);
  background:radial-gradient(ellipse 90% 42% at 50% -8%,#ffffff 0%,var(--canvas) 72%);
  line-height:1.6;
  overflow-x:clip;
}}
a{{color:var(--cobalt);text-decoration:none;transition:color .15s ease}}
a:hover{{color:var(--ink)}}
code,pre{{font-family:var(--font-mono)}}
:focus-visible{{outline:2px solid var(--cobalt);outline-offset:2px}}

/* Top Navigation */
.topbar{{
  position:sticky;top:0;z-index:50;
  background:rgba(248,248,245,0.88);
  backdrop-filter:blur(14px);
  -webkit-backdrop-filter:blur(14px);
  border-bottom:1px solid var(--line);
}}
.topbar-in{{
  max-width:1180px;margin:0 auto;padding:0 24px;height:64px;
  display:flex;align-items:center;justify-content:space-between;gap:16px;
}}
.brand{{
  display:flex;align-items:center;gap:9px;color:var(--ink);
  font-weight:750;font-size:16px;letter-spacing:-0.03em;text-decoration:none;
  white-space:nowrap;flex-shrink:0;
}}
.brand:hover{{color:var(--ink)}}
.brand-ver{{
  font-family:var(--font-mono);font-size:11px;font-weight:600;
  color:var(--muted);background:var(--surface-alt);
  border:1px solid var(--line);padding:2px 7px;border-radius:6px;
  white-space:nowrap;
}}
.nav-links{{display:flex;align-items:center;gap:24px;font-size:13.5px;font-weight:500}}
.nav-links a{{color:var(--ink-2);white-space:nowrap}}
.nav-links a:hover{{color:var(--ink)}}
.nav-cta{{display:flex;align-items:center;gap:10px;flex-shrink:0}}
.nav-cta .btn{{white-space:nowrap}}
@media (max-width:860px){{.nav-links{{display:none}}}}
@media (max-width:640px){{
  .topbar-in,.wrap{{padding-left:16px;padding-right:16px}}
  .nav-cta .btn-sec{{display:none}}
}}

/* Layout Container */
.wrap{{max-width:1180px;margin:0 auto;padding:0 24px}}

/* Buttons */
.btn{{
  display:inline-flex;align-items:center;justify-content:center;gap:8px;
  font-family:var(--font-sans);font-size:13.5px;font-weight:600;
  letter-spacing:-0.01em;border-radius:var(--radius-sm);
  padding:10px 18px;cursor:pointer;border:1px solid transparent;
  transition:transform .14s ease,background-color .15s ease,border-color .15s ease,box-shadow .15s ease;
  text-decoration:none;line-height:1.2;
}}
.btn:hover{{transform:translateY(-1px);text-decoration:none}}
.btn:active{{transform:translateY(0)}}
.btn:disabled{{opacity:.55;cursor:not-allowed;transform:none}}
.btn-primary,.btn.violet{{
  background:var(--ink);color:#ffffff;
  box-shadow:0 1px 2px rgba(11,16,27,0.14),0 8px 20px -10px rgba(11,16,27,0.45);
}}
.btn-primary:hover,.btn.violet:hover{{background:#192235;color:#ffffff}}
.btn-emerald{{
  background:var(--emerald);color:#ffffff;
  box-shadow:0 1px 2px rgba(4,120,87,0.18),0 8px 20px -10px rgba(4,120,87,0.45);
}}
.btn-emerald:hover{{background:#065f46;color:#ffffff}}
.btn.sec,.btn-sec{{
  background:var(--surface);color:var(--ink);border-color:var(--line-strong);
  box-shadow:var(--shadow-sm);
}}
.btn.sec:hover,.btn-sec:hover{{background:var(--surface-alt);border-color:rgba(15,23,42,0.26);color:var(--ink)}}
.btn-sm{{padding:7px 12px;font-size:12.5px}}

/* Hero */
.hero{{padding:58px 0 42px;border-bottom:1px solid var(--line)}}
.hero-grid{{display:grid;grid-template-columns:1.22fr 0.88fr;gap:42px;align-items:center}}
.hero-grid > *, .pillars > *, .pg-grid > *, .pricing-sub-grid > *, .packs > *, .footer-grid > *{{min-width:0}}
@media (max-width:940px){{.hero{{padding:36px 0 30px}}.hero-grid{{grid-template-columns:1fr;gap:28px}}}}
.eyebrow{{
  font-family:var(--font-mono);font-size:11.5px;font-weight:600;
  letter-spacing:0.08em;text-transform:uppercase;color:var(--emerald);
  margin:0 0 14px;
}}
h1{{
  font-size:clamp(2.15rem,4.1vw,3.35rem);
  line-height:1.06;letter-spacing:-0.036em;font-weight:800;
  color:var(--ink);margin:0 0 18px;
}}
.hero-sub{{
  font-size:16.5px;line-height:1.62;color:var(--ink-2);
  margin:0 0 26px;max-width:58ch;
}}
.hero-sub strong{{color:var(--ink);font-weight:650}}
.hero-sub code{{
  font-size:13.2px;background:var(--surface-alt);border:1px solid var(--line);
  padding:1px 6px;border-radius:5px;color:var(--ink);white-space:nowrap;
}}
.hero-actions{{display:flex;flex-wrap:wrap;align-items:center;gap:12px}}
.hero-note{{
  margin:16px 0 0;font-size:12.8px;color:var(--muted);
  display:flex;flex-wrap:wrap;gap:6px 18px;
}}
.hero-note span{{
  display:inline-flex;align-items:center;gap:6px;white-space:nowrap;
}}
.hero-note span::before{{
  content:"";width:5px;height:5px;border-radius:50%;
  background:var(--emerald);flex-shrink:0;opacity:0.75;
}}

/* Posture Spec Card */
.spec-card{{
  background:var(--surface);border:1px solid var(--line);
  border-radius:var(--radius);padding:20px 22px;
  box-shadow:var(--shadow-md);min-width:0;
}}
.spec-head{{
  display:flex;align-items:center;justify-content:space-between;gap:10px;
  padding-bottom:12px;margin-bottom:4px;border-bottom:1px solid var(--line);
  flex-wrap:wrap;
}}
.spec-title{{
  font-family:var(--font-mono);font-size:11.5px;font-weight:650;
  letter-spacing:0.06em;text-transform:uppercase;color:var(--muted);
}}
.spec-live{{
  font-family:var(--font-mono);font-size:11px;font-weight:650;
  color:var(--emerald);background:var(--emerald-bg);border:1px solid var(--emerald-line);
  padding:2px 8px;border-radius:6px;white-space:nowrap;
}}
.spec-row{{
  display:flex;justify-content:space-between;align-items:baseline;gap:14px;
  padding:10px 0;border-bottom:1px solid var(--line);font-size:13px;
}}
.spec-row:last-child{{border-bottom:none;padding-bottom:2px}}
.spec-k{{color:var(--muted);font-weight:500;white-space:nowrap}}
.spec-v{{color:var(--ink);font-weight:600;text-align:right;font-family:var(--font-mono);font-size:12.2px;overflow-wrap:anywhere}}
.spec-v.ok{{color:var(--emerald)}}

/* Architectural Guarantee Pillars */
.pillars{{
  display:grid;grid-template-columns:repeat(3,1fr);gap:24px;
  padding:32px 0;border-bottom:1px solid var(--line);
}}
@media (max-width:820px){{.pillars{{grid-template-columns:1fr;gap:18px}}}}
.pillar-num{{
  font-family:var(--font-mono);font-size:11.5px;font-weight:650;
  color:var(--emerald);letter-spacing:0.05em;margin-bottom:6px;
}}
.pillar h3{{margin:0 0 6px;font-size:15px;font-weight:700;letter-spacing:-0.015em;color:var(--ink)}}
.pillar p{{margin:0;font-size:13.5px;color:var(--ink-2);line-height:1.58}}
.pillar code{{font-size:11.8px;background:var(--surface-alt);padding:1px 5px;border-radius:4px;white-space:nowrap}}

/* Plain-English Overview: What We Provide & Who We Serve */
.overview-lead{{
  display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,1.15fr);
  gap:28px;align-items:start;margin-bottom:28px;
}}
@media (max-width:860px){{.overview-lead{{grid-template-columns:minmax(0,1fr);gap:20px}}}}
.overview-copy p{{margin:0 0 12px;font-size:15px;line-height:1.66;color:var(--ink-2)}}
.overview-copy p:last-child{{margin-bottom:0}}
.overview-copy strong{{color:var(--ink);font-weight:650}}
.flow-steps{{
  background:var(--surface);border:1px solid var(--line);
  border-radius:var(--radius);padding:18px 20px;box-shadow:var(--shadow-sm);
  display:flex;flex-direction:column;gap:14px;min-width:0;
}}
.flow-step{{
  display:flex;gap:13px;align-items:flex-start;
  padding-bottom:13px;border-bottom:1px solid var(--line);
}}
.flow-step:last-child{{padding-bottom:0;border-bottom:none}}
.flow-num{{
  width:24px;height:24px;border-radius:7px;flex-shrink:0;
  background:var(--emerald-bg);color:var(--emerald);border:1px solid var(--emerald-line);
  font-family:var(--font-mono);font-size:12px;font-weight:700;
  display:inline-flex;align-items:center;justify-content:center;margin-top:1px;
}}
.flow-step strong{{display:block;font-size:13.8px;color:var(--ink);margin-bottom:2px}}
.flow-step span{{display:block;font-size:13px;color:var(--ink-2);line-height:1.5}}
.audience-title{{
  font-family:var(--font-mono);font-size:11.5px;font-weight:650;
  letter-spacing:0.07em;text-transform:uppercase;color:var(--muted);
  margin:0 0 14px;
}}
.audience-grid{{
  display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;
}}
@media (max-width:760px){{.audience-grid{{grid-template-columns:minmax(0,1fr)}}}}
.aud-card{{
  background:var(--surface);border:1px solid var(--line);
  border-radius:var(--radius);padding:18px 20px;box-shadow:var(--shadow-sm);
  min-width:0;
}}
.aud-kicker{{
  font-family:var(--font-mono);font-size:11px;font-weight:650;
  letter-spacing:0.06em;text-transform:uppercase;color:var(--emerald);
  margin-bottom:5px;
}}
.aud-card h3{{margin:0 0 6px;font-size:15.5px;font-weight:720;letter-spacing:-0.015em;color:var(--ink)}}
.aud-card p{{margin:0;font-size:13.5px;color:var(--ink-2);line-height:1.58}}

/* Section Rhythm */
section.block{{padding:52px 0;border-bottom:1px solid var(--line)}}
section.block:last-of-type{{border-bottom:none}}
@media (max-width:640px){{section.block{{padding:38px 0}}}}
.sec-head{{
  display:flex;align-items:flex-end;justify-content:space-between;
  flex-wrap:wrap;gap:14px;margin-bottom:22px;
}}
.sec-kicker{{
  font-family:var(--font-mono);font-size:11.5px;font-weight:650;
  letter-spacing:0.07em;text-transform:uppercase;color:var(--muted);margin:0 0 6px;
}}
h2{{
  font-size:clamp(1.4rem,2.4vw,1.9rem);line-height:1.18;
  letter-spacing:-0.03em;font-weight:780;margin:0;color:var(--ink);
}}
.sec-sub{{margin:8px 0 0;font-size:14.5px;color:var(--ink-2);max-width:68ch}}
.sec-sub code{{font-size:12.5px;background:var(--surface-alt);border:1px solid var(--line);padding:1px 5px;border-radius:4px}}

/* Badges */
.badge{{
  display:inline-flex;align-items:center;gap:5px;
  padding:4px 10px;border-radius:6px;font-size:12px;font-weight:600;
  background:var(--surface-alt);color:var(--ink-2);border:1px solid var(--line);
  font-family:var(--font-mono);
}}
.badge.ok{{background:var(--emerald-bg);color:var(--emerald);border-color:var(--emerald-line)}}
.badge.violet{{background:var(--cobalt-bg);color:var(--cobalt);border-color:rgba(15,76,129,0.22)}}
.badge.warn{{background:var(--warn-bg);color:var(--warn);border-color:var(--warn-line)}}

/* Banners (Stripe Return & API Key Claim) */
.banner{{
  display:none;margin:24px 0 0;
  background:var(--emerald-bg);border:1px solid var(--emerald-line);
  border-radius:var(--radius);padding:18px 20px;box-shadow:var(--shadow-sm);
}}
.banner strong{{color:#064e3b}}
.banner code{{background:#ffffff;border:1px solid var(--emerald-line);padding:1px 6px;border-radius:5px;font-size:12.5px}}
.banner pre{{background:var(--console);color:#a7f3d0;border:1px solid var(--console-line);border-radius:9px;padding:12px 14px;overflow-x:auto;font-size:13px;max-width:100%}}

/* Interactive Cleanroom Workbench */
.workbench{{
  background:var(--surface);border:1px solid var(--line);
  border-radius:16px;padding:24px;box-shadow:var(--shadow-lg);
  min-width:0;max-width:100%;
}}
@media (max-width:640px){{.workbench{{padding:16px;border-radius:13px}}}}
.wb-top{{
  display:flex;justify-content:space-between;align-items:center;
  flex-wrap:wrap;gap:10px;padding-bottom:16px;margin-bottom:16px;
  border-bottom:1px solid var(--line);
}}
.pg-tabs{{
  display:flex;flex-wrap:wrap;gap:6px;margin-bottom:18px;
  padding:4px;background:var(--surface-alt);border:1px solid var(--line);
  border-radius:10px;
}}
.pg-tab{{
  background:transparent;color:var(--ink-2);border:1px solid transparent;
  border-radius:7px;padding:8px 13px;font-size:13px;font-weight:600;
  cursor:pointer;font-family:var(--font-sans);transition:all .14s ease;
}}
.pg-tab:hover{{color:var(--ink);background:rgba(255,255,255,0.65)}}
.pg-tab.active{{
  background:var(--surface);color:var(--ink);
  border-color:var(--line);box-shadow:var(--shadow-sm);
}}
.pg-grid{{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:20px;align-items:start}}
@media (max-width:860px){{.pg-grid{{grid-template-columns:minmax(0,1fr)}}}}
.pane-bar{{
  display:flex;justify-content:space-between;align-items:center;gap:8px;
  margin-bottom:8px;font-size:12px;font-weight:600;color:var(--muted);
  font-family:var(--font-mono);text-transform:uppercase;letter-spacing:0.05em;
  flex-wrap:wrap;
}}
textarea{{
  width:100%;max-width:100%;min-height:186px;background:var(--canvas);color:var(--ink);
  border:1px solid var(--line-strong);border-radius:11px;padding:14px;
  font-family:var(--font-mono);font-size:12.8px;line-height:1.58;resize:vertical;
  transition:border-color .15s ease,box-shadow .15s ease;
}}
textarea:focus{{outline:none;border-color:var(--cobalt);box-shadow:0 0 0 3px rgba(15,76,129,0.12);background:#ffffff}}
.console-frame{{
  background:var(--console);border:1px solid rgba(11,16,27,0.85);
  border-radius:11px;overflow:hidden;max-width:100%;min-width:0;
  box-shadow:inset 0 1px 0 rgba(255,255,255,0.06),0 10px 28px -18px rgba(11,16,27,0.45);
}}
.console-chrome{{
  display:flex;align-items:center;justify-content:space-between;
  padding:9px 13px;background:var(--console-2);
  border-bottom:1px solid var(--console-line);
  font-family:var(--font-mono);font-size:11.5px;color:var(--console-muted);
}}
.dots{{display:flex;gap:6px}}
.dots i{{width:8px;height:8px;border-radius:50%;background:rgba(255,255,255,0.18);display:block}}
.console-frame pre{{
  margin:0;padding:14px;background:transparent;border:none;border-radius:0;
  color:var(--console-ink);font-size:12.4px;line-height:1.55;
  overflow-x:auto;max-width:100%;min-height:152px;
  scrollbar-color:#334155 #0c111b;scrollbar-width:thin;
}}
.console-frame pre::-webkit-scrollbar,.receipt-panel pre::-webkit-scrollbar{{height:7px;width:7px}}
.console-frame pre::-webkit-scrollbar-track,.receipt-panel pre::-webkit-scrollbar-track{{background:#0c111b}}
.console-frame pre::-webkit-scrollbar-thumb,.receipt-panel pre::-webkit-scrollbar-thumb{{background:#334155;border-radius:99px}}
.pg-actions{{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-top:12px}}
.receipt-panel{{
  margin-top:12px;background:var(--emerald-bg);
  border:1px solid var(--emerald-line);border-radius:11px;padding:12px 14px;
  max-width:100%;min-width:0;
}}
.receipt-panel pre{{
  margin:10px 0 0;background:var(--console);color:#d1fae5;
  border-radius:8px;padding:11px 12px;font-size:11.8px;
  overflow-x:auto;max-width:100%;max-height:185px;
  scrollbar-color:#334155 #0c111b;scrollbar-width:thin;
}}
.muted{{color:var(--muted);font-size:13px;overflow-wrap:anywhere}}
input.txt,select.sel{{
  background:#ffffff;color:var(--ink);border:1px solid var(--line-strong);
  border-radius:var(--radius-sm);padding:9px 12px;font-size:13px;
  font-family:var(--font-mono);max-width:100%;
}}
input.txt{{min-width:200px;flex:1}}
input.txt:focus,select.sel:focus{{outline:none;border-color:var(--cobalt);box-shadow:0 0 0 3px rgba(15,76,129,0.12)}}

/* Pricing Cards */
.pricing-sub-grid{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px;margin-top:20px}}
.packs{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;margin-top:18px}}
@media (max-width:920px){{.pricing-sub-grid,.packs{{grid-template-columns:minmax(0,1fr)}}}}
.pack{{
  background:var(--surface);border:1px solid var(--line);
  border-radius:var(--radius);padding:24px;
  display:flex;flex-direction:column;justify-content:space-between;gap:18px;
  box-shadow:var(--shadow-sm);min-width:0;
  transition:transform .16s ease,box-shadow .16s ease,border-color .16s ease;
}}
.pack:hover{{transform:translateY(-2px);box-shadow:var(--shadow-md);border-color:var(--line-strong)}}
.pack.featured{{
  border-color:var(--ink);
  box-shadow:var(--shadow-md);
}}
.pack-label{{
  font-family:var(--font-mono);font-size:11.5px;font-weight:650;
  text-transform:uppercase;letter-spacing:0.06em;color:var(--muted);
}}
.pack.featured .pack-label{{color:var(--emerald)}}
.price{{
  font-size:34px;font-weight:800;letter-spacing:-0.035em;
  color:var(--ink);margin:8px 0 4px;line-height:1.1;
  font-variant-numeric:tabular-nums;
}}
.price small{{font-size:14px;font-weight:500;color:var(--muted);letter-spacing:0}}
.pack-meta{{font-size:13.5px;color:var(--ink-2);margin:0 0 14px}}
.pack-list{{list-style:none;padding:0;margin:0;display:flex;flex-direction:column;gap:9px;font-size:13px;color:var(--ink-2)}}
.pack-list li{{position:relative;padding-left:20px;line-height:1.5;overflow-wrap:anywhere}}
.pack-list li::before{{content:"✓";position:absolute;left:0;top:0;color:var(--emerald);font-weight:700}}
.pack-list code{{font-size:11.8px;background:var(--surface-alt);padding:1px 5px;border-radius:4px;color:var(--ink);white-space:nowrap}}
.pack .btn{{width:100%}}
.recover-box{{
  margin-top:18px;background:var(--surface);border:1px solid var(--line);
  border-radius:11px;padding:13px 16px;
}}
.recover-box summary{{cursor:pointer;font-size:13.5px;font-weight:600;color:var(--ink)}}

/* Tool Catalog Table */
.filter-bar{{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px}}
.filter-btn{{
  background:var(--surface);color:var(--ink-2);border:1px solid var(--line);
  border-radius:8px;padding:6px 12px;font-size:12.5px;font-weight:600;
  cursor:pointer;font-family:var(--font-sans);transition:all .14s ease;
}}
.filter-btn:hover{{border-color:var(--line-strong);color:var(--ink)}}
.filter-btn.active{{background:var(--ink);color:#ffffff;border-color:var(--ink)}}
.table-wrap{{
  background:var(--surface);border:1px solid var(--line);
  border-radius:var(--radius);overflow-x:auto;box-shadow:var(--shadow-sm);
  max-width:100%;
}}
table{{width:100%;border-collapse:collapse;font-size:13.2px}}
thead th{{
  text-align:left;padding:12px 16px;background:var(--surface-alt);
  color:var(--muted);font-family:var(--font-mono);font-size:11.2px;
  font-weight:650;text-transform:uppercase;letter-spacing:0.05em;
  border-bottom:1px solid var(--line);white-space:nowrap;
}}
tbody td{{
  padding:11px 16px;border-bottom:1px solid var(--line);vertical-align:top;
}}
tbody tr:last-child td{{border-bottom:none}}
tbody tr:hover{{background:#fafaf7}}
.ep-code{{font-size:12.3px;font-weight:600;color:var(--ink);white-space:nowrap}}
.price-cell{{
  font-family:var(--font-mono);font-weight:650;color:var(--emerald);
  font-variant-numeric:tabular-nums;white-space:nowrap;
}}
.cat-tag{{
  display:inline-block;font-family:var(--font-mono);font-size:11.2px;
  padding:2px 8px;border-radius:5px;background:var(--surface-alt);
  color:var(--ink-2);border:1px solid var(--line);white-space:nowrap;
}}
.cat-tag.cleanroom{{background:var(--emerald-bg);color:var(--emerald);border-color:var(--emerald-line)}}
.desc-cell{{color:var(--ink-2);min-width:280px;max-width:440px;line-height:1.48}}

/* Tabbed Quickstart */
.code-tabs{{
  display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;
  gap:8px;padding:10px 14px;background:var(--console-2);
  border-bottom:1px solid var(--console-line);
}}
.code-tab-list{{display:flex;flex-wrap:wrap;gap:6px}}
.code-tab{{
  background:transparent;color:var(--console-muted);border:1px solid transparent;
  border-radius:7px;padding:6px 11px;font-size:12.5px;font-weight:600;
  cursor:pointer;font-family:var(--font-sans);transition:all .14s ease;
}}
.code-tab:hover{{color:#ffffff}}
.code-tab.active{{background:rgba(255,255,255,0.11);color:#ffffff;border-color:rgba(255,255,255,0.14)}}
.code-copy-btn{{
  background:rgba(255,255,255,0.08);color:#e2e8f0;border:1px solid rgba(255,255,255,0.14);
  border-radius:7px;padding:5px 11px;font-size:12px;font-weight:600;cursor:pointer;
  font-family:var(--font-mono);margin-left:auto;
}}
.code-copy-btn:hover{{background:rgba(255,255,255,0.15)}}
.code-pane{{display:none}}
.code-pane.active{{display:block}}
.code-pane pre{{min-height:120px;padding:18px;font-size:12.8px;line-height:1.62}}

/* Footer & Machine Discovery */
footer.site-footer{{padding:48px 0 64px;background:var(--surface);border-top:1px solid var(--line)}}
.footer-grid{{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1fr);gap:36px}}
@media (max-width:860px){{.footer-grid{{grid-template-columns:minmax(0,1fr)}}}}
.links-grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px 18px;font-size:13px}}
@media (max-width:520px){{.links-grid{{grid-template-columns:1fr}}}}
.links-grid a{{color:var(--ink-2);font-family:var(--font-mono);font-size:12.2px;overflow-wrap:anywhere}}
.links-grid a:hover{{color:var(--cobalt);text-decoration:underline}}
.meta-card{{
  background:var(--canvas);border:1px solid var(--line);
  border-radius:12px;padding:16px 18px;min-width:0;
}}
.meta-row{{
  display:flex;flex-direction:column;gap:2px;padding:8px 0;
  border-bottom:1px solid var(--line);font-size:12.5px;
}}
.meta-row:last-child{{border-bottom:none;padding-bottom:0}}
.meta-row span{{color:var(--muted);font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:0.04em}}
.meta-row code{{font-size:12px;color:var(--ink);word-break:break-all}}
.footer-bottom{{
  margin-top:28px;padding-top:18px;border-top:1px solid var(--line);
  display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;
  font-size:12.5px;color:var(--muted);
}}
.shield-spotlight{{
  margin-top:24px;padding:20px 22px;border-radius:var(--radius);
  background:linear-gradient(135deg,#0c111b 0%,#131f33 100%);
  color:#e2e8f0;border:1px solid rgba(16,185,129,0.28);
  display:flex;align-items:center;justify-content:space-between;gap:20px;flex-wrap:wrap;
  box-shadow:var(--shadow-md);
}}
.shield-spotlight h3{{margin:4px 0 6px;font-size:16.5px;color:#fff;letter-spacing:-0.02em}}
.shield-spotlight p{{margin:0;font-size:13.5px;color:#cbd5e1;max-width:66ch;line-height:1.55}}
.shield-spotlight code{{font-size:12px;background:rgba(255,255,255,0.09);color:#a7f3d0;padding:1px 6px;border-radius:5px}}
.shield-kicker{{font-family:var(--font-mono);font-size:11px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:#34d399;margin:0}}
.shield-cta{{background:#10b981;color:#052e16;border-color:transparent}}.shield-cta:hover{{background:#34d399;color:#052e16}}
</style></head><body>

<nav class="topbar" aria-label="Primary">
  <div class="topbar-in">
    <a href="/" class="brand">
      <svg width="26" height="26" viewBox="0 0 64 64" aria-hidden="true">
        <rect width="64" height="64" rx="14" fill="#0b101b"/>
        <path d="M32 12L49 20V33C49 43.2 41.7 50.8 32 54C22.3 50.8 15 43.2 15 33V20L32 12Z" fill="none" stroke="#10b981" stroke-width="4" stroke-linejoin="round"/>
        <path d="M25 32.5L30 37.5L40 27" fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <span>ai-agentz</span>
      <span class="brand-ver">v2.5.1</span>
    </a>
    <div class="nav-links">
      <a href="#overview">Overview</a>
      <a href="#playground">Playground</a>
      <a href="/shield">Anti-RE Shield</a>
      <a href="/verify">/verify</a>
      <a href="#b2b-subscriptions">Pricing</a>
      <a href="#tools">Tools ({tool_total})</a>
      <a href="#quickstart">Quickstart</a>
      <a href="/openapi.json">OpenAPI</a>
    </div>
    <div class="nav-cta">
      <a href="#playground" class="btn btn-sec btn-sm">Free Sandbox</a>
      <a href="#b2b-subscriptions" class="btn btn-primary btn-sm">Get API Key</a>
    </div>
  </div>
</nav>

<main class="wrap">
  <header class="hero">
    <div class="hero-grid">
      <div>
        <p class="eyebrow">Zero-Retention Cleanroom &middot; Anti-RE Shield &middot; EU AI Act Art. 12 &middot; x402 v2</p>
        <h1>Cryptographic privacy &amp; Anti-RE guardrails for AI.</h1>
        <p class="hero-sub">Deterministic in-RAM scrubbing for PII, HIPAA Safe Harbor, secrets, financial policy, and legal contracts (<strong>{cleanroom_price_label}</strong>) plus <strong>Anti-RE Shield</strong> bundle/HAR audits and issuer-pinned <strong>Ed25519 clone canaries</strong> across <strong>{tool_total} verified REST, MCP &amp; A2A tools</strong>. Zero payload retention on disk, <strong>Zero-Debit-on-Failure</strong>, and offline-verifiable audit receipts on every pass.</p>
        <div class="hero-actions">
          <a href="#playground" class="btn btn-primary">Try Live Cleanroom &mdash; Free</a>
          <a href="/shield" class="btn btn-sec">Explore Anti-RE Shield</a>
          <a href="#b2b-subscriptions" class="btn btn-sec">Monthly API Keys</a>
        </div>
        <div class="hero-note">
          <span>10 free keyless sandbox calls/day</span>
          <span>CDP Bazaar {cdp_total}/{cdp_total} &middot; PayAI {cdp_total}/{cdp_total}</span>
          <span>&lt;2ms local Blind-x402 settlement</span>
        </div>
      </div>

      <aside class="spec-card" aria-label="Verified Security and Protocol Posture">
        <div class="spec-head">
          <span class="spec-title">Live Clearinghouse Spec</span>
          <span class="spec-live">v2.5.1 OPERATIONAL</span>
        </div>
        <div class="spec-row"><span class="spec-k">Security Posture</span><span class="spec-v ok">Grade A+ (100/100) &middot; Anti-RE</span></div>
        <div class="spec-row"><span class="spec-k">Bazaar Discovery</span><span class="spec-v ok">CDP {cdp_total}/{cdp_total} &middot; PayAI {cdp_total}/{cdp_total}</span></div>
        <div class="spec-row"><span class="spec-k">On-Chain Identity</span><span class="spec-v">{erc8004_val}</span></div>
        <div class="spec-row"><span class="spec-k">Settlement Rails</span><span class="spec-v">{rails_display}</span></div>
        <div class="spec-row"><span class="spec-k">Privacy Engine</span><span class="spec-v">RFC 9474 Blind-x402 &middot; XChaCha20</span></div>
        <div class="spec-row"><span class="spec-k">Audit &amp; Ownership</span><span class="spec-v">ES256 JWS + Ed25519 Pinning</span></div>
        <div class="spec-row"><span class="spec-k">Data Retention</span><span class="spec-v ok">0 bytes persisted (RAM-only)</span></div>
      </aside>
    </div>
  </header>

  <div class="pillars" aria-label="Core Guarantees">
    <div class="pillar">
      <div class="pillar-num">01 / ZERO-RETENTION</div>
      <h3>RAM-only execution &amp; E2E encryption</h3>
      <p>Sensitive clinical, legal, financial, and source-code payloads are never logged or cached via <code>no-store, private</code> headers. Seal payloads end-to-end with <code>X25519</code> and <code>XChaCha20-Poly1305</code>.</p>
    </div>
    <div class="pillar">
      <div class="pillar-num">02 / ZERO-DEBIT-ON-FAILURE</div>
      <h3>Settle strictly after deterministic pass</h3>
      <p>Every response passes Draft 2020-12 JSON Schema &amp; policy checks before on-chain settlement, blind nullifier burn, or API credit debit. HTTP <code>422</code> rejections cost zero and never trigger rate bans.</p>
    </div>
    <div class="pillar">
      <div class="pillar-num">03 / CRYPTOGRAPHIC PROOFS</div>
      <h3>ES256 audit chains &amp; Ed25519 canaries</h3>
      <p>Every pass emits a hash-chained ES256 <code>X-Swarm-Audit-Receipt</code> for EU AI Act Art. 12 bundles, while Anti-RE Shield issues issuer-pinned <strong>Ed25519 ownership receipts</strong> verifiable offline via <code>/.well-known/agent-card.json</code>.</p>
    </div>
  </div>

  <section class="block" id="overview">
    <div class="sec-head">
      <div>
        <p class="sec-kicker">What We Provide &amp; Who We Serve</p>
        <h2>Safe AI data pipelines &amp; Anti-RE defense without storing your data.</h2>
      </div>
    </div>

    <div class="overview-lead">
      <div class="overview-copy">
        <p><strong>What we provide:</strong> ai-agentz is a zero-retention privacy, Anti-RE security, and compliance gateway built for AI applications and autonomous agents. Before sensitive text reaches a third-party LLM—or before you ship a production JS/TS bundle, desktop app, or web API—our deterministic API strips regulated personal data, catches leaked credentials, audits reverse-engineering exposure, injects syntax-safe clone canaries, and returns signed cryptographic proofs.</p>
        <p>Every call runs strictly in memory with <strong>zero payload storage on disk</strong>. Pay with a monthly <code>agz_live_...</code> API key (all {tool_total} tools, with self-service Stripe Billing Portal upgrades), buy unlinkable Blind-x402 privacy packs with a card, or let autonomous agents pay per call in Base or Solana USDC—and if a check fails validation, you pay nothing.</p>
      </div>

      <div class="flow-steps" aria-label="How ai-agentz works">
        <div class="flow-step">
          <span class="flow-num">1</span>
          <div>
            <strong>Route prompts, builds, or agent actions</strong>
            <span>Send clinical notes, customer chats, JS/TS release bundles, HAR captures, contracts, or payment intents via REST API, Python/TypeScript SDK v0.2.0, GitHub Actions, or MCP.</span>
          </div>
        </div>
        <div class="flow-step">
          <span class="flow-num">2</span>
          <div>
            <strong>Scrub, audit &amp; watermark deterministically in RAM</strong>
            <span>Remove PII, HIPAA PHI, secrets, and prompt injections, audit REA/HAR clone exposure, or inject AST-safe clone canaries without persisting a single byte.</span>
          </div>
        </div>
        <div class="flow-step">
          <span class="flow-num">3</span>
          <div>
            <strong>Receive safe output + offline-verifiable proof</strong>
            <span>Forward clean data to any LLM and keep the hash-chained ES256 audit receipt (HIPAA, SOC 2, EU AI Act Art. 12) or issuer-pinned Ed25519 ownership receipt.</span>
          </div>
        </div>
      </div>
    </div>

    <p class="audience-title">Who We Serve</p>
    <div class="audience-grid">
      <div class="aud-card">
        <div class="aud-kicker">Healthcare &amp; Clinical AI</div>
        <h3>Medical scribes, intake &amp; patient apps</h3>
        <p>Automatically de-identify all 12 HIPAA Safe Harbor PHI categories—including patients aged 90+—before transcripts or records ever reach external AI models.</p>
      </div>
      <div class="aud-card">
        <div class="aud-kicker">Fintech, Legal &amp; Compliance</div>
        <h3>Risk, treasury &amp; legal operations teams</h3>
        <p>Enforce hard spending and counterparty guardrails on AI workflows, flag high-risk contract clauses, and compile hash-chained EU AI Act Art. 12 evidence bundles.</p>
      </div>
      <div class="aud-card">
        <div class="aud-kicker">Indie Founders, SaaS &amp; DevSecOps</div>
        <h3>Teams shipping web apps, desktop apps &amp; LLM features</h3>
        <p>Block leaked keys &amp; PII in LLM proxies and gate CI/CD releases with <strong>Anti-RE Shield</strong> bundle/HAR exposure audits and Ed25519 clone canaries—with one monthly API key and zero crypto setup.</p>
      </div>
      <div class="aud-card">
        <div class="aud-kicker">Autonomous Agents &amp; MCP Builders</div>
        <h3>Multi-agent fleets &amp; x402 developers</h3>
        <p>Equip agents with {tool_total} verified REST, MCP, and A2A tools indexed on <strong>Coinbase CDP ({cdp_total}/{cdp_total})</strong> and <strong>PayAI ({cdp_total}/{cdp_total})</strong> covering Cleanroom privacy, Confidential A2A Trust, Anti-RE Shield, and Base/Solana on-chain intel.</p>
      </div>
    </div>

    <div class="shield-spotlight">
      <div>
        <p class="shield-kicker">v2.5.1 Live &middot; Counter-REA Defense Suite</p>
        <h3>Anti-RE Shield: Defend shipped bundles &amp; APIs against AI reverse-engineering.</h3>
        <p>Audit JS/TS bundles &amp; manifests (<code>$0.015</code> / 2 cr), catch HAR network reconstruction oracles (<code>$0.025</code> / 3 cr), and inject syntax-preserving, regex-safe clone canaries with offline <strong>Ed25519 issuer-pinned receipts</strong> (<code>$0.050</code> / 5 cr). Drop into GitHub Actions or Claude/Cursor MCP in 10 lines.</p>
      </div>
      <a href="/shield" class="btn shield-cta">Open Anti-RE Shield &rarr;</a>
    </div>
  </section>

  <div id="fiat-redeem-banner" class="banner">
    <strong>Stripe Checkout Complete!</strong> Session ID: <code id="fiat-redeem-session"></code>
    <p class="muted" style="margin:6px 0 10px">Your browser automatically blinds &amp; unblinds your RFC 9474 privacy tokens locally (zero linkage between your card and API calls), loads them into the Playground, and prepares both a <code>.json</code> download and a mobile-friendly 1-line <code>curl</code> snippet.</p>
    <div class="pg-actions" style="margin-top:0">
      <select id="fiat-redeem-bucket" class="sel" aria-label="Purchased bucket">
        <option value="bucket_1">$1 Pack (100 tokens)</option>
        <option value="bucket_5">$5 Pack (500 tokens)</option>
        <option value="bucket_25">$25 Pack (2,500 tokens)</option>
      </select>
      <button type="button" id="fiat-redeem-btn" class="btn btn-emerald">Mint &amp; Download Privacy Tokens (.json)</button>
      <button type="button" id="fiat-redeem-download" class="btn sec" style="display:none">Download Tokens (.json)</button>
      <button type="button" id="fiat-redeem-copy" class="btn sec" style="display:none">Copy All Tokens</button>
      <button type="button" id="fiat-redeem-curl" class="btn sec" style="display:none">Copy 1-Line curl Snippet</button>
    </div>
    <p id="fiat-redeem-status" class="muted" style="margin:8px 0 0"></p>
  </div>

  <div id="sub-claim-banner" class="banner">
    <strong>Monthly Cleanroom API Key Ready!</strong> Session ID: <code id="sub-claim-session"></code>
    <p class="muted" style="margin:6px 0 10px">Your one-time <code>agz_live_...</code> Bearer API key is generated below (only its SHA-256 hash is stored on our servers). Save it securely now &mdash; it cannot be shown again.</p>
    <pre id="sub-claim-key-box" style="display:none;margin:8px 0"></pre>
    <div class="pg-actions" style="margin-top:0">
      <button type="button" id="sub-claim-btn" class="btn btn-emerald">Claim One-Time API Key</button>
      <button type="button" id="sub-claim-copy" class="btn sec" style="display:none">Copy API Key</button>
      <button type="button" id="sub-claim-py" class="btn sec" style="display:none">Copy Python SDK Snippet</button>
    </div>
    <p id="sub-claim-status" class="muted" style="margin:8px 0 0"></p>
  </div>

  <section class="block" id="playground">
    <div class="sec-head">
      <div>
        <p class="sec-kicker">Interactive Workbench</p>
        <h2>Live Cleanroom Playground</h2>
        <p class="sec-sub">Run real zero-retention redaction right in your browser (10 free calls/day/IP). Your browser verifies every returned ES256 <code>X-Swarm-Audit-Receipt</code> offline via WebCrypto and hash-chains sequential runs.</p>
      </div>
    </div>

    <div class="workbench">
      <div class="wb-top">
        <div style="display:flex;align-items:center;flex-wrap:wrap;gap:8px">
          <span id="pg-mode-badge" class="badge">Mode: Free Keyless Sandbox</span>
          <span id="pg-chain-badge" class="badge violet">Chain depth: 0</span>
        </div>
        <div style="display:flex;align-items:center;flex-wrap:wrap;gap:8px">
          <button type="button" id="pg-wallet-download" class="btn sec btn-sm" style="display:none">Download Backup (.json)</button>
          <button type="button" id="pg-wallet-clear" class="btn sec btn-sm" style="display:none">Clear Wallet</button>
        </div>
      </div>

      <div class="pg-tabs" role="tablist" aria-label="Cleanroom Tools">
        <button type="button" class="pg-tab active" role="tab" aria-selected="true" data-cleanroom-tool="x402_cleanroom_pii_firewall">PII &amp; Prompt Firewall</button>
        <button type="button" class="pg-tab" role="tab" aria-selected="false" data-cleanroom-tool="x402_cleanroom_hipaa_phi_scrubber">HIPAA Safe Harbor (12 Classes + 90+)</button>
        <button type="button" class="pg-tab" role="tab" aria-selected="false" data-cleanroom-tool="x402_cleanroom_secret_scanner">DevSecOps Secret Scanner</button>
        <button type="button" class="pg-tab" role="tab" aria-selected="false" data-cleanroom-tool="x402_cleanroom_contract_risk_audit">Legal Contract Risk Audit</button>
        <button type="button" class="pg-tab" role="tab" aria-selected="false" data-cleanroom-tool="x402_private_financial_guardrail">Financial Policy Guardrail</button>
      </div>

      <div class="pg-grid">
        <div>
          <div class="pane-bar">
            <span>Input Payload</span>
            <span id="pg-bytes"></span>
          </div>
          <textarea id="pg-input" aria-label="Cleanroom sample input"></textarea>
          <div class="pg-actions">
            <button type="button" id="pg-run" class="btn btn-primary">Run Cleanroom (Free Sandbox)</button>
            <button type="button" id="pg-reset" class="btn sec">Reset Chain</button>
          </div>
          <p id="pg-status" class="muted" style="margin:10px 0 0">Click <strong>Run Cleanroom</strong> to scrub live &amp; verify the ES256 receipt in-browser.</p>
        </div>

        <div>
          <div class="pane-bar">
            <span>Deterministic Response</span>
            <span>RAM-only &middot; no-store</span>
          </div>
          <div class="console-frame">
            <div class="console-chrome">
              <span class="dots"><i></i><i></i><i></i></span>
              <span>POST /api/v1/* &rarr; JSON</span>
            </div>
            <pre id="pg-output">{{ "ready": true, "hint": "Click Run Cleanroom to inspect deterministic redacted JSON output." }}</pre>
          </div>
          <div id="pg-receipt-box" class="receipt-panel" style="display:none">
            <span id="pg-receipt-badge" class="badge ok"></span>
            <pre id="pg-receipt-json"></pre>
          </div>
          <div id="pg-upgrade-bar" style="display:none;flex-wrap:wrap;gap:10px;margin-top:12px">
            <button type="button" class="btn btn-primary" data-stripe-plan="starter_monthly">Start Monthly API Key ($19/mo &middot; 5,000 cr) &rarr;</button>
            <button type="button" id="pg-upgrade-cta" class="btn btn-emerald" style="display:none">Buy $1 Card Pack (100 Calls) &rarr;</button>
          </div>
        </div>
      </div>
    </div>
  </section>

  <section class="block" id="b2b-subscriptions">
    <div class="sec-head">
      <div>
        <p class="sec-kicker">B2B Recurring API Access</p>
        <h2>Monthly API Key Subscriptions (All {len(active_specs)} Tools)</h2>
        <p class="sec-sub">Standard <code>Authorization: Bearer agz_live_...</code> keys for CI/CD pipelines, HIPAA gateways, Anti-RE release gates, and enterprise LLM proxies. Works across all {len(active_specs)} tools (1 credit = $0.010; Anti-RE Shield uses 2/3/5 credits/call) with Zero-Debit-on-Failure, optional <code>XChaCha20-Poly1305</code> E2E encryption, hash-chained EU AI Act Art. 12 receipts, and self-service Stripe Billing Portal.</p>
      </div>
    </div>

    <div class="pricing-sub-grid">
      <div class="pack">
        <div>
          <div class="pack-label">Starter Monthly &middot; Save 62%</div>
          <div class="price">$19<small> / month</small></div>
          <p class="pack-meta"><strong>5,000 monthly credits</strong> ($0.0038 / credit &middot; up to 5,000 Cleanroom calls or 1,000&ndash;2,500 Shield audits)</p>
          <ul class="pack-list">
            <li>Instant SHA-256 hashed <code>agz_live_...</code> Bearer API key</li>
            <li>All {len(active_specs)} tools: Privacy Cleanroom, Anti-RE Shield (2/3/5 cr), &amp; Security Audits</li>
            <li>Optional <code>X25519 + XChaCha20-Poly1305</code> E2E encryption</li>
            <li>Zero-Debit-on-Failure &amp; automatic monthly credit refill</li>
          </ul>
        </div>
        <button type="button" class="btn btn-primary" data-stripe-plan="starter_monthly">Get Instant Monthly API Key ($19/mo)</button>
      </div>

      <div class="pack featured">
        <div>
          <div class="pack-label">Most Popular &middot; Team Monthly &middot; Save 68%</div>
          <div class="price">$79<small> / month</small></div>
          <p class="pack-meta"><strong>25,000 monthly credits</strong> ($0.0032 / credit &middot; high-volume CI/CD &amp; multi-agent fleets)</p>
          <ul class="pack-list">
            <li>All {len(active_specs)} tools: Privacy Cleanroom, Anti-RE Shield, &amp; on-chain intel</li>
            <li>Corporate Stripe invoicing &amp; self-service Billing Portal (upgrade/downgrade anytime)</li>
            <li>Offline-verifiable ES256 &amp; Ed25519 receipts accepted by Tool #23</li>
            <li>Usage telemetry at <code>GET /api/v1/billing/usage</code></li>
          </ul>
        </div>
        <button type="button" class="btn btn-emerald" data-stripe-plan="team_monthly">Get Team API Key ($79/mo)</button>
      </div>

      <div class="pack">
        <div>
          <div class="pack-label">Agency &amp; Compliance &middot; Save 72%</div>
          <div class="price">$349<small> / month</small></div>
          <p class="pack-meta"><strong>125,000 monthly credits</strong> ($0.0028 / credit &middot; flat org pricing, zero seat fees)</p>
          <ul class="pack-list">
            <li>Built for regulated AI agencies, CFO audit packs, &amp; high-volume KYA/Co-Signer fleets</li>
            <li>Up to 625 Selective-Disclosure Audit Packs or 25,000 Spend Co-Signer runs/mo</li>
            <li>Instant 1-click Stripe Checkout, corporate invoicing &amp; self-service Billing Portal</li>
            <li>Zero retention, XChaCha20 E2E, &amp; offline ES256 + Ed25519 receipts</li>
          </ul>
        </div>
        <button type="button" class="btn btn-primary" data-stripe-plan="agency_monthly">Get Agency API Key ($349/mo)</button>
      </div>
    </div>
    <p id="sub-status" class="muted" style="margin:14px 0 0">Programmatic discovery: <code>GET /api/v1/billing/plans</code> &middot; Usage: <code>GET /api/v1/billing/usage</code> &middot; Billing Portal: <code>POST /api/v1/billing/portal</code>.</p>

    <details class="recover-box">
      <summary>Already subscribed? Claim an unclaimed Stripe session (<code>cs_live_...</code>)</summary>
      <p class="muted" style="margin:8px 0 10px">If you closed your browser before claiming your monthly <code>agz_live_...</code> key, paste your Stripe Checkout session ID below to issue your one-time key.</p>
      <div class="pg-actions" style="margin-top:0">
        <input type="text" id="sub-recover-session" class="txt" placeholder="cs_live_..." aria-label="Paid Stripe subscription session ID">
        <button type="button" id="sub-recover-btn" class="btn sec">Claim Monthly API Key</button>
      </div>
      <p id="sub-recover-status" class="muted" style="margin:8px 0 0"></p>
    </details>
  </section>

  <section class="block" id="buy-tokens">
    <div class="sec-head">
      <div>
        <p class="sec-kicker">Unlinkable Pay-As-You-Go</p>
        <h2>Blind-x402 Privacy Token Packs (Card or USDC)</h2>
        <p class="sec-sub">{stripe_mode_note}. Uniform <code>$0.010</code> RFC 9474/9578 RSA blind tokens work across all 6 Privacy Cleanroom &amp; EU AI Act Evidence Pack tools with <code>&lt;2ms</code> local verification and zero payer-to-payload linkage.</p>
      </div>
    </div>

    <div class="packs">
      <div class="pack">
        <div>
          <div class="pack-label">Starter Pack</div>
          <div class="price">$1<small>.00</small></div>
          <p class="pack-meta"><strong>100 Blind-x402 tokens</strong> ($0.010 / call)</p>
          <ul class="pack-list">
            <li>Zero retention &amp; offline ES256 receipts</li>
            <li>Auto-mints in browser as <code>.json</code> pack</li>
          </ul>
        </div>
        <button type="button" class="btn sec" data-stripe-bucket="bucket_1">Buy $1 Pack with Card</button>
      </div>

      <div class="pack featured">
        <div>
          <div class="pack-label">Most Popular &middot; Team Pack</div>
          <div class="price">$5<small>.00</small></div>
          <p class="pack-meta"><strong>500 Blind-x402 tokens</strong> ($0.010 / call)</p>
          <ul class="pack-list">
            <li>XChaCha20 E2E + hash-chained EU AI Act logs</li>
            <li>Drop-in <code>CleanroomGuard.from_token_file()</code></li>
          </ul>
        </div>
        <button type="button" class="btn btn-primary" data-stripe-bucket="bucket_5">Buy $5 Pack with Card</button>
      </div>

      <div class="pack">
        <div>
          <div class="pack-label">Enterprise Fleet Pack</div>
          <div class="price">$25<small>.00</small></div>
          <p class="pack-meta"><strong>2,500 Blind-x402 tokens</strong> ($0.010 / call)</p>
          <ul class="pack-list">
            <li>Corporate card invoice &middot; zero crypto custody</li>
            <li>Unlinkable tokens for air-gapped CI workers</li>
          </ul>
        </div>
        <button type="button" class="btn sec" data-stripe-bucket="bucket_25">Buy $25 Pack with Card</button>
      </div>
    </div>

    <p id="stripe-status" class="muted" style="margin:14px 0 0">Autonomous crypto agents can also mint directly with Base or Solana USDC at <code>POST /api/v1/blind/mint</code> (<code>GET /api/v1/blind/mint</code> for full schema).</p>

    <details class="recover-box">
      <summary>Already paid? Recover a paid Stripe session (<code>cs_live_...</code>)</summary>
      <p class="muted" style="margin:8px 0 10px">If you closed your browser before minting finished, paste your Stripe Checkout session ID below to mint &amp; download your unlinkable tokens locally.</p>
      <div class="pg-actions" style="margin-top:0">
        <input type="text" id="fiat-recover-session" class="txt" placeholder="cs_live_..." aria-label="Paid Stripe session ID">
        <select id="fiat-recover-bucket" class="sel" aria-label="Recovered bucket">
          <option value="bucket_1">$1 Pack (100 tokens)</option>
          <option value="bucket_5">$5 Pack (500 tokens)</option>
          <option value="bucket_25">$25 Pack (2,500 tokens)</option>
        </select>
        <button type="button" id="fiat-recover-btn" class="btn sec">Recover &amp; Mint Tokens</button>
      </div>
      <p id="fiat-recover-status" class="muted" style="margin:8px 0 0"></p>
    </details>
  </section>

  <section class="block" id="tools">
    <div class="sec-head">
      <div>
        <p class="sec-kicker">Verified API Surface</p>
        <h2>{len(active_specs)} Active Tools (REST POST &amp; Stateless MCP)</h2>
        <p class="sec-sub">Every endpoint supports Direct HTTP REST, Streamable HTTP MCP (<code>/mcp</code>), A2A JSON-RPC (<code>/a2a</code>), and deterministic Zero-Debit-on-Failure verification.</p>
      </div>
    </div>

    <div class="filter-bar" role="group" aria-label="Filter tool catalog">
      <button type="button" class="filter-btn active" data-tool-filter="all">All ({len(active_specs)})</button>
      <button type="button" class="filter-btn" data-tool-filter="cleanroom">Privacy Cleanroom ({cleanroom_count})</button>
      <button type="button" class="filter-btn" data-tool-filter="shield">Anti-RE Shield ({shield_count})</button>
      <button type="button" class="filter-btn" data-tool-filter="security">Security &amp; Guardrails ({security_count})</button>
      <button type="button" class="filter-btn" data-tool-filter="intel">On-Chain &amp; Research ({intel_count})</button>
      <button type="button" class="filter-btn" data-tool-filter="extract">JSON &amp; Extraction ({extract_count})</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead><tr><th>REST Endpoint</th><th>Price (USDC)</th><th>Category</th><th>Description</th></tr></thead>
        <tbody id="tools-tbody">{rows}</tbody>
      </table>
    </div>
  </section>

  <section class="block" id="quickstart">
    <div class="sec-head">
      <div>
        <p class="sec-kicker">Developer Integration</p>
        <h2>Integrate in 3 Lines</h2>
        <p class="sec-sub">Start with the keyless free sandbox, drop in a monthly <code>agz_live_...</code> API key, load a downloaded Blind-x402 <code>.json</code> pack, or connect any MCP/x402 agent wallet.</p>
      </div>
    </div>

    <div class="console-frame">
      <div class="code-tabs">
        <div class="code-tab-list" role="tablist" aria-label="Quickstart examples">
          <button type="button" class="code-tab active" role="tab" aria-selected="true" data-code-tab="py">Python SDK</button>
          <button type="button" class="code-tab" role="tab" aria-selected="false" data-code-tab="curl">cURL Sandbox</button>
          <button type="button" class="code-tab" role="tab" aria-selected="false" data-code-tab="ts">TypeScript SDK</button>
          <button type="button" class="code-tab" role="tab" aria-selected="false" data-code-tab="shield">Anti-RE Shield + Ed25519</button>
          <button type="button" class="code-tab" role="tab" aria-selected="false" data-code-tab="mcp">MCP Config</button>
          <button type="button" class="code-tab" role="tab" aria-selected="false" data-code-tab="verify">Verify ES256 Receipt</button>
        </div>
        <button type="button" id="qs-copy-btn" class="code-copy-btn">Copy</button>
      </div>
      <div class="code-pane active" data-code-pane="py"><pre>{_html_escape(sdk_example)}</pre></div>
      <div class="code-pane" data-code-pane="curl"><pre>{_html_escape(curl_example)}</pre></div>
      <div class="code-pane" data-code-pane="ts"><pre>{_html_escape(ts_example)}</pre></div>
      <div class="code-pane" data-code-pane="shield"><pre>{_html_escape(shield_verify_example)}</pre></div>
      <div class="code-pane" data-code-pane="mcp"><pre>{_html_escape(mcp_example)}</pre></div>
      <div class="code-pane" data-code-pane="verify"><pre>{_html_escape(audit_verify_example)}</pre></div>
    </div>
  </section>
</main>

<footer class="site-footer">
  <div class="wrap">
    <div class="footer-grid">
      <div>
        <p class="sec-kicker" style="margin-bottom:12px">Machine-Readable Discovery (MCP, UCP, A2A, x402 &amp; ERC-8004)</p>
        <div class="links-grid">
          <a href="/shield">/shield (Anti-RE Shield)</a>
          <a href="/.well-known/ucp">/.well-known/ucp (UCP + AP2)</a>
          <a href="/.well-known/erc-8004.json">/.well-known/erc-8004.json</a>
          <a href="/.well-known/blind-x402.json">/.well-known/blind-x402.json</a>
          <a href="/.well-known/x402">/.well-known/x402</a>
          <a href="/.well-known/x402.json">/.well-known/x402.json</a>
          <a href="/.well-known/agent-card.json">/.well-known/agent-card.json</a>
          <a href="/.well-known/mcp.json">/.well-known/mcp.json</a>
          <a href="/.well-known/paycheck.json">/.well-known/paycheck.json</a>
          <a href="/api/v1">/api/v1 (REST Index)</a>
          <a href="/openapi.json">/openapi.json (OpenAPI 3.1)</a>
          <a href="/llms.txt">/llms.txt</a>
          <a href="/agents.json">/agents.json</a>
          <a href="/.well-known/glama.json">/.well-known/glama.json</a>
          <a href="/health">/health</a>
        </div>
      </div>

      <div class="meta-card">
        <p class="sec-kicker" style="margin-bottom:8px">Canonical Settlement Parameters</p>
        <div class="meta-row"><span>Base Pay-To</span><code>{_html_escape(active_x402.pay_to)}</code></div>
        {solana_footer}
        <div class="meta-row"><span>USDC Asset ({_html_escape(active_x402.network)})</span><code>{_html_escape(active_x402.asset)}</code></div>
        <div class="meta-row"><span>Facilitator</span><code>{_html_escape(active_x402.facilitator_url)}</code></div>
        <div class="meta-row"><span>Programmatic Referral Rebate</span><code>{active_x402.referrer_bps / 100:.1f}% via X-X402-Referrer</code></div>
      </div>
    </div>

    <div class="footer-bottom">
      <span>ai-agentz.com v2.5.1 &mdash; Zero-Retention Privacy Cleanroom, Anti-RE Shield &amp; x402 Clearinghouse (CDP {cdp_total}/{cdp_total} &middot; PayAI {cdp_total}/{cdp_total})</span>
      <span><a href="mailto:founder@mcpmultitool.com">founder@mcpmultitool.com</a> &middot; <a href="https://github.com/grainbelter/grainbelter-x402-extract-mcp">GitHub Repository</a> &middot; <a href="/shield">Anti-RE Shield</a> &middot; <a href="/verify">/verify</a> &middot; <a href="/api/v1/billing/plans">Billing Plans JSON</a> &middot; <a href="/.well-known/security.txt">security.txt</a></span>
    </div>
  </div>
</footer>
<script src="/playground.js?v=2.5.1" defer></script>
</body></html>"""
        return HTMLResponse(html)

    async def shield_page(request: Request) -> HTMLResponse:
        base, is_mcp_host = _resolve_request_host_info(request)
        brand_domain = "mcpmultitool.com" if is_mcp_host else "ai-agentz.com"
        brand_short = "mcpmultitool" if is_mcp_host else "ai-agentz"
        recover_href = "/#pricing" if is_mcp_host else "/#b2b-subscriptions"
        mcp_server_key = "mcpmultitool-shield" if is_mcp_host else "ai-agentz-shield"
        tool_total = len(active_registry.list_active())
        cdp_total = tool_total * 2
        other_tools = max(0, tool_total - 3)
        base_esc = _html_escape(base.rstrip("/"))
        gha_snippet = (
            "name: Anti-RE Release Gate\n"
            "on: [push]\n"
            "jobs:\n"
            "  shield:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - name: Audit bundle exposure & gate release (<50 score)\n"
            "        run: |\n"
            '          jq -Rs \'{artifact_content: ., filename: "dist/app.js", authorized_owner: true}\' dist/app.js \\\n'
            f'            | curl -fsSL -X POST {base}/api/v1/audit_re_exposure \\\n'
            '              -H "Content-Type: application/json" \\\n'
            '              -H "Authorization: Bearer ${{ secrets.AI_AGENTZ_API_KEY }}" -d @- \\\n'
            "            | tee shield-report.json \\\n"
            "            | jq -e '.verified == true and .data.cloneability_score < 50'"
        )
        mcp_snippet = json.dumps(
            {
                "mcpServers": {
                    mcp_server_key: {
                        "type": "streamable-http",
                        "url": f"{base}{active_x402.mcp_path}",
                    }
                }
            },
            indent=2,
        )
        verify_snippet = (
            f"# Verify Ed25519 ownership receipt offline — pinned to {brand_domain}'s published issuer key\n"
            "import httpx\n"
            "from ai_agentz_cleanroom import verify_ed25519_ownership_receipt\n\n"
            f'card = httpx.get("{base}/.well-known/agent-card.json").json()\n'
            "ok = verify_ed25519_ownership_receipt(receipt, agent_card=card)  # rejects forged/self-signed receipts\n\n"
            "// TypeScript SDK v0.2.0 (npm: ai-agentz-cleanroom) — full UTF-8 cross-SDK parity\n"
            'import { verifyEd25519OwnershipReceipt } from "ai-agentz-cleanroom";\n'
            f'const card = await fetch("{base}/.well-known/agent-card.json").then((r) => r.json());\n'
            "const verified = await verifyEd25519OwnershipReceipt(receipt, { agentCard: card });"
        )
        shield_html = f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{brand_domain} Anti-RE Shield (v2.5.1) — Counter-REA Surface Audits &amp; Ed25519 Clone Canaries</title>
<meta name="description" content="Zero-retention Anti-RE Shield API for indie founders, SMBs, and autonomous coding agents: bundle exposure audits ($0.015), HAR clone surface audits ($0.025), and issuer-pinned Ed25519 clone canaries ($0.050).">
<link rel="canonical" href="{base_esc}/shield">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:url" content="{base_esc}/shield">
<meta property="og:title" content="{brand_domain} Anti-RE Shield (v2.5.1) — Counter-REA Surface Audits &amp; Ed25519 Clone Canaries">
<meta property="og:description" content="Bundle exposure audits ($0.015), HAR clone surface audits ($0.025), and issuer-pinned Ed25519 clone canaries ($0.050) across {tool_total} live MCP &amp; REST tools.">
<meta name="twitter:card" content="summary">
<style>
:root{{
  --canvas:#f8f8f5;--surface:#ffffff;--surface-alt:#f2f2ec;--ink:#0b101b;--ink-2:#334155;--muted:#64748b;
  --line:rgba(15,23,42,0.09);--line-strong:rgba(15,23,42,0.16);--emerald:#047857;--emerald-bg:#ecfdf5;
  --emerald-line:#a7f3d0;--cobalt:#0f4c81;--console:#0c111b;--console-2:#131b2b;--console-ink:#e2e8f0;
  --radius:14px;--shadow-sm:0 1px 2px rgba(11,16,27,0.05);--shadow-md:0 18px 44px -22px rgba(11,16,27,0.12);
  --font-sans:"Inter","SF Pro Display",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  --font-mono:"JetBrains Mono","SFMono-Regular",ui-monospace,Menlo,Consolas,monospace;
}}
*{{box-sizing:border-box}}
body{{margin:0;font-family:var(--font-sans);color:var(--ink);background:radial-gradient(ellipse 90% 42% at 50% -8%,#ffffff 0%,var(--canvas) 72%);line-height:1.6;overflow-x:clip}}
a{{color:var(--cobalt);text-decoration:none}}a:hover{{color:var(--ink)}}
code,pre{{font-family:var(--font-mono)}}
.topbar{{position:sticky;top:0;z-index:50;background:rgba(248,248,245,0.88);backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}}
.topbar-in,.wrap{{max-width:1120px;margin:0 auto;padding:0 24px}}
.topbar-in{{height:64px;display:flex;align-items:center;justify-content:space-between;gap:16px}}
.brand{{display:flex;align-items:center;gap:9px;color:var(--ink);font-weight:750;font-size:16px;letter-spacing:-0.03em;white-space:nowrap}}
.brand-ver{{font-family:var(--font-mono);font-size:11px;font-weight:600;color:var(--emerald);background:var(--emerald-bg);border:1px solid var(--emerald-line);padding:2px 7px;border-radius:999px}}
.nav-links{{display:flex;gap:20px;font-size:13.5px;font-weight:500}}
.nav-links a{{color:var(--ink-2)}}
@media (max-width:760px){{.nav-links{{display:none}}.topbar-in,.wrap{{padding:0 16px}}}}
.btn{{display:inline-flex;align-items:center;justify-content:center;padding:9px 16px;border-radius:9px;font-size:13px;font-weight:600;border:1px solid transparent;white-space:nowrap}}
.btn-primary{{background:var(--ink);color:#fff}}.btn-primary:hover{{background:#192235;color:#fff}}
.btn-sec{{background:var(--surface);color:var(--ink);border-color:var(--line-strong)}}
.hero{{padding:54px 0 38px;border-bottom:1px solid var(--line)}}
.eyebrow{{font-family:var(--font-mono);font-size:11.5px;font-weight:650;letter-spacing:0.08em;text-transform:uppercase;color:var(--emerald);margin:0 0 12px}}
h1{{font-size:clamp(2rem,3.8vw,3rem);line-height:1.08;letter-spacing:-0.034em;font-weight:800;margin:0 0 16px;max-width:22ch}}
.sub{{font-size:16px;color:var(--ink-2);max-width:64ch;margin:0 0 24px}}
.spec-pills{{display:flex;flex-wrap:wrap;gap:8px;margin:20px 0 0}}
.spec-pill{{font-family:var(--font-mono);font-size:11.5px;font-weight:600;padding:4px 10px;border-radius:999px;background:var(--surface);border:1px solid var(--line-strong);color:var(--ink-2)}}
.spec-pill.ok{{background:var(--emerald-bg);border-color:var(--emerald-line);color:var(--emerald)}}
section.block{{padding:44px 0;border-bottom:1px solid var(--line)}}
section.block:last-of-type{{border-bottom:none}}
h2{{font-size:1.55rem;letter-spacing:-0.025em;margin:0 0 10px}}
.grid-3{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px;margin-top:20px}}
.grid-2{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px;margin-top:18px}}
@media (max-width:860px){{.grid-3,.grid-2{{grid-template-columns:minmax(0,1fr)}}}}
.card{{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:22px;box-shadow:var(--shadow-sm);min-width:0;display:flex;flex-direction:column}}
.card > button{{margin-top:auto}}
.price{{font-family:var(--font-mono);font-size:22px;font-weight:750;color:var(--emerald);margin:8px 0 4px}}
.tag{{display:inline-block;align-self:flex-start;font-family:var(--font-mono);font-size:11px;font-weight:650;padding:2px 8px;border-radius:6px;background:var(--emerald-bg);color:var(--emerald);border:1px solid var(--emerald-line)}}
.card h3{{margin:10px 0 6px;font-size:16px}}
.card p{{margin:0;font-size:13.5px;color:var(--ink-2);line-height:1.56}}
.card code{{font-size:12px;background:var(--surface-alt);padding:1px 5px;border-radius:4px;color:var(--ink)}}
.console{{background:var(--console);border-radius:12px;overflow:hidden;border:1px solid rgba(11,16,27,0.85);min-width:0}}
.console-head{{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 14px;background:var(--console-2);color:#94a3b8;font-family:var(--font-mono);font-size:11.5px;border-bottom:1px solid rgba(255,255,255,0.08)}}
.copy-btn{{background:rgba(255,255,255,0.08);color:#e2e8f0;border:1px solid rgba(255,255,255,0.16);border-radius:6px;padding:3px 10px;font-family:var(--font-mono);font-size:11px;cursor:pointer}}
.copy-btn:hover{{background:rgba(255,255,255,0.16)}}
.console pre{{margin:0;padding:16px;color:var(--console-ink);font-size:12.4px;line-height:1.58;overflow-x:auto;scrollbar-color:#334155 #0c111b;scrollbar-width:thin}}
.rebate-bar{{background:var(--emerald-bg);border:1px solid var(--emerald-line);border-radius:var(--radius);padding:18px 20px;font-size:14px;color:#064e3b}}
footer{{padding:32px 0 48px;border-top:1px solid var(--line);font-size:13px;color:var(--muted)}}
</style></head><body>
<nav class="topbar" aria-label="Primary">
  <div class="topbar-in">
    <a href="/" class="brand">
      <svg width="24" height="24" viewBox="0 0 64 64" aria-hidden="true">
        <rect width="64" height="64" rx="14" fill="#0b101b"/>
        <path d="M32 12L49 20V33C49 43.2 41.7 50.8 32 54C22.3 50.8 15 43.2 15 33V20L32 12Z" fill="none" stroke="#10b981" stroke-width="4" stroke-linejoin="round"/>
        <path d="M25 32.5L30 37.5L40 27" fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <span>{brand_short} / shield</span>
      <span class="brand-ver">v2.5.1</span>
    </a>
    <div class="nav-links">
      <a href="/">Home</a>
      <a href="#tools">Phase 1 Tools</a>
      <a href="#shield-plans">API Keys</a>
      <a href="#integrate">GitHub Action &amp; MCP</a>
      <a href="/verify">/verify</a>
      <a href="/openapi.json">OpenAPI</a>
    </div>
    <a href="#shield-plans" class="btn btn-primary">Get API Key</a>
  </div>
</nav>

<main class="wrap">
  <header class="hero">
    <p class="eyebrow">Counter-REA Defense &middot; Zero-Retention &middot; Zero-Debit-on-Failure</p>
    <h1>Anti-RE Shield for shipped apps, APIs, and AI agents.</h1>
    <p class="sub">Defend JS/TS bundles, desktop apps, and web APIs against AI reverse-engineering MCP bridges (REA, Ghidra/HAR reconstruction, and unauthorized clones) without $50k enterprise contracts. Pay per call in Base/Solana USDC or with a monthly <code>agz_live_...</code> API key (2/3/5 credits per call). Authorized defensive use only (<code>authorized_owner: true</code>).</p>
    <div style="display:flex;flex-wrap:wrap;gap:12px">
      <button type="button" class="btn btn-primary" style="cursor:pointer" data-stripe-plan="starter_monthly">Get Starter API Key ($19/mo)</button>
      <a href="#tools" class="btn btn-sec">Inspect Live Phase 1 Tools</a>
      <a href="/" class="btn btn-sec">Back to Home</a>
    </div>
    <div class="spec-pills" aria-label="Verified Shield Specifications">
      <span class="spec-pill ok">CDP Bazaar {cdp_total}/{cdp_total} &middot; PayAI {cdp_total}/{cdp_total}</span>
      <span class="spec-pill ok">Grade A+ (100/100)</span>
      <span class="spec-pill">Ed25519 Issuer Key Pinning</span>
      <span class="spec-pill">JS Regex-Safe Injection</span>
      <span class="spec-pill">Python &amp; TS SDK v0.2.0 Parity</span>
    </div>
  </header>

  <section class="block" id="tools">
    <p class="eyebrow">Phase 1 &middot; Live Now (100% RAM-Only, Up to 1.5 MB)</p>
    <h2>Deterministic Anti-RE Micro-Tools</h2>
    <div class="grid-3">
      <div class="card">
        <span class="tag">POST /api/v1/audit_re_exposure</span>
        <div class="price">$0.015 <small style="font-size:12px;color:var(--muted)">(15,000 atomic &middot; 2 credits)</small></div>
        <h3>Bundle &amp; Manifest Exposure Audit</h3>
        <p>Scans JS/TS bundles, <code>package.json</code>, or manifests for leaked source maps, hardcoded secrets, Electron/Tauri IPC risks, and unguarded routes. Returns a 0&ndash;100 <code>cloneability_score</code> and actionable remediation patches.</p>
      </div>
      <div class="card">
        <span class="tag">POST /api/v1/har_clone_surface_audit</span>
        <div class="price">$0.025 <small style="font-size:12px;color:var(--muted)">(25,000 atomic &middot; 3 credits)</small></div>
        <h3>HAR Clone Surface Audit</h3>
        <p>Audits HAR captures against REA <code>inspect_web_network_capture</code> reconstruction: maps exposed endpoints, verbose stack/model/banner leaks, timing oracles, and outputs copy-ready Caddy hardening fixes.</p>
      </div>
      <div class="card">
        <span class="tag">POST /api/v1/inject_clone_canaries</span>
        <div class="price">$0.050 <small style="font-size:12px;color:var(--muted)">(50,000 atomic &middot; 5 credits)</small></div>
        <h3>Deterministic Clone Canaries + Ed25519</h3>
        <p>Injects syntax-preserving, regex-safe, runtime-inert deterministic canaries into JS/TS or JSON/OpenAPI payloads with exact post-insertion line hints and an offline-verifiable <strong>Ed25519 ownership receipt</strong> pinned to <code>antiReReceiptPublicKey</code> in <code>/.well-known/agent-card.json</code> (full UTF-8 Python &amp; TS parity).</p>
      </div>
    </div>
  </section>

  <section class="block" id="shield-plans">
    <p class="eyebrow">1-Click Card Billing &middot; Instant Bearer API Key</p>
    <h2>Monthly API Key Plans (Works Across All {tool_total} Tools)</h2>
    <div class="grid-3">
      <div class="card">
        <span class="tag">Starter Monthly &middot; Save 62%</span>
        <div class="price">$19 <small style="font-size:12px;color:var(--muted)">/ month &middot; 5,000 credits</small></div>
        <h3>Indie Founders &amp; CI Release Gates</h3>
        <p style="margin-bottom:14px">Up to 2,500 Bundle Audits (2 cr), 1,666 HAR Audits (3 cr), or 1,000 Ed25519 Canary Runs (5 cr) per month &mdash; plus all {other_tools} Cleanroom, Confidential A2A &amp; Security tools with Zero-Debit-on-Failure.</p>
        <button type="button" class="btn btn-primary" style="cursor:pointer" data-stripe-plan="starter_monthly">Get Starter API Key ($19/mo)</button>
      </div>
      <div class="card">
        <span class="tag">Most Popular &middot; Team Monthly &middot; Save 68%</span>
        <div class="price">$79 <small style="font-size:12px;color:var(--muted)">/ month &middot; 25,000 credits</small></div>
        <h3>Multi-Repo Teams &amp; Coding Agent Fleets</h3>
        <p style="margin-bottom:14px">25,000 monthly credits across all {tool_total} endpoints ($0.0032/credit), corporate Stripe invoicing, self-service Billing Portal, XChaCha20 E2E encryption, and offline ES256 + Ed25519 receipts.</p>
        <button type="button" class="btn btn-primary" style="cursor:pointer" data-stripe-plan="team_monthly">Get Team API Key ($79/mo)</button>
      </div>
      <div class="card">
        <span class="tag">Agency &amp; Compliance &middot; Save 72%</span>
        <div class="price">$349 <small style="font-size:12px;color:var(--muted)">/ month &middot; 125,000 credits</small></div>
        <h3>High-Volume CI &amp; Regulated AI Agencies</h3>
        <p style="margin-bottom:14px">125,000 monthly credits ($0.0028/credit, zero seat fees) covering high-frequency release gates, Ed25519 clone canaries, CFO audit packs, and KYA/Co-Signer fleets.</p>
        <button type="button" class="btn btn-sec" style="cursor:pointer" data-stripe-plan="agency_monthly">Get Agency API Key ($349/mo)</button>
      </div>
    </div>
    <p id="sub-status" style="margin:14px 0 0;font-size:13.5px;color:var(--muted)">Instant live Stripe Checkout &rarr; one-time <code>Authorization: Bearer agz_live_...</code> key. Already subscribed? <a href="{recover_href}">Recover an unclaimed session</a>. Crypto agents can pay per call directly on Base or Solana USDC.</p>
  </section>

  <section class="block" id="integrate">
    <p class="eyebrow">Drop-In CI, Coding Agent &amp; Offline Verification</p>
    <h2>10-Line GitHub Action, MCP Config &amp; Pinned Verification</h2>
    <div class="grid-2">
      <div class="console">
        <div class="console-head">
          <span>.github/workflows/anti-re-shield.yml</span>
          <button type="button" class="copy-btn" data-copy-target="#shield-gha-pre">Copy</button>
        </div>
        <pre id="shield-gha-pre">{_html_escape(gha_snippet)}</pre>
      </div>
      <div class="console">
        <div class="console-head">
          <span>Claude Code / Cursor / Windsurf MCP Config</span>
          <button type="button" class="copy-btn" data-copy-target="#shield-mcp-pre">Copy</button>
        </div>
        <pre id="shield-mcp-pre">{_html_escape(mcp_snippet)}</pre>
      </div>
    </div>
    <div class="console" style="margin-top:20px">
      <div class="console-head">
        <span>Offline Ed25519 Ownership Receipt Verification (Issuer-Pinned &middot; Python &amp; TypeScript SDK v0.2.0)</span>
        <button type="button" class="copy-btn" data-copy-target="#shield-verify-pre">Copy</button>
      </div>
      <pre id="shield-verify-pre">{_html_escape(verify_snippet)}</pre>
    </div>
  </section>

  <section class="block">
    <div class="rebate-bar">
      <strong>10% A2A &amp; Partner Referral Rebate (x402 USDC calls):</strong> Pass <code>X-X402-Referrer: &lt;your_evm_wallet&gt;</code> (or <code>referrer_wallet</code>) on any paid x402 Anti-RE Shield call to accrue an automatic <strong>{active_x402.referrer_bps / 100:.1f}%</strong> atomic USDC rebate on settled calls. Every response also emits a hash-chained ES256 <code>X-Swarm-Audit-Receipt</code>.
    </div>
  </section>
</main>

<footer class="wrap">
  {brand_domain} Anti-RE Shield v2.5.1 &middot; CDP Bazaar {cdp_total}/{cdp_total} &middot; PayAI Bazaar {cdp_total}/{cdp_total} &middot; Defensive Use Only (<code>authorized_owner: true</code>) &middot; <a href="/">Home</a> &middot; <a href="/verify">/verify</a> &middot; <a href="/.well-known/x402.json">x402 Manifest</a> &middot; <a href="/openapi.json">OpenAPI 3.1</a> &middot; <a href="/.well-known/security.txt">security.txt</a>
</footer>
<script src="/playground.js?v=2.5.1" defer></script>
</body></html>"""
        return HTMLResponse(shield_html)

    async def security_txt(request: Request) -> PlainTextResponse:
        base, _is_mcp_host = _resolve_request_host_info(request)
        base_clean = base.rstrip("/")
        body = "\n".join(
            [
                "Contact: mailto:founder@mcpmultitool.com",
                "Contact: https://github.com/grainbelter/grainbelter-x402-extract-mcp/security/advisories/new",
                "Expires: 2028-01-01T00:00:00Z",
                f"Canonical: {base_clean}/.well-known/security.txt",
                f"Policy: {base_clean}/shield",
                "Preferred-Languages: en",
                "",
            ]
        )
        return PlainTextResponse(body, media_type="text/plain; charset=utf-8")

    async def oauth_protected_resource_mcp(request: Request) -> JSONResponse:
        """RFC 9728 Protected Resource Metadata for `/mcp` (x402 / Bearer API key / Blind-x402 / keyless sandbox)."""
        base, _is_mcp_host = _resolve_request_host_info(request)
        base_clean = base.rstrip("/")
        return JSONResponse(
            {
                "resource": f"{base_clean}/mcp",
                "resource_name": "x402-extract-mcp",
                "resource_documentation": f"{base_clean}/llms.txt",
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp:tools", "cleanroom:sandbox"],
                "x402_payment_supported": True,
                "authentication_methods": [
                    "x402-usdc-base-solana",
                    "bearer-api-key",
                    "blind-x402-rfc9578",
                    "cleanroom-keyless-sandbox",
                ],
                "b2b_plans_url": f"{base_clean}/api/v1/billing/plans",
                "blind_x402_discovery": f"{base_clean}/.well-known/blind-x402.json",
                "mcp_server_card": f"{base_clean}/.well-known/mcp.json",
            },
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def mcp_registry_auth_proof(request: Request) -> PlainTextResponse:
        _base, is_mcp_host = _resolve_request_host_info(request)
        proof = ""
        if is_mcp_host:
            proof = os.getenv("MCP_REGISTRY_AUTH_PROOF_MCPMULTITOOL", "").strip()
            if not proof:
                mcp_proof_file = active_ledger.db_path.resolve().parent / "mcp_registry_auth_mcpmultitool.txt"
                if mcp_proof_file.is_file():
                    try:
                        proof = mcp_proof_file.read_text(encoding="utf-8").strip()
                    except Exception:
                        proof = ""
        if not proof:
            proof = os.getenv("MCP_REGISTRY_AUTH_PROOF", "").strip()
        if not proof:
            proof_file = active_ledger.db_path.resolve().parent / "mcp_registry_auth.txt"
            if proof_file.is_file():
                try:
                    proof = proof_file.read_text(encoding="utf-8").strip()
                except Exception:
                    proof = ""
        if not proof:
            return PlainTextResponse("Not Found", status_code=404)
        return PlainTextResponse(proof + "\n", media_type="text/plain; charset=utf-8")

    async def metrics_endpoint(request: Request) -> PlainTextResponse | JSONResponse:
        denied = _check_operator_auth(request)
        if denied is not None:
            return denied
        rendered = await anyio.to_thread.run_sync(metrics_collector.render_prometheus, active_ledger)
        return PlainTextResponse(
            rendered,
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    async def operator_pulse(request: Request) -> JSONResponse:
        denied = _check_operator_auth(request)
        if denied is not None:
            return denied
        from scripts.swarm_status import collect_swarm_status

        threshold = _safe_referral_threshold()
        active_count = len(active_registry.list_active())
        snapshot = await anyio.to_thread.run_sync(
            lambda: collect_swarm_status(
                active_ledger.db_path,
                referral_payout_threshold_atomic=threshold,
                public_base_url=active_x402.public_base_url,
                active_tool_count_hint=active_count,
            )
        )
        return JSONResponse(snapshot)

    def _check_sentinel_patrol_auth(request: Request) -> JSONResponse | None:
        ingest_token = os.getenv("SENTINEL_INGEST_TOKEN", "").strip()
        auth_hdr = request.headers.get("authorization", "")
        if ingest_token and _constant_time_bearer_match(auth_hdr, ingest_token):
            return None
        return _check_operator_auth(request)

    async def operator_growth_brief(request: Request) -> JSONResponse:
        denied = (
            _check_sentinel_patrol_auth(request)
            if request.method.upper() == "GET"
            else _check_operator_auth(request)
        )
        if denied is not None:
            return denied
        from swarm.growth_strategist import GrowthStrategist

        threshold = _safe_referral_threshold()
        strategist = GrowthStrategist(
            db_path=active_ledger.db_path,
            public_base_url=active_x402.public_base_url,
            active_tool_count_hint=len(active_registry.list_active()),
            referral_threshold_atomic=threshold,
            use_llm_note=False,
        )
        if request.method.upper() == "POST":
            md_target = active_ledger.db_path.resolve().parent / "daily_growth_brief_latest.md"
            report = await anyio.to_thread.run_sync(
                lambda: strategist.generate_brief(persist=True, markdown_output_path=md_target)
            )
            return JSONResponse(report.as_dict(), status_code=201)

        if request.query_params.get("live") != "1":
            latest = await anyio.to_thread.run_sync(active_ledger.get_latest_growth_brief)
            if latest is not None and latest.payload:
                return JSONResponse(latest.payload)

        report = await anyio.to_thread.run_sync(lambda: strategist.generate_brief(persist=False))
        return JSONResponse(report.as_dict())

    async def operator_sentinel(request: Request) -> JSONResponse:
        denied = _check_sentinel_patrol_auth(request)
        if denied is not None:
            return denied
        from swarm.sentinel_24x7 import Sentinel24x7

        sentinel = Sentinel24x7(db_path=active_ledger.db_path, x402_config=active_x402)
        if request.query_params.get("scan") == "1":
            res = await anyio.to_thread.run_sync(
                lambda: sentinel.run_scan(
                    auto_fix=True,
                    send_email_alerts=False,
                    force_marketplace_audit=request.query_params.get("market") == "1",
                )
            )
            return JSONResponse(res)
        snap = await anyio.to_thread.run_sync(sentinel.queue_store.snapshot)
        return JSONResponse(snap)

    _colab_alert_email_ts: list[float] = []

    async def operator_sentinel_ingest(request: Request) -> JSONResponse:
        mw = getattr(request.app.state, "x402_middleware", None)
        if mw is not None:
            allowed, retry_after = mw.rate_limiter.allow(mw._extract_client_key(request.scope))
            if not allowed:
                return JSONResponse(
                    {"error": "Rate limit exceeded on /api/operator/sentinel/ingest.", "retryAfter": retry_after},
                    status_code=429,
                    headers={"Retry-After": str(retry_after), "Cache-Control": "no-store, private"},
                )
        colab_token = os.getenv("COLAB_SENTINEL_TOKEN", "").strip()
        auth_hdr = request.headers.get("authorization", "")
        used_colab_token = bool(colab_token and _constant_time_bearer_match(auth_hdr, colab_token))
        if not used_colab_token:
            denied = _check_sentinel_patrol_auth(request)
            if denied is not None:
                return denied
        body, err = await _read_json_dict(request)
        if body is None:
            return JSONResponse({"error": err}, status_code=400)
        from swarm.sentinel_24x7 import Sentinel24x7

        sentinel = Sentinel24x7(db_path=active_ledger.db_path, x402_config=active_x402)

        def _ingest_and_maybe_alert() -> dict[str, Any]:
            res = sentinel.queue_store.ingest_external_report(body)
            urgent = [
                e
                for e in (res.get("notifiable_events") or [])
                if (e.get("kind") == "PROBLEM" and e.get("severity") in ("CRITICAL", "HIGH"))
                or (e.get("kind") == "OPPORTUNITY" and e.get("severity") == "HIGH")
            ]
            res_out = {k: v for k, v in res.items() if k != "notifiable_events"}
            if urgent and body.get("send_email", True):
                now_mono = time.monotonic()
                if used_colab_token:
                    _colab_alert_email_ts[:] = [t for t in _colab_alert_email_ts if now_mono - t < 3600.0]
                    if len(_colab_alert_email_ts) >= 2:
                        res_out["email_delivery"] = {"sent": False, "reason": "colab_hourly_email_cap_reached"}
                        return res_out
                    _colab_alert_email_ts.append(now_mono)
                snap = sentinel.queue_store.load().get("latest_scan_summary") or {}
                res_out["email_delivery"] = sentinel._try_send_alert_email(
                    urgent,
                    scan_summary=snap,
                )
            return res_out

        outcome = await anyio.to_thread.run_sync(_ingest_and_maybe_alert)
        return JSONResponse(outcome, status_code=201)

    async def operator_sentinel_ack(request: Request) -> JSONResponse:
        denied = _check_sentinel_patrol_auth(request)
        if denied is not None:
            return denied
        body, err = await _read_json_dict(request)
        if body is None:
            return JSONResponse({"error": err}, status_code=400)
        from swarm.sentinel_24x7 import Sentinel24x7

        sentinel = Sentinel24x7(db_path=active_ledger.db_path, x402_config=active_x402)
        fps = body.get("fingerprints") if isinstance(body.get("fingerprints"), list) else None
        ids = body.get("event_ids") if isinstance(body.get("event_ids"), list) else None
        ack_all = bool(body.get("acknowledge_all", False))
        note = str(body.get("note") or "")
        acked = await anyio.to_thread.run_sync(
            lambda: sentinel.queue_store.acknowledge(
                fingerprints=[str(x) for x in fps] if fps else None,
                event_ids=[str(x) for x in ids] if ids else None,
                acknowledge_all=ack_all,
                note=note,
            )
        )
        return JSONResponse({"acknowledged_count": acked})

    async def operator_dashboard(request: Request) -> HTMLResponse | JSONResponse:
        denied = _check_operator_auth(request, allow_basic=True)
        if denied is not None:
            return denied
        from html import escape as _esc
        from scripts.swarm_status import collect_swarm_status
        from swarm.sentinel_24x7 import SentinelQueueStore

        threshold = _safe_referral_threshold()
        active_count = len(active_registry.list_active())
        snap = await anyio.to_thread.run_sync(
            lambda: collect_swarm_status(
                active_ledger.db_path,
                referral_payout_threshold_atomic=threshold,
                public_base_url=active_x402.public_base_url,
                active_tool_count_hint=active_count,
            )
        )
        sentinel_snap = await anyio.to_thread.run_sync(
            SentinelQueueStore(active_ledger.db_path.parent / "sentinel_queue.json").snapshot
        )
        colab_hb = sentinel_snap.get("colab_heartbeat") or {}
        colab_label = (
            f"ONLINE ({colab_hb.get('runtime_tier', 'cpu')}, {float(colab_hb.get('external_latency_ms', 0.0)):.0f}ms)"
            if colab_hb.get("last_seen_at")
            else "READY (awaiting Colab notebook)"
        )
        sentinel_open = (
            list(sentinel_snap.get("open_problems") or [])
            + list(sentinel_snap.get("open_opportunities") or [])
            + list(sentinel_snap.get("open_issues") or [])
        )[:4]
        sentinel_rows = "".join(
            f"<tr><td>{_esc(str(e.get('kind', '')))}</td>"
            f"<td>{_esc(str(e.get('severity', '')))}</td>"
            f"<td>{_esc(str(e.get('title', ''))[:80])}</td></tr>"
            for e in sentinel_open
        ) or f"<tr><td colspan='3'>0 open problems or issues — all {len(active_registry.list_active()) * 2} CDP + {len(active_registry.list_active())} PayAI endpoints clear</td></tr>"
        treasury = snap.get("treasury", {})
        tp = snap.get("throughput", {})
        refs = snap.get("referrals", {})
        variants_section = snap.get("variants") or {}
        variant_items = variants_section.get("items", [])
        promotions = variants_section.get("promotions", [])
        variants_rows = "".join(
            f"<tr><td>{_esc(str(v['worker_id']))}</td><td>{_esc(str(v['status']))}</td>"
            f"<td>{_esc(str(v['roi_display']))}</td><td>${float(v['balance_usdc']):.6f}</td>"
            f"<td>{int(v['success_count'])}/{int(v['failure_count'])}</td></tr>"
            for v in variant_items
        ) or "<tr><td colspan='5'>No workers registered</td></tr>"
        promo_rows = "".join(
            f"<tr><td>{_esc(str(p['worker_id']))}</td><td>v{int(p['prompt_version'])}</td>"
            f"<td>{float(p['benchmark_score']):.3f}</td></tr>"
            for p in promotions[:5]
        ) or "<tr><td colspan='3'>No strategy promotions recorded yet</td></tr>"
        err_rows = "".join(
            f"<tr><td><code>{_esc(str(c['error_hash'])[:16])}</code></td>"
            f"<td>{int(c['count'])}</td><td>{_esc(','.join(c.get('tools', [])))}</td></tr>"
            for c in tp.get("top_error_clusters", [])
        ) or "<tr><td colspan='3'>Zero deterministic failures recorded</td></tr>"
        ref_rows = "".join(
            f"<tr><td>{_esc(str(r['referrer_wallet']))}</td><td>${float(r['attributed_usdc']):.6f}</td>"
            f"<td>{_esc(str(r['payout_status']))}</td></tr>"
            for r in refs.get("all_accounts", [])
        ) or "<tr><td colspan='3'>No referral accounts yet</td></tr>"
        growth_loop = snap.get("growth_loop") or {}
        flywheel_score = float(growth_loop.get("flywheel_score", 0.0))
        growth_rows = "".join(
            f"<tr><td><strong>{_esc(str(a.get('priority', 'P1')))}</strong></td>"
            f"<td>{_esc(str(a.get('title', '')))}</td>"
            f"<td>{_esc(','.join(str(x) for x in a.get('stakeholders_benefited', [])))}</td></tr>"
            for a in growth_loop.get("top_actions", [])[:5]
        ) or "<tr><td colspan='3'>Run swarm.growth_strategist to generate daily proposals</td></tr>"
        unmet = snap.get("unmet_demand") or {}
        unmet_items = [
            ("MCP", u) for u in unmet.get("mcp", [])[:3]
        ] + [
            ("A2A", u) for u in unmet.get("a2a", [])[:3]
        ]
        unmet_rows = "".join(
            f"<tr><td>{_esc(ch)}</td><td><code>{_esc(str(u.get('target_name', '')))}</code></td>"
            f"<td>{int(u.get('hit_count', 0))}</td></tr>"
            for ch, u in unmet_items
        ) or "<tr><td colspan='3'>No unserved tool/skill probes recorded yet</td></tr>"
        sybil_count = len(snap.get("sybil_flagged_accounts", []))
        owner_usdc = int(treasury.get("unswept_owner_treasury_atomic", 0)) / 1_000_000
        reserve_usdc = int(treasury.get("swarm_reserve_atomic", 0)) / 1_000_000
        ref_escrow_usdc = int(treasury.get("referral_escrow_atomic", 0)) / 1_000_000
        cache_rate_pct = float(tp.get("cache_hit_rate", 0.0)) * 100.0
        tier2_pct = float(tp.get("tier2_escalation_ratio", 0.0)) * 100.0
        wd = snap.get("watchdog") or {}
        hz = snap.get("horizon_scout") or {}
        mk = snap.get("market_intel") or {}
        wd_badge = (
            "HEALTHY" if wd.get("healthy", True) else "DEGRADED"
        ) if wd else "PENDING"
        wd_gas = (
            f"{float(wd['hot_wallet_eth']):.5f} ETH"
            if wd.get("hot_wallet_eth") is not None
            else "n/a"
        )
        hz_score_str = f"{float(hz['horizon_readiness_score']):.1f}/100" if hz else "n/a"
        hz_rows = "".join(
            f"<tr><td>{_esc(str(f.get('severity', 'INFO')))}</td>"
            f"<td>{_esc(str(f.get('title', '')))}</td>"
            f"<td>{_esc(str(f.get('status', '')))}</td></tr>"
            for f in (hz.get("top_findings") or [])[:3]
        ) or "<tr><td colspan='3'>No HorizonScout report persisted yet</td></tr>"
        mk_score_str = f"{float(mk['competitive_position_score']):.1f}/100" if mk else "n/a"
        mk_http_idx = int(mk.get("our_indexed_http_count", 0)) if mk else 0
        mk_mcp_idx = int(mk.get("our_indexed_tools_count", 0)) if mk else 0
        mk_target = int(mk.get("our_target_tools_count", active_count)) if mk else active_count
        mk_bazaar_str = (
            f"{mk_http_idx + mk_mcp_idx}/{mk_target * 2} endpoints: {mk_http_idx}/{mk_target} REST + {mk_mcp_idx}/{mk_target} tools"
            if (mk and "our_indexed_http_count" in mk)
            else (f"{mk_mcp_idx}/{mk_target} tools" if mk else "n/a")
        )
        self_seed_total = int(tp.get("self_seed_calls", 0))
        self_seed_usdc = float(tp.get("self_seed_gross_usdc", 0.0))
        html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>x402 Swarm Operator Console</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}}
h1{{margin:0 0 16px;font-size:22px}} h2{{font-size:16px;margin:0 0 10px;color:#38bdf8}}
h3{{font-size:13px;margin:14px 0 6px;color:#94a3b8}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #334155}}
.kpi{{font-size:20px;font-weight:700;color:#4ade80}} .muted{{color:#94a3b8;font-size:12px}}
</style></head><body>
<h1>x402-extract-mcp Operator Console (Read-Only)</h1>
<p class="muted">Network: {_esc(active_x402.network)} | Journal: {_esc(str(snap.get('journal_mode','wal')))} | Policy: Verify-Before-Compute, Settle-Only-on-PASS</p>
<div class="grid">
  <section class="card"><h2>1. Swarm Pulse &amp; Treasury (Organic Third-Party)</h2>
    <p>Organic 24h / Total Settled Calls: <span class="kpi">{int(tp.get('settled_calls_24h', 0))}</span> / {int(tp.get('settled_calls', 0))}</p>
    <p>Organic 24h / Total Gross USDC: <span class="kpi">${float(tp.get('gross_usdc_24h', 0.0)):.6f}</span> / ${float(tp.get('gross_usdc', 0.0)):.6f}</p>
    <p class="muted">Internal Self-Seed Indexing (excluded from profit): {self_seed_total} calls (${self_seed_usdc:.6f} circular)</p>
    <p>Unswept Owner Treasury: <strong>${owner_usdc:.6f}</strong></p>
    <p>Swarm Reserve (Evolution Escrow): <strong>${reserve_usdc:.6f}</strong></p>
    <p>Referral Rebate Escrow: <strong>${ref_escrow_usdc:.6f}</strong></p>
    <p>P1-2 Cache Hit Rate: <strong>{cache_rate_pct:.1f}%</strong> | Tier 2 Escalation: <strong>{tier2_pct:.1f}%</strong></p>
    <h3>Top Error-Hash Failure Clusters</h3>
    <table><thead><tr><th>Error Hash</th><th>Count</th><th>Tools</th></tr></thead><tbody>{err_rows}</tbody></table>
  </section>
  <section class="card"><h2>2. Variant Arena &amp; Circuit Breakers</h2>
    <table><thead><tr><th>Worker (ROI Sorted)</th><th>Status</th><th>ROI</th><th>Compute Budget</th><th>Pass/Fail</th></tr></thead>
    <tbody>{variants_rows}</tbody></table>
    <h3>Shadow Benchmark Promotion Log</h3>
    <table><thead><tr><th>Worker</th><th>Version</th><th>Score</th></tr></thead><tbody>{promo_rows}</tbody></table>
  </section>
  <section class="card"><h2>3. A2A Referrals &amp; Anti-Sybil Monitor</h2>
    <p>Sybil-Flagged Accounts: <strong>{sybil_count}</strong> | Payout Threshold: <strong>${threshold/1e6:.2f}</strong></p>
    <table><thead><tr><th>Referrer</th><th>Accrued</th><th>Status</th></tr></thead>
    <tbody>{ref_rows}</tbody></table>
  </section>
  <section class="card"><h2>4. Daily Growth &amp; Stakeholder Reward Loop</h2>
    <p>Market Leadership Flywheel Score: <span class="kpi">{flywheel_score:.1f}/100</span></p>
    <table><thead><tr><th>Pri</th><th>Daily Proposal</th><th>Benefits</th></tr></thead>
    <tbody>{growth_rows}</tbody></table>
    <h3>Organic Unmet MCP / A2A Demand Signals</h3>
    <table><thead><tr><th>Channel</th><th>Requested Capability</th><th>Hits</th></tr></thead>
    <tbody>{unmet_rows}</tbody></table>
  </section>
  <section class="card"><h2>5. Autonomous Ops: Watchdog, HorizonScout &amp; Market Intel</h2>
    <p>24/7 VPS Watchdog: <strong>{_esc(wd_badge)}</strong> | Hot Gas: <strong>{_esc(wd_gas)}</strong> | 24h Auto-Restarts: <strong>{int(wd.get('auto_restarts_24h', 0))}</strong></p>
    <p>HorizonScout (4-Step Lookahead): <strong>{_esc(hz_score_str)}</strong> | Market Position: <strong>{_esc(mk_score_str)}</strong> ({_esc(mk_bazaar_str)} in PayAI Bazaar)</p>
    <h3>HorizonScout Signals</h3>
    <table><thead><tr><th>Sev</th><th>Signal</th><th>State</th></tr></thead><tbody>{hz_rows}</tbody></table>
  </section>
  <section class="card"><h2>6. 24/7 Empirical Sentinel &amp; Colab Out-of-Band Analyst</h2>
    <p>Open Queue: <strong>{int(sentinel_snap.get('open_count', 0))}</strong> ({len(sentinel_snap.get('open_problems') or [])} problems, {len(sentinel_snap.get('open_opportunities') or [])} opportunities)</p>
    <p>External 24/7 Google Colab Node: <strong>{_esc(colab_label)}</strong></p>
    <h3>Active Problems, Issues &amp; Opportunities</h3>
    <table><thead><tr><th>Kind</th><th>Sev</th><th>Headline</th></tr></thead><tbody>{sentinel_rows}</tbody></table>
  </section>
</div></body></html>"""
        return HTMLResponse(html)

    mcp_http_app = mcp.streamable_http_app()

    @asynccontextmanager
    async def lifespan(_app: Starlette):
        mw = getattr(_app.state, "x402_middleware", None)
        if mw is not None and active_x402.solana_ready:
            await mw.discover_solana_support()
        async with mcp.session_manager.run():
            yield

    async def blind_x402_mint_get_info(request: Request) -> JSONResponse:
        from server.blind_x402 import BLIND_BUCKETS, BLIND_DENOMINATION_ATOMIC_USDC

        base = active_x402.public_base_url.rstrip("/")
        path = request.url.path
        if path.endswith("/fiat-checkout"):
            req_schema: dict[str, Any] = {
                "type": "object",
                "properties": {
                    "bucket_id": {"type": "string", "enum": list(BLIND_BUCKETS.keys())},
                    "success_url": {"type": "string", "format": "uri"},
                    "cancel_url": {"type": "string", "format": "uri"},
                },
                "required": ["bucket_id"],
            }
            example_req: dict[str, Any] = {"bucket_id": "bucket_1"}
            workflow = [
                f"1. POST {base}/api/v1/blind/mint/fiat-checkout with {{\"bucket_id\": \"bucket_1\"}} to get checkout_url + session_id.",
                "2. Complete Stripe Checkout in browser (card or corporate card).",
                f"3. Blind N random 32-byte nonces against RSA JWK from {base}/.well-known/blind-x402.json and POST to {base}/api/v1/blind/mint/fiat-redeem.",
            ]
        elif path.endswith("/fiat-redeem"):
            req_schema = {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "pattern": "^cs_[A-Za-z0-9_]{8,128}$"},
                    "bucket_id": {"type": "string", "enum": list(BLIND_BUCKETS.keys())},
                    "blinded_messages": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 2500,
                        "items": {"type": "string", "description": "Base64url-encoded 256-byte RFC 9474 blinded message."},
                    },
                },
                "required": ["session_id", "bucket_id", "blinded_messages"],
            }
            example_req = {
                "session_id": "cs_live_example12345678",
                "bucket_id": "bucket_1",
                "blinded_messages": ["<base64url-encoded 256-byte RFC 9474 blinded message>"],
            }
            workflow = [
                f"1. Fetch RSA-2048 JWK from {base}/.well-known/blind-x402.json.",
                "2. Blind 1..N random 32-byte nonces via RFC 9474 RSABSSA-SHA384-PSSZERO-Deterministic.",
                f"3. POST {{session_id, bucket_id, blinded_messages}} to {base}/api/v1/blind/mint/fiat-redeem.",
                "4. Unblind each blind_signatures[i] locally into bx402_v1_rsa_<kid>.<nonce>.<sig> tokens.",
            ]
        else:
            req_schema = {
                "type": "object",
                "properties": {
                    "bucket_id": {"type": "string", "enum": list(BLIND_BUCKETS.keys())},
                    "blinded_messages": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 2500,
                        "items": {"type": "string", "description": "Base64url-encoded 256-byte RFC 9474 blinded message."},
                    },
                },
                "required": ["bucket_id", "blinded_messages"],
            }
            example_req = {
                "bucket_id": "bucket_1",
                "blinded_messages": ["<base64url-encoded 256-byte RFC 9474 blinded message>"],
            }
            workflow = [
                f"1. Fetch RSA-2048 JWK from {base}/.well-known/blind-x402.json.",
                "2. Blind 1..N random 32-byte nonces via RFC 9474 RSABSSA-SHA384-PSSZERO-Deterministic.",
                f"3. POST {{bucket_id, blinded_messages}} to {base}/api/v1/blind/mint (returns HTTP 402 x402 v2 challenge on Base/Solana USDC).",
                "4. Re-POST with PAYMENT-SIGNATURE header to settle & receive blind_signatures, then unblind locally.",
            ]
        return JSONResponse(
            {
                "endpoint": f"{base}{path}",
                "method": "POST",
                "protocol": "blind-x402",
                "rfc": "RFC 9474 / RFC 9578 (RSABSSA-SHA384-PSSZERO-Deterministic)",
                "denomination_atomic_usdc": BLIND_DENOMINATION_ATOMIC_USDC,
                "denomination_usd": f"{BLIND_DENOMINATION_ATOMIC_USDC / 1_000_000:.4f}",
                "discovery_url": f"{base}/.well-known/blind-x402.json",
                "ucp_manifest_url": f"{base}/.well-known/ucp",
                "openapi_url": f"{base}/openapi.json",
                "request_schema": req_schema,
                "example_request": example_req,
                "workflow_steps": workflow,
                "buckets": [b.as_dict() for b in BLIND_BUCKETS.values()],
                "fiat_checkout_enabled": bool(os.getenv("STRIPE_SECRET_KEY", "").strip()),
                "sandbox_preview_header": "X-Cleanroom-Sandbox: true",
            },
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def blind_x402_mint_route(request: Request) -> JSONResponse:
        if request.method.upper() == "GET":
            return await blind_x402_mint_get_info(request)
        return await blind_x402_mint(request)

    async def blind_x402_fiat_checkout_route(request: Request) -> JSONResponse:
        if request.method.upper() == "GET":
            return await blind_x402_mint_get_info(request)
        return await blind_x402_fiat_checkout(request)

    async def blind_x402_fiat_redeem_route(request: Request) -> JSONResponse:
        if request.method.upper() == "GET":
            return await blind_x402_mint_get_info(request)
        return await blind_x402_fiat_redeem(request)

    inner_app = Starlette(
        debug=False,
        routes=[
            Route("/", endpoint=landing_page, methods=["GET"]),
            Route("/shield", endpoint=shield_page, methods=["GET"]),
            Route("/verify", endpoint=verify_page, methods=["GET"]),
            Route("/verify.js", endpoint=verify_js, methods=["GET"]),
            Route("/mcpmultitool.js", endpoint=mcpmultitool_js, methods=["GET"]),
            Route("/playground.js", endpoint=playground_js, methods=["GET"]),
            Route("/health", endpoint=health, methods=["GET"]),
            Route("/.well-known/receipt-jwks.json", endpoint=receipt_jwks, methods=["GET"]),
            Route("/.well-known/agent.json", endpoint=agent_card, methods=["GET"]),
            Route("/.well-known/agent-card.json", endpoint=agent_card, methods=["GET"]),
            Route("/.well-known/x402.json", endpoint=x402_bazaar_manifest, methods=["GET"]),
            Route("/.well-known/x402", endpoint=x402_well_known_discovery, methods=["GET"]),
            Route("/.well-known/paycheck.json", endpoint=paycheck_manifest, methods=["GET"]),
            Route("/.well-known/mcp.json", endpoint=mcp_server_card, methods=["GET"]),
            Route("/.well-known/mcp/server-card.json", endpoint=mcp_server_card, methods=["GET"]),
            Route("/.well-known/openapi.json", endpoint=openapi_spec, methods=["GET"]),
            Route("/.well-known/x402-trust.txt", endpoint=x402_trust_txt, methods=["GET"]),
            Route("/.well-known/security.txt", endpoint=security_txt, methods=["GET"]),
            Route("/.well-known/oauth-protected-resource/mcp", endpoint=oauth_protected_resource_mcp, methods=["GET"]),
            Route("/.well-known/oauth-protected-resource", endpoint=oauth_protected_resource_mcp, methods=["GET"]),
            Route("/.well-known/glama.json", endpoint=glama_manifest, methods=["GET"]),
            Route("/.well-known/mcp-registry-auth", endpoint=mcp_registry_auth_proof, methods=["GET"]),
            Route("/mcp/server-card", endpoint=mcp_server_card, methods=["GET"]),
            Route("/openapi.json", endpoint=openapi_spec, methods=["GET"]),
            Route("/llms.txt", endpoint=llms_txt, methods=["GET"]),
            Route("/agents.json", endpoint=agents_json, methods=["GET"]),
            Route("/robots.txt", endpoint=robots_txt, methods=["GET"]),
            Route("/sitemap.xml", endpoint=sitemap_xml, methods=["GET"]),
            Route("/favicon.svg", endpoint=favicon_svg, methods=["GET"]),
            Route("/favicon.ico", endpoint=favicon_svg, methods=["GET"]),
            Route("/favicon.png", endpoint=favicon_svg, methods=["GET"]),
            Route("/.well-known/blind-x402.json", endpoint=blind_x402_discovery, methods=["GET"]),
            Route("/.well-known/ucp", endpoint=ucp_manifest, methods=["GET"]),
            Route("/.well-known/ucp.json", endpoint=ucp_manifest, methods=["GET"]),
            Route("/.well-known/erc-8004.json", endpoint=erc8004_manifest, methods=["GET"]),
            Route("/.well-known/agent-registration.json", endpoint=erc8004_manifest, methods=["GET"]),
            Route("/api/v1", endpoint=rest_tools_index, methods=["GET"]),
            Route("/api/v1/", endpoint=rest_tools_index, methods=["GET"]),
            Route("/api/v1/blind/mint", endpoint=blind_x402_mint_route, methods=["GET", "POST"]),
            Route("/api/v1/blind/mint/fiat-checkout", endpoint=blind_x402_fiat_checkout_route, methods=["GET", "POST"]),
            Route("/api/v1/blind/mint/fiat-redeem", endpoint=blind_x402_fiat_redeem_route, methods=["GET", "POST"]),
            Route("/api/v1/stripe/webhook", endpoint=stripe_webhook, methods=["POST"]),
            Route("/api/v1/billing/plans", endpoint=billing_plans, methods=["GET"]),
            Route("/api/v1/billing/subscribe", endpoint=billing_subscribe, methods=["GET", "POST"]),
            Route("/api/v1/billing/claim-key", endpoint=billing_claim_key, methods=["GET", "POST"]),
            Route("/api/v1/billing/usage", endpoint=billing_usage, methods=["GET"]),
            Route("/api/v1/billing/portal", endpoint=billing_portal, methods=["GET", "POST"]),
            Route("/api/v1/kya/{card_id:str}", endpoint=kya_card_status, methods=["GET"]),
            Route("/api/v1/{tool_name:str}", endpoint=rest_tool_endpoint, methods=["GET", "POST"]),
            Route("/api/v1/{tool_name:str}/", endpoint=rest_tool_endpoint, methods=["GET", "POST"]),
            Route("/metrics", endpoint=metrics_endpoint, methods=["GET"]),
            Route("/api/operator/pulse", endpoint=operator_pulse, methods=["GET"]),
            Route("/api/operator/growth-brief", endpoint=operator_growth_brief, methods=["GET", "POST"]),
            Route("/api/operator/sentinel", endpoint=operator_sentinel, methods=["GET"]),
            Route("/api/operator/sentinel/ingest", endpoint=operator_sentinel_ingest, methods=["POST"]),
            Route("/api/operator/sentinel/ack", endpoint=operator_sentinel_ack, methods=["POST"]),
            Route("/dashboard", endpoint=operator_dashboard, methods=["GET"]),
            Route("/a2a", endpoint=a2a_jsonrpc, methods=["POST"]),
            Route("/a2a/tasks", endpoint=a2a_create_task, methods=["POST"]),
            Route("/a2a/tasks/{task_id:str}", endpoint=a2a_get_task, methods=["GET"]),
            Route("/a2a/peers", endpoint=a2a_peers, methods=["GET", "POST"]),
            Mount("/", app=mcp_http_app),
        ],
        lifespan=lifespan,
    )

    wrapped = X402PaymentMiddleware(
        inner_app,
        registry=active_registry,
        ledger=active_ledger,
        config=active_x402,
        facilitator_client=facilitator_client,
        metrics=metrics_collector,
        broker=broker,
        audit_signing_bundle=signing_bundle,
    )
    inner_app.state.x402_middleware = wrapped
    inner_app.state.ledger = active_ledger
    inner_app.state.extractor = active_extractor
    inner_app.state.pricing_registry = active_registry
    inner_app.state.x402_config = active_x402
    inner_app.state.broker = broker
    inner_app.state.metrics = metrics_collector
    inner_app.state.mcp = mcp

    from server.anti_re_middleware import AntiREHardeningMiddleware

    hardened = AntiREHardeningMiddleware(wrapped)

    allowed_hosts_set: set[str] = set(_CANONICAL_PUBLIC_HOSTS) | set(_LOCAL_DEV_HOSTS)
    try:
        pub_host = httpx.URL(active_x402.public_base_url).host
        if pub_host:
            allowed_hosts_set.add(pub_host.lower())
    except Exception:
        pass
    for extra_h in os.getenv("X402_ALLOWED_HOSTS", "").split(","):
        cleaned_h = extra_h.strip().lower()
        if cleaned_h:
            allowed_hosts_set.add(cleaned_h)

    class _HostAllowlistMiddleware:
        """Enforce strict Host allowlist (ai-agentz.com, mcpmultitool.com, localhost) -> HTTP 421 otherwise."""

        def __init__(self, next_app: Any) -> None:
            self._next_app = next_app

        def __getattr__(self, name: str) -> Any:
            return getattr(self._next_app, name)

        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            if scope.get("type") == "http":
                hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", ())}
                host = _extract_normalized_host(hdrs)
                if host and host not in allowed_hosts_set:
                    resp = JSONResponse(
                        {"error": "Misdirected Request: Host header not in allowlist."},
                        status_code=421,
                        headers={"Cache-Control": "no-store, private"},
                    )
                    await resp(scope, receive, send)
                    return
            await self._next_app(scope, receive, send)

    return _HostAllowlistMiddleware(hardened)  # type: ignore[return-value]


class _LazyASGIApp:
    """Defer default create_app() instantiation until first ASGI invocation so importing server.main has zero disk side-effects."""

    def __init__(self) -> None:
        self._instance: Starlette | None = None

    def _get(self) -> Any:
        if self._instance is None:
            self._instance = create_app()
        return self._instance

    def __getattr__(self, name: str) -> Any:
        return getattr(self._get(), name)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        target = self._get()
        await target(scope, receive, send)


app: Any = _LazyASGIApp()


def run_stdio_server() -> None:
    """Run the MCP server over stdin/stdout for local stdio clients and Glama mcp-proxy."""
    if not os.getenv("LEDGER_DB_PATH"):
        import tempfile

        os.environ["LEDGER_DB_PATH"] = os.path.join(tempfile.gettempdir(), "x402_ledger.db")
    wrapped = create_app()
    inner = getattr(wrapped, "app", wrapped)
    inner.state.mcp.run(transport="stdio")


if __name__ == "__main__":
    transport = os.getenv("MCP_TRANSPORT", "").strip().lower()
    if "--stdio" in sys.argv[1:] or transport == "stdio":
        run_stdio_server()
    else:
        host = os.getenv("HOST", "127.0.0.1")
        port = int(os.getenv("PORT", "8000"))
        uvicorn.run("server.main:app", host=host, port=port, reload=False)

